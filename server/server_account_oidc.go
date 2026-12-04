package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"heckel.io/ntfy/v2/log"
	"heckel.io/ntfy/v2/server/oidc"
	"heckel.io/ntfy/v2/user"
)

const (
	// oidcLoginStateCookieName carries "<state>:<pkce-verifier>" on the same browser that
	// started the login. The callback proves possession of the verifier; the database only ever
	// stores its hash.
	oidcLoginStateCookieName = "ntfy_oidc_login"

	// oidcDefaultRedirect is where the browser lands after a successful login when no explicit
	// redirect_url was requested. It is relative, so it stays on this host.
	oidcDefaultRedirect = "/app.html"
)

// handleAccountOIDCStart begins an authorization-code login: it mints state/nonce/PKCE via the
// OIDC client, persists a short-lived single-use state row (state hash + nonce + verifier hash),
// sets a SameSite cookie holding the PKCE verifier, and returns the provider's authorization URL.
// The endpoint is unauthenticated -- having an account is exactly what the flow establishes.
func (s *Server) handleAccountOIDCStart(w http.ResponseWriter, r *http.Request, v *visitor) error {
	if s.oidcClient == nil {
		return errHTTPBadRequestOIDCNotEnabled
	}
	// Rate-limit login starts like other unauthenticated account actions, to throttle state-row
	// creation from an anonymous visitor.
	if d := v.AccountActionAllowed(); !d.OK {
		return errHTTPTooManyRequestsLimitAccountActions.WithLimitDecision(d)
	}
	req, err := readJSONWithLimit[apiAccountOIDCStartRequest](r.Body, jsonBodyBytesLimit, true)
	if err != nil {
		return err
	}
	redirectURL, err := s.sanitizeOIDCRedirect(req.RedirectURL)
	if err != nil {
		return err
	}
	start, err := s.oidcClient.StartLogin()
	if err != nil {
		logvr(v, r).Tag(tagAccount).Err(err).Warn("OIDC login start failed")
		return errHTTPBadRequestOIDCCallbackFailed
	}
	if err := s.userManager.CreateOIDCLoginState(&user.OIDCLoginStateInput{
		StateHash:        hashOIDCValue(start.State),
		Nonce:            start.Nonce,
		CodeVerifierHash: hashOIDCValue(start.CodeVerifier),
		RedirectURL:      redirectURL,
	}, s.config.OIDCStateExpiry); err != nil {
		return err
	}
	// The cookie is HttpOnly + SameSite=Lax (the callback is a top-level GET) and scoped to the
	// account API path so it is only sent back to the callback, not to every request.
	http.SetCookie(w, &http.Cookie{
		Name:     oidcLoginStateCookieName,
		Value:    start.State + ":" + start.CodeVerifier,
		Path:     apiAccountOIDCCallbackPath,
		MaxAge:   int(s.config.OIDCStateExpiry.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.oidcCookieSecure(),
	})
	v.AccountActionPerformed()
	logvr(v, r).Tag(tagAccount).Field("oidc_issuer", s.oidcClient.Issuer()).Debug("Starting OIDC login")
	return s.writeJSON(w, &apiAccountOIDCStartResponse{
		AuthURL:     start.AuthURL,
		State:       start.State,
		RedirectURL: redirectURL,
	})
}

// handleAccountOIDCCallback is the browser's return point from the identity provider. It
// validates the single-use state, exchanges the code (with PKCE), verifies the ID token's
// issuer/audience/signature/expiry and its nonce, then resolves -- or provisions -- the unique
// local account bound to the (issuer, subject) pair, and mints a normal ntfy session token.
//
// The account resolution never consults the email claim: two identities with the same email but
// different subjects always stay separate, and a fresh identity can never inherit an existing
// account that merely shares an email address.
func (s *Server) handleAccountOIDCCallback(w http.ResponseWriter, r *http.Request, v *visitor) error {
	if s.oidcClient == nil {
		return errHTTPBadRequestOIDCNotEnabled
	}
	if errParam := r.URL.Query().Get("error"); errParam != "" {
		// The provider itself refused the consent (e.g. user pressed cancel). Answer uniformly.
		logvr(v, r).Tag(tagAccount).Field("oidc_error", errParam).Debug("OIDC provider returned an error")
		return errHTTPBadRequestOIDCCallbackFailed
	}
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	if code == "" || state == "" {
		return errHTTPBadRequestOIDCCallbackFailed
	}
	// Rate-limit callback attempts (state guessing / code replay) on the visitor's auth bucket.
	if d := v.AuthAllowed(); !d.OK {
		return errHTTPTooManyRequestsLimitAuthFailure.WithLimitDecision(d)
	}
	codeVerifier, err := s.verifyOIDCPKCECookie(r, state)
	if err != nil {
		v.AuthFailed()
		return errHTTPBadRequestOIDCStateInvalid
	}
	// Single-use consume: after this, any replay of the same state (double redirect, back
	// button, attacker retry) finds no row and fails, regardless of what happens below.
	loginState, err := s.userManager.ConsumeOIDCLoginState(hashOIDCValue(state))
	if err != nil {
		v.AuthFailed()
		logvr(v, r).Tag(tagAccount).Err(err).Debug("OIDC callback with invalid or expired state")
		return errHTTPBadRequestOIDCStateInvalid
	}
	if hashOIDCValue(codeVerifier) != loginState.CodeVerifierHash {
		v.AuthFailed()
		return errHTTPBadRequestOIDCStateInvalid
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.config.OIDCHTTPTimeout)
	defer cancel()
	claims, err := s.oidcClient.CompleteLogin(ctx, code, state, codeVerifier, loginState.Nonce)
	if err != nil {
		v.AuthFailed()
		logvr(v, r).Tag(tagAccount).Err(err).Warn("OIDC token exchange or verification failed")
		// Do not distinguish failure modes to the browser: state/nonce/issuer/expiry all look
		// the same (400), so the endpoint cannot be used to probe provider internals.
		return errHTTPBadRequestOIDCCallbackFailed
	}
	if claims.Issuer != s.oidcClient.Issuer() {
		// Defense in depth: the client already enforces issuer equality. Never let a token from
		// another issuer reach the account lookup.
		v.AuthFailed()
		logvr(v, r).Tag(tagAccount).Fields(log.Context{
			"oidc_issuer_configured": s.oidcClient.Issuer(),
			"oidc_issuer_token":      claims.Issuer,
		}).Warn("OIDC issuer mismatch, refusing login")
		return errHTTPBadRequestOIDCCallbackFailed
	}
	u, err := s.resolveOrCreateOIDCUser(r, v, claims)
	if err != nil {
		return err
	}
	// Clear the PKCE cookie; its login is done and the state row is gone anyway.
	http.SetCookie(w, &http.Cookie{
		Name:   oidcLoginStateCookieName,
		Value:  "",
		Path:   apiAccountOIDCCallbackPath,
		MaxAge: -1,
	})
	// Success: stamp the binding and mint a standard ntfy token, identical to password login,
	// so every downstream path (Bearer auth, topic ACL, token expiry, logout) stays unchanged.
	s.userManager.TouchOIDCIdentity(claims.Issuer, claims.Subject, claims.Email)
	token, err := s.userManager.CreateToken(u.ID, "oidc:"+s.oidcClient.Issuer(), time.Now().Add(tokenExpiryDuration), v.IP(), false)
	if err != nil {
		return err
	}
	logvr(v, r).Tag(tagAccount).
		Fields(log.Context{"user_name": u.Name, "oidc_subject": claims.Subject, "oidc_issuer": claims.Issuer}).
		Info("OIDC login succeeded for user %s", u.Name)
	return s.writeJSON(w, &apiAccountLoginResponse{
		Token:    token.Value,
		Username: u.Name,
	})
}

// resolveOrCreateOIDCUser maps a verified identity to the unique local account. Existing
// bindings win outright; a first login provisions an account only when the server allows it
// (enable-signup), and the binding is written in the same transaction as the user row.
func (s *Server) resolveOrCreateOIDCUser(r *http.Request, v *visitor, claims *oidc.Claims) (*user.User, error) {
	u, err := s.userManager.UserByOIDCIdentity(claims.Issuer, claims.Subject)
	if err == nil {
		if u.Provisioned {
			// Provisioned users are config-file managed; an external identity must not silently
			// take one over through a binding. This should be unreachable (no binding is created
			// for provisioned users), but keep the guard explicit.
			return nil, errHTTPBadRequestOIDCCallbackFailed
		}
		return u, nil
	} else if !errors.Is(err, user.ErrUserNotFound) {
		return nil, err
	}
	// First login for this identity. Provisioning requires the same switch as password signup;
	// otherwise the identity provider alone could create accounts on a locked-down server.
	if !s.config.EnableSignup {
		logvr(v, r).Tag(tagAccount).Debug("OIDC first login refused: signup disabled")
		return nil, errHTTPBadRequestSignupNotEnabled
	}
	if d := v.AccountActionAllowed(); !d.OK {
		return nil, errHTTPTooManyRequestsLimitAccountActions.WithLimitDecision(d)
	}
	username, err := s.userManager.SuggestOIDCUsername(claims.Email, claims.Subject)
	if err != nil {
		return nil, err
	}
	newUser, err := s.userManager.CreateOIDCUser(&user.OIDCCreateUserParams{
		Username: username,
		Issuer:   claims.Issuer,
		Subject:  claims.Subject,
		Email:    claims.Email,
	})
	if err != nil {
		if errors.Is(err, user.ErrOIDCIdentityExists) {
			// Raced with another callback for the same identity: re-resolve rather than error.
			if u2, err2 := s.userManager.UserByOIDCIdentity(claims.Issuer, claims.Subject); err2 == nil {
				return u2, nil
			}
			return nil, errHTTPConflictOIDCIdentityBound
		} else if errors.Is(err, user.ErrUserExists) {
			// Username collision despite the random suffix; retry once with a fresh suggestion.
			username, err = s.userManager.SuggestOIDCUsername(claims.Email, claims.Subject)
			if err != nil {
				return nil, err
			}
			newUser, err = s.userManager.CreateOIDCUser(&user.OIDCCreateUserParams{
				Username: username,
				Issuer:   claims.Issuer,
				Subject:  claims.Subject,
				Email:    claims.Email,
			})
			if err != nil {
				return nil, err
			}
		} else if errors.Is(err, user.ErrInvalidArgument) {
			return nil, errHTTPBadRequestInvalidUsername
		} else {
			return nil, err
		}
	}
	v.AccountActionPerformed()
	logvr(v, r).Tag(tagAccount).
		Fields(log.Context{"user_name": newUser.Name, "oidc_subject": claims.Subject}).
		Info("Provisioned local account %s for first OIDC login", newUser.Name)
	return newUser, nil
}

// verifyOIDCPKCECookie extracts and cross-checks the PKCE verifier from the login cookie. The
// cookie packs "<state>:<verifier>"; the state component must equal the callback's state query
// parameter, binding the verifier to this exact login attempt.
func (s *Server) verifyOIDCPKCECookie(r *http.Request, state string) (string, error) {
	cookie, err := r.Cookie(oidcLoginStateCookieName)
	if err != nil || cookie.Value == "" {
		return "", err
	}
	parts := strings.SplitN(cookie.Value, ":", 2)
	if len(parts) != 2 || parts[0] != state || parts[1] == "" {
		return "", errors.New("oidc: pkce cookie does not match state")
	}
	return parts[1], nil
}

// sanitizeOIDCRedirect restricts the optional post-login redirect to same-origin relative paths,
// so the start endpoint cannot be turned into an open redirector. Empty means "use the default".
func (s *Server) sanitizeOIDCRedirect(raw string) (string, error) {
	if raw == "" {
		return oidcDefaultRedirect, nil
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", errHTTPBadRequestOIDCRedirectInvalid
	}
	if parsed.IsAbs() || strings.HasPrefix(raw, "//") || parsed.Host != "" {
		return "", errHTTPBadRequestOIDCRedirectInvalid
	}
	if !strings.HasPrefix(parsed.Path, "/") {
		return "", errHTTPBadRequestOIDCRedirectInvalid
	}
	return raw, nil
}

// oidcCookieSecure marks the login cookie Secure when the server is hosted on HTTPS. The cookie
// is still HttpOnly and SameSite=Lax over HTTP for local testing.
func (s *Server) oidcCookieSecure() bool {
	return strings.HasPrefix(strings.ToLower(s.config.BaseURL), "https://")
}

// hashOIDCValue returns the hex SHA-256 digest of an OIDC state/verifier token. Both are
// high-entropy random strings, so an unsalted fast hash is sufficient (same reasoning as the
// magic-link tokens); only hashes are persisted.
func hashOIDCValue(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
