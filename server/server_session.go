package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"time"

	"heckel.io/ntfy/v2/user"
)

// webSessionCookieName is the single cookie backing a token-bound browser session. Its value is
// an opaque, random session ID (user.WebSession.ID) -- never the API token itself. The cookie is
// HttpOnly so JavaScript (and any XSS payload) cannot read it, and is not persisted by the server
// anywhere except as part of the normal request/response handling.
const webSessionCookieName = "ntfy_session"

// webSessionCookie builds the session cookie. Secure is set whenever the server terminates TLS
// itself or runs behind a TLS-terminating proxy (see config); without it, local plain-HTTP dev
// setups could not use sessions at all. SameSite=Lax lets the cookie ride top-level navigations
// while withholding it from cross-site POSTs. The MaxAge matches the session's own expiry.
func (s *Server) webSessionCookie(session *user.WebSession) *http.Cookie {
	maxAge := int(session.Expires.Sub(time.Now()).Seconds())
	if maxAge < 0 {
		maxAge = 0
	}
	return &http.Cookie{
		Name:     webSessionCookieName,
		Value:    session.ID,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.sessionCookiesSecure(),
		SameSite: http.SameSiteLaxMode,
	}
}

// clearWebSessionCookie overwrites the cookie with an already-expired, value-less one, so the
// browser drops it on logout or when the session was found invalid.
func (s *Server) clearWebSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     webSessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.sessionCookiesSecure(),
		SameSite: http.SameSiteLaxMode,
	})
}

// sessionCookiesSecure reports whether session cookies should carry the Secure flag. TLS is
// assumed when the server listens on HTTPS itself or when it is explicitly placed behind a
// TLS-terminating proxy.
func (s *Server) sessionCookiesSecure() bool {
	return s.config.ListenHTTPS != "" || s.config.BehindProxy
}

// readSessionCookie returns the raw session ID from the cookie, or "" if no usable cookie is
// present. The ID is only ever used as a lookup key; it is never logged or placed in a URL.
func readSessionCookie(r *http.Request) string {
	cookie, err := r.Cookie(webSessionCookieName)
	if err != nil || cookie.Value == "" {
		return ""
	}
	return cookie.Value
}

// handleAccountSessionCreate establishes a restricted browser session from an existing, valid
// API token. The request is authenticated exactly like any Bearer request (ensureUser already
// ran), so only a currently valid token succeeds. No new API token is minted and no permission is
// granted: the session is bound to this token and re-validates it on every subsequent request.
// The session ID is returned solely via an HttpOnly Set-Cookie header; the response body carries
// no secret, and the token is not echoed back.
func (s *Server) handleAccountSessionCreate(w http.ResponseWriter, r *http.Request, v *visitor) error {
	u := v.User()
	if u == nil || u.Token == "" { // Must be authenticated via a token (Bearer or token-as-Basic)
		return errHTTPUnauthorized
	}
	ip := extractIPAddress(r, s.config.BehindProxy, s.config.ProxyForwardedHeader, s.config.ProxyTrustedPrefixes)
	session, err := s.userManager.CreateWebSession(u.Token, ip)
	if err != nil {
		// Same external result as every other auth failure: do not reveal whether the token was
		// unknown, expired, or belonged to another user.
		return errHTTPUnauthorized
	}
	http.SetCookie(w, s.webSessionCookie(session))
	logvr(v, r).Tag(tagAccount).Field("session_id_hash", hashSessionID(session.ID)).Info("Created web session for user %s", u.Name)
	return s.writeJSON(w, newSuccessResponse())
}

// handleAccountSessionDelete ends the current browser session. It is idempotent: whether or not a
// valid session/cookie was presented, the cookie is cleared and the call succeeds. The bound API
// token itself is left untouched -- only the browser session is removed.
func (s *Server) handleAccountSessionDelete(w http.ResponseWriter, r *http.Request, v *visitor) error {
	if id := readSessionCookie(r); id != "" {
		if err := s.userManager.RemoveWebSession(id); err != nil {
			return err
		}
		logvr(v, r).Tag(tagAccount).Field("session_id_hash", hashSessionID(id)).Info("Deleted web session")
	}
	s.clearWebSessionCookie(w)
	return s.writeJSON(w, newSuccessResponse())
}

// hashSessionID returns a short SHA-256 digest of a session ID for log lines. The raw session ID
// (like the API token) is a bearer secret, so it is never written to a log in clear text.
func hashSessionID(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:8])
}
