// Package oidc implements the OpenID Connect authorization-code login used to bind a company
// identity provider to local ntfy accounts. It wraps github.com/coreos/go-oidc (discovery,
// JWKS, ID token verification) and golang.org/x/oauth2 (the code exchange), behind a small
// Client interface so the server can be tested against a fake identity provider.
//
// Security properties enforced here:
//   - The issuer is discovered from the configured issuer URL only; the discovery document's
//     issuer must match it exactly, and every verified ID token must carry the same issuer.
//   - A random, single-use state token (CSRF) and a random nonce are minted per login. The
//     callback rejects unknown/expired/replayed state, and the ID token nonce must equal the
//     nonce stored with the state.
//   - The ID token signature is checked against the provider's JWKS, its audience against the
//     configured client ID, and its expiry against the current time.
//   - PKCE (S256) is used on every flow, so a code intercepted without the verifier cannot be
//     exchanged.
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Config is the static, file-provided OIDC configuration. Zero values mean OIDC is disabled.
type Config struct {
	Issuer       string        // Issuer URL, e.g. https://login.example.com/realms/company
	ClientID     string        // OAuth2 client ID registered with the provider
	ClientSecret string        // OAuth2 client secret (confidential client)
	RedirectURL  string        // Absolute callback URL, e.g. https://ntfy.example.com/v1/account/oidc/callback
	Scopes       []string      // Extra scopes beyond "openid"; "profile"/"email" are added by default
	HTTPTimeout  time.Duration // Bound on discovery, token exchange and JWKS calls; zero uses a default
}

// Enabled reports whether OIDC login is configured. All fields except the optional scopes are
// required; NewClient rejects incomplete configurations anyway, this is the cheap UI check.
func (c *Config) Enabled() bool {
	return c != nil && c.Issuer != "" && c.ClientID != "" && c.ClientSecret != "" && c.RedirectURL != ""
}

// LoginStart is everything the HTTP layer needs to redirect the browser to the provider.
type LoginStart struct {
	AuthURL      string // Full authorization endpoint URL, with all parameters
	State        string // Opaque state token; persisted (hashed) by the caller before redirecting
	Nonce        string // Opaque nonce; persisted with the state, compared against the ID token
	CodeVerifier string // PKCE verifier; persisted (hashed) with the state
}

// Claims is the verified subset of an ID token the server relies on. Subject and Issuer identify
// the account binding; Email is informational and never participates in account lookup.
type Claims struct {
	Issuer  string
	Subject string
	Email   string
	Nonce   string
}

// Client runs the two legs of the authorization-code flow against one issuer.
type Client interface {
	// StartLogin builds the provider redirect URL and the random state/nonce/PKCE material.
	StartLogin() (*LoginStart, error)
	// CompleteLogin exchanges the authorization code (proving PKCE possession), verifies the
	// returned ID token (issuer, audience, signature, expiry) and checks the nonce against the
	// expected value. It never resolves a local account -- that is the caller's job.
	CompleteLogin(ctx context.Context, code, state, codeVerifier, expectedNonce string) (*Claims, error)
	// Issuer returns the configured, discovery-verified issuer string.
	Issuer() string
}

// ErrInvalidState and the other sentinel errors let the HTTP layer map failures to stable
// responses without leaking provider internals.
var (
	ErrInvalidState    = errors.New("oidc: invalid or expired login state")
	ErrInvalidNonce    = errors.New("oidc: id token nonce does not match")
	ErrInvalidIssuer   = errors.New("oidc: id token issuer does not match configured issuer")
	ErrMissingIDToken  = errors.New("oidc: token response did not contain an id_token")
	ErrDiscoveryFailed = errors.New("oidc: identity provider discovery failed")
	ErrExchangeFailed  = errors.New("oidc: authorization code exchange failed")
	ErrVerification    = errors.New("oidc: id token verification failed")
)

const (
	defaultHTTPTimeout = 15 * time.Second
	stateNonceLength   = 32 // Random bytes; base64url-encoded -> 43 characters
)

// client is the production Client, backed by go-oidc and oauth2.
type client struct {
	config   *Config
	provider *gooidc.Provider
	oauth    *oauth2.Config
	http     *http.Client
}

// NewClient performs OIDC discovery against config.Issuer and builds a Client. Discovery
// failure (a bogus or unreachable discovery endpoint) returns an error wrapped around
// ErrDiscoveryFailed, so a misconfigured or down identity provider fails at startup/config
// reload rather than at the first user login.
func NewClient(ctx context.Context, config *Config) (Client, error) {
	if config == nil || !config.Enabled() {
		return nil, errors.New("oidc: incomplete configuration")
	}
	if _, err := url.Parse(config.RedirectURL); err != nil {
		return nil, fmt.Errorf("oidc: invalid redirect URL: %w", err)
	}
	timeout := config.HTTPTimeout
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	httpClient := &http.Client{Timeout: timeout}
	discoveryCtx := gooidc.ClientContext(ctx, httpClient)
	provider, err := gooidc.NewProvider(discoveryCtx, config.Issuer)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDiscoveryFailed, err)
	}
	scopes := []string{gooidc.ScopeOpenID, "profile", "email"}
	for _, scope := range config.Scopes {
		if scope != "" && !contains(scopes, scope) {
			scopes = append(scopes, scope)
		}
	}
	return &client{
		config:   config,
		provider: provider,
		http:     httpClient,
		oauth: &oauth2.Config{
			ClientID:     config.ClientID,
			ClientSecret: config.ClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  config.RedirectURL,
			Scopes:       scopes,
		},
	}, nil
}

func (c *client) Issuer() string {
	return c.config.Issuer
}

func (c *client) StartLogin() (*LoginStart, error) {
	state, err := randomURLString(stateNonceLength)
	if err != nil {
		return nil, err
	}
	nonce, err := randomURLString(stateNonceLength)
	if err != nil {
		return nil, err
	}
	verifier, err := generatePKCEVerifier()
	if err != nil {
		return nil, err
	}
	authURL := c.oauth.AuthCodeURL(state,
		gooidc.Nonce(nonce),
		oauth2.SetAuthURLParam("code_challenge", pkceChallenge(verifier)),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)
	return &LoginStart{
		AuthURL:      authURL,
		State:        state,
		Nonce:        nonce,
		CodeVerifier: verifier,
	}, nil
}

func (c *client) CompleteLogin(ctx context.Context, code, state, codeVerifier, expectedNonce string) (*Claims, error) {
	if code == "" || state == "" || codeVerifier == "" || expectedNonce == "" {
		return nil, ErrInvalidState
	}
	exchangeCtx := gooidc.ClientContext(ctx, c.http)
	oauth2Token, err := c.oauth.Exchange(exchangeCtx, code,
		oauth2.SetAuthURLParam("code_verifier", codeVerifier),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrExchangeFailed, err)
	}
	rawIDToken, ok := oauth2Token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return nil, ErrMissingIDToken
	}
	// The verifier enforces signature (via the provider's JWKS), issuer equality, audience
	// (client ID) and expiry. go-oidc compares the token's iss against the discovered issuer.
	verifier := c.provider.Verifier(&gooidc.Config{ClientID: c.config.ClientID})
	idToken, err := verifier.Verify(exchangeCtx, rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrVerification, err)
	}
	if idToken.Issuer != c.config.Issuer {
		// Defense in depth: go-oidc already checks iss against the discovery document's issuer,
		// and discovery itself required equality with the configured issuer. Re-check explicitly
		// so no layer's policy change can silently relax this.
		return nil, fmt.Errorf("%w: token %q, configured %q", ErrInvalidIssuer, idToken.Issuer, c.config.Issuer)
	}
	if idToken.Nonce != expectedNonce {
		return nil, fmt.Errorf("%w: token %q, expected %q", ErrInvalidNonce, idToken.Nonce, expectedNonce)
	}
	var extra struct {
		Email string `json:"email"`
	}
	if err := idToken.Claims(&extra); err != nil {
		return nil, fmt.Errorf("%w: cannot read email claim: %v", ErrVerification, err)
	}
	return &Claims{
		Issuer:  idToken.Issuer,
		Subject: idToken.Subject,
		Email:   strings.TrimSpace(extra.Email),
		Nonce:   idToken.Nonce,
	}, nil
}

// generatePKCEVerifier returns a high-entropy RFC 7636 code verifier (43..128 unreserved chars).
func generatePKCEVerifier() (string, error) {
	return randomURLString(32) // 32 bytes -> 43 base64url chars, within the RFC range
}

// pkceChallenge returns the S256 code challenge for a verifier.
func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func randomURLString(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
