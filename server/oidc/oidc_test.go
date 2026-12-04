package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	gojose "github.com/go-jose/go-jose/v4"
	gojwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
)

const (
	testClientID     = "ntfy-test-client"
	testClientSecret = "ntfy-test-secret"
	testSubjectOne   = "user-subject-001"
	testSubjectTwo   = "user-subject-002"
	testSharedEmail  = "employee@company.example"
)

// fakeIdP is a minimal but real OpenID Connect provider: it serves discovery, JWKS and a token
// endpoint, signs ID tokens with an RSA key, and records what it received. It is the "fake
// discovery endpoint" the acceptance tests run against.
type fakeIdP struct {
	server      *httptest.Server
	signer      gojose.Signer
	key         *rsa.PrivateKey
	keyID       string
	issuer      string
	tokenCalls  int
	lastBody    url.Values
	failToken   bool             // When true, the token endpoint returns 500 (provider unreachable-ish)
	wrongIssuer string           // When set, ID tokens carry this issuer instead of the discovery issuer
	nextNonce   string           // Nonce to embed in the next issued ID token (set per test case)
	nextSubject string           // Subject to embed in the next issued ID token
	nextEmail   string           // Email to embed in the next issued ID token
	customToken http.HandlerFunc // When set, replaces the default token handler
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	idp := &fakeIdP{
		key:   key,
		keyID: "test-key-1",
	}
	signer, err := gojose.NewSigner(gojose.SigningKey{
		Algorithm: gojose.RS256,
		Key:       key,
	}, &gojose.SignerOptions{ExtraHeaders: map[gojose.HeaderKey]any{
		gojose.HeaderKey("kid"): idp.keyID,
	}})
	require.NoError(t, err)
	idp.signer = signer

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", idp.handleDiscovery)
	mux.HandleFunc("/keys", idp.handleJWKS)
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if idp.customToken != nil {
			idp.customToken(w, r)
			return
		}
		idp.handleToken(w, r)
	})
	idp.server = httptest.NewServer(mux)
	t.Cleanup(idp.server.Close)
	idp.issuer = idp.server.URL
	idp.nextSubject = testSubjectOne
	idp.nextEmail = testSharedEmail
	return idp
}

func (f *fakeIdP) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"issuer":                                f.issuer,
		"authorization_endpoint":                f.issuer + "/authorize",
		"token_endpoint":                        f.issuer + "/token",
		"jwks_uri":                              f.issuer + "/keys",
		"userinfo_endpoint":                     f.issuer + "/userinfo",
		"id_token_signing_alg_values_supported": []string{"RS256"},
	})
}

func (f *fakeIdP) handleJWKS(w http.ResponseWriter, r *http.Request) {
	jwk := gojose.JSONWebKey{Key: f.key.Public(), KeyID: f.keyID, Use: "sig", Algorithm: "RS256"}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(gojose.JSONWebKeySet{Keys: []gojose.JSONWebKey{jwk}})
}

func (f *fakeIdP) handleToken(w http.ResponseWriter, r *http.Request) {
	f.tokenCalls++
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	f.lastBody = r.Form
	if f.failToken {
		http.Error(w, "provider failure", http.StatusInternalServerError)
		return
	}
	idToken, err := f.signedIDToken(idTokenInput{
		subject: f.nextSubject,
		email:   f.nextEmail,
		nonce:   f.nextNonce,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"access_token": "access-abc",
		"token_type":   "Bearer",
		"expires_in":   60,
		"id_token":     idToken,
	})
}

type idTokenInput struct {
	subject string
	email   string
	nonce   string
}

// signedIDToken builds a signed ID token. Issuer/audience/expiry follow OIDC conventions.
func (f *fakeIdP) signedIDToken(in idTokenInput) (string, error) {
	issuer := f.issuer
	if f.wrongIssuer != "" {
		issuer = f.wrongIssuer
	}
	claims := map[string]any{
		"iss":            issuer,
		"aud":            testClientID,
		"sub":            in.subject,
		"nonce":          in.nonce,
		"email":          in.email,
		"email_verified": true,
		"iat":            time.Now().Unix(),
		"exp":            time.Now().Add(time.Hour).Unix(),
	}
	return gojwt.Signed(f.signer).Claims(claims).Serialize()
}

func (f *fakeIdP) signedIDTokenCustom(t *testing.T, mutate func(claims map[string]any)) string {
	t.Helper()
	claims := map[string]any{
		"iss":            f.issuer,
		"aud":            testClientID,
		"sub":            testSubjectOne,
		"nonce":          "ignored",
		"email":          testSharedEmail,
		"email_verified": true,
		"iat":            time.Now().Unix(),
		"exp":            time.Now().Add(time.Hour).Unix(),
	}
	mutate(claims)
	raw, err := gojwt.Signed(f.signer).Claims(claims).Serialize()
	require.NoError(t, err)
	return raw
}

func testConfig(idp *fakeIdP) *Config {
	return &Config{
		Issuer:       idp.issuer,
		ClientID:     testClientID,
		ClientSecret: testClientSecret,
		RedirectURL:  idp.issuer + "/v1/account/oidc/callback",
		HTTPTimeout:  5 * time.Second,
	}
}

func TestOIDC_DiscoveryAndStartLogin(t *testing.T) {
	idp := newFakeIdP(t)
	client, err := NewClient(context.Background(), testConfig(idp))
	require.NoError(t, err)
	require.Equal(t, idp.issuer, client.Issuer())

	start, err := client.StartLogin()
	require.NoError(t, err)
	require.NotEmpty(t, start.AuthURL)
	require.NotEmpty(t, start.State)
	require.NotEmpty(t, start.Nonce)
	require.NotEmpty(t, start.CodeVerifier)

	parsed, err := url.Parse(start.AuthURL)
	require.NoError(t, err)
	q := parsed.Query()
	require.Equal(t, testClientID, q.Get("client_id"))
	require.Equal(t, "code", q.Get("response_type"))
	require.Equal(t, start.State, q.Get("state"))
	require.Equal(t, "S256", q.Get("code_challenge_method"))
	require.NotEmpty(t, q.Get("code_challenge"))
	require.Equal(t, start.Nonce, q.Get("nonce"))
	require.Contains(t, q.Get("scope"), "openid")
	require.Contains(t, q.Get("scope"), "email")
}

func TestOIDC_DiscoveryFailure_BadIssuer(t *testing.T) {
	// A discovery endpoint that answers non-200 must surface as ErrDiscoveryFailed, and never
	// produce a working client.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer bad.Close()
	_, err := NewClient(context.Background(), &Config{
		Issuer:       bad.URL,
		ClientID:     testClientID,
		ClientSecret: testClientSecret,
		RedirectURL:  bad.URL + "/callback",
	})
	require.ErrorIs(t, err, ErrDiscoveryFailed)
}

func TestOIDC_DiscoveryFailure_Unreachable(t *testing.T) {
	// Nothing listens on this closed server: discovery must fail cleanly, not panic.
	dead := httptest.NewServer(http.NewServeMux())
	dead.Close()
	_, err := NewClient(context.Background(), &Config{
		Issuer:       dead.URL,
		ClientID:     testClientID,
		ClientSecret: testClientSecret,
		RedirectURL:  dead.URL + "/callback",
		HTTPTimeout:  2 * time.Second,
	})
	require.ErrorIs(t, err, ErrDiscoveryFailed)
}

func TestOIDC_DiscoveryFailure_IssuerMismatch(t *testing.T) {
	// The discovery document claims a different issuer than the URL it was fetched from.
	// go-oidc must reject it, so a spoofed discovery endpoint cannot impersonate another issuer.
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer":         "https://evil.example.com",
			"token_endpoint": "https://evil.example.com/token",
			"jwks_uri":       "https://evil.example.com/keys",
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	_, err := NewClient(context.Background(), &Config{
		Issuer:       srv.URL,
		ClientID:     testClientID,
		ClientSecret: testClientSecret,
		RedirectURL:  srv.URL + "/callback",
	})
	require.Error(t, err)
}

func TestOIDC_CompleteLogin_HappyPath(t *testing.T) {
	idp := newFakeIdP(t)
	client, err := NewClient(context.Background(), testConfig(idp))
	require.NoError(t, err)
	start, err := client.StartLogin()
	require.NoError(t, err)
	idp.nextNonce = start.Nonce // The fake IdP echoes the nonce our login started with

	// Simulate the provider's redirect back to the callback.
	claims, err := client.CompleteLogin(context.Background(), "auth-code-123", start.State, start.CodeVerifier, start.Nonce)
	require.NoError(t, err)
	require.Equal(t, idp.issuer, claims.Issuer)
	require.Equal(t, testSubjectOne, claims.Subject)
	require.Equal(t, testSharedEmail, claims.Email)
	require.Equal(t, start.Nonce, claims.Nonce)

	// PKCE verifier was presented to the token endpoint
	require.Equal(t, start.CodeVerifier, idp.lastBody.Get("code_verifier"))
	require.Equal(t, "auth-code-123", idp.lastBody.Get("code"))
}

func TestOIDC_CompleteLogin_NonceMismatch(t *testing.T) {
	idp := newFakeIdP(t)
	client, err := NewClient(context.Background(), testConfig(idp))
	require.NoError(t, err)
	start, err := client.StartLogin()
	require.NoError(t, err)
	idp.nextNonce = "nonce-the-provider-actually-signed"

	// The callback expects the nonce from our state row, but the token carries a different one.
	_, err = client.CompleteLogin(context.Background(), "code", start.State, start.CodeVerifier, start.Nonce)
	require.ErrorIs(t, err, ErrInvalidNonce)
}

func TestOIDC_CompleteLogin_TokenIssuerMismatch(t *testing.T) {
	idp := newFakeIdP(t)
	client, err := NewClient(context.Background(), testConfig(idp))
	require.NoError(t, err)
	start, err := client.StartLogin()
	require.NoError(t, err)

	idp.wrongIssuer = "https://another-issuer.example.com"
	idp.nextNonce = start.Nonce
	_, err = client.CompleteLogin(context.Background(), "code", start.State, start.CodeVerifier, start.Nonce)
	require.Error(t, err)
	// go-oidc rejects the token at verification; our wrapper maps it to ErrVerification
	require.ErrorIs(t, err, ErrVerification)
}

func TestOIDC_CompleteLogin_ExpiredIDToken(t *testing.T) {
	idp := newFakeIdP(t)
	client, err := NewClient(context.Background(), testConfig(idp))
	require.NoError(t, err)
	start, err := client.StartLogin()
	require.NoError(t, err)

	// The fake IdP returns an ID token whose exp is in the past. Signature, issuer and audience
	// are all valid -- only the expiry is wrong, which the verifier must reject.
	expired := idp.signedIDTokenCustom(t, func(claims map[string]any) {
		claims["nonce"] = start.Nonce
		claims["iat"] = time.Now().Add(-2 * time.Hour).Unix()
		claims["exp"] = time.Now().Add(-time.Hour).Unix()
	})
	idp.customToken = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"id_token": expired, "access_token": "access-abc", "token_type": "Bearer"})
	}
	_, err = client.CompleteLogin(context.Background(), "code", start.State, start.CodeVerifier, start.Nonce)
	require.ErrorIs(t, err, ErrVerification)
}

func TestOIDC_CompleteLogin_ProviderUnreachable(t *testing.T) {
	idp := newFakeIdP(t)
	client, err := NewClient(context.Background(), testConfig(idp))
	require.NoError(t, err)
	start, err := client.StartLogin()
	require.NoError(t, err)

	idp.failToken = true
	_, err = client.CompleteLogin(context.Background(), "code", start.State, start.CodeVerifier, start.Nonce)
	require.ErrorIs(t, err, ErrExchangeFailed)
}

func TestOIDC_CompleteLogin_WrongAudience(t *testing.T) {
	idp := newFakeIdP(t)
	client, err := NewClient(context.Background(), testConfig(idp))
	require.NoError(t, err)
	start, err := client.StartLogin()
	require.NoError(t, err)

	wrongAud := idp.signedIDTokenCustom(t, func(claims map[string]any) {
		claims["nonce"] = start.Nonce
		claims["aud"] = "some-other-client"
	})
	idp.customToken = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"id_token": wrongAud, "access_token": "access-abc", "token_type": "Bearer"})
	}
	_, err = client.CompleteLogin(context.Background(), "code", start.State, start.CodeVerifier, start.Nonce)
	require.ErrorIs(t, err, ErrVerification)
}

func TestOIDC_CompleteLogin_InvalidArguments(t *testing.T) {
	idp := newFakeIdP(t)
	client, err := NewClient(context.Background(), testConfig(idp))
	require.NoError(t, err)
	_, err = client.CompleteLogin(context.Background(), "", "state", "verifier", "nonce")
	require.ErrorIs(t, err, ErrInvalidState)
}

func TestOIDC_NewClient_IncompleteConfig(t *testing.T) {
	_, err := NewClient(context.Background(), &Config{Issuer: "https://x"})
	require.Error(t, err)
	_, err = NewClient(context.Background(), nil)
	require.Error(t, err)
	require.False(t, (&Config{}).Enabled())
	require.True(t, testConfig(newFakeIdP(t)).Enabled())
}

// Ensure the package compiles its error sentinel usage in the server layer's expected shape.
func TestOIDC_ErrorSentinels(t *testing.T) {
	require.NotEmpty(t, fmt.Sprint(ErrInvalidState, ErrInvalidNonce, ErrInvalidIssuer, ErrMissingIDToken, ErrDiscoveryFailed, ErrExchangeFailed, ErrVerification))
}
