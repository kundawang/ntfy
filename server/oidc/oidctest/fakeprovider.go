// Package oidctest provides a minimal in-process OpenID Connect provider for tests: it serves
// discovery, JWKS and token endpoints and signs ID tokens with an RSA key. Production code never
// imports this package.
package oidctest

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	gojose "github.com/go-jose/go-jose/v4"
	gojwt "github.com/go-jose/go-jose/v4/jwt"
)

// FakeProvider is a running fake identity provider.
type FakeProvider struct {
	Server        *httptest.Server
	Issuer        string
	KeyID         string
	TokenCalls    int
	LastTokenForm url.Values
	FailToken     bool // When true, the token endpoint answers 500

	key    *rsa.PrivateKey
	signer gojose.Signer
	next   IDTokenSpec
	custom http.HandlerFunc
}

// IDTokenSpec controls the ID token issued by the next token-endpoint call.
type IDTokenSpec struct {
	Subject       string
	Email         string
	Nonce         string
	Expired       bool
	WrongAudience string // When non-empty, overrides the audience claim
	WrongIssuer   string // When non-empty, overrides the issuer claim
}

// NewFakeProvider starts a fake OIDC provider and registers its shutdown on t.Cleanup.
func NewFakeProvider(t *testing.T, clientID string) *FakeProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &FakeProvider{key: key, KeyID: "test-key-1"}
	signer, err := gojose.NewSigner(gojose.SigningKey{Algorithm: gojose.RS256, Key: key},
		&gojose.SignerOptions{ExtraHeaders: map[gojose.HeaderKey]any{gojose.HeaderKey("kid"): p.KeyID}})
	if err != nil {
		t.Fatal(err)
	}
	p.signer = signer

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                p.Issuer,
			"authorization_endpoint":                p.Issuer + "/authorize",
			"token_endpoint":                        p.Issuer + "/token",
			"jwks_uri":                              p.Issuer + "/keys",
			"userinfo_endpoint":                     p.Issuer + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		jwk := gojose.JSONWebKey{Key: key.Public(), KeyID: p.KeyID, Use: "sig", Algorithm: "RS256"}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(gojose.JSONWebKeySet{Keys: []gojose.JSONWebKey{jwk}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if p.custom != nil {
			p.custom(w, r)
			return
		}
		p.TokenCalls++
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		p.LastTokenForm = r.Form
		if p.FailToken {
			http.Error(w, "provider failure", http.StatusInternalServerError)
			return
		}
		raw, err := p.signedToken(clientID, p.next)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"access_token": "fake-access-token",
			"token_type":   "Bearer",
			"expires_in":   60,
			"id_token":     raw,
		})
	})
	p.Server = httptest.NewServer(mux)
	t.Cleanup(p.Server.Close)
	p.Issuer = p.Server.URL
	return p
}

// SetNextToken configures the ID token returned by the next token-endpoint call.
func (p *FakeProvider) SetNextToken(spec IDTokenSpec) {
	p.next = spec
}

func (p *FakeProvider) signedToken(audience string, spec IDTokenSpec) (string, error) {
	issuer := p.Issuer
	if spec.WrongIssuer != "" {
		issuer = spec.WrongIssuer
	}
	aud := audience
	if spec.WrongAudience != "" {
		aud = spec.WrongAudience
	}
	now := time.Now()
	exp := now.Add(time.Hour)
	iat := now
	if spec.Expired {
		exp = now.Add(-time.Hour)
		iat = now.Add(-2 * time.Hour)
	}
	claims := map[string]any{
		"iss":            issuer,
		"aud":            aud,
		"sub":            spec.Subject,
		"nonce":          spec.Nonce,
		"email":          spec.Email,
		"email_verified": true,
		"iat":            iat.Unix(),
		"exp":            exp.Unix(),
	}
	return gojwt.Signed(p.signer).Claims(claims).Serialize()
}
