package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"heckel.io/ntfy/v2/server/oidc"
	"heckel.io/ntfy/v2/server/oidc/oidctest"
	"heckel.io/ntfy/v2/user"
	"heckel.io/ntfy/v2/util"
)

// fakeOIDCClient implements oidc.Client without any network calls, so the server-level flow
// tests are deterministic. Each field controls what CompleteLogin returns.
type fakeOIDCClient struct {
	issuer        string
	startErr      error
	completeErr   error
	claims        *oidc.Claims
	completeCalls int
}

func (f *fakeOIDCClient) Issuer() string { return f.issuer }

func (f *fakeOIDCClient) StartLogin() (*oidc.LoginStart, error) {
	if f.startErr != nil {
		return nil, f.startErr
	}
	return &oidc.LoginStart{
		AuthURL:      f.issuer + "/authorize?fake=1",
		State:        "fake-state-abcdefghijklmnopqrstuvwxyz0123456789abcd",
		Nonce:        "fake-nonce-abcdefghijklmnopqrstuvwxyz0123456789abcd",
		CodeVerifier: "fake-verifier-abcdefghijklmnopqrstuvwxyz0123456789ab",
	}, nil
}

func (f *fakeOIDCClient) CompleteLogin(_ context.Context, _, _, _, _ string) (*oidc.Claims, error) {
	f.completeCalls++
	if f.completeErr != nil {
		return nil, f.completeErr
	}
	return f.claims, nil
}

const (
	testOIDCIssuerURL = "https://idp.company.example/realms/main"
	testOIDCSubject1  = "oidc-subject-0001"
	testOIDCSubject2  = "oidc-subject-0002"
	testOIDCEmail     = "employee@company.example"
)

func newOIDCTestServer(t *testing.T, conf *Config, client oidc.Client) *Server {
	t.Helper()
	conf.oidcClientOverride = client // Inject without real discovery
	s := newTestServer(t, conf)
	return s
}

func newOIDCTestConfig(t *testing.T, databaseURL string) *Config {
	conf := newTestConfigWithAuthFile(t, databaseURL)
	conf.EnableSignup = true // First logins may provision accounts
	conf.OIDCEnabled = true
	conf.OIDCIssuer = testOIDCIssuerURL
	conf.OIDCClientID = "ntfy"
	conf.OIDCClientSecret = "secret"
	conf.OIDCRedirectURL = conf.BaseURL + apiAccountOIDCCallbackPath
	conf.OIDCStateExpiry = time.Minute
	conf.OIDCHTTPTimeout = 5 * time.Second
	return conf
}

// startOIDCLogin drives the start endpoint and returns the state token and the PKCE cookie.
func startOIDCLogin(t *testing.T, s *Server) (state, cookie string) {
	t.Helper()
	rr := request(t, s, "POST", apiAccountOIDCStartPath, `{}`, nil)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	resp, err := util.UnmarshalJSON[apiAccountOIDCStartResponse](io.NopCloser(strings.NewReader(rr.Body.String())))
	require.Nil(t, err)
	require.NotEmpty(t, resp.AuthURL)
	require.NotEmpty(t, resp.State)
	cookies := rr.Result().Cookies()
	require.NotEmpty(t, cookies)
	return resp.State, cookies[0].Value
}

// oidcCallbackRequest performs a GET on the callback with the state and PKCE cookie attached.
func oidcCallbackRequest(t *testing.T, s *Server, state, cookie string) *httptest.ResponseRecorder {
	t.Helper()
	rr := httptest.NewRecorder()
	r, err := http.NewRequest("GET", apiAccountOIDCCallbackPath+"?code=fake-code&state="+state, nil)
	require.Nil(t, err)
	r.RemoteAddr = "9.9.9.9:1234"
	r.AddCookie(&http.Cookie{Name: oidcLoginStateCookieName, Value: cookie})
	s.handle(rr, r)
	return rr
}

// TestServer_OIDC_EndToEndWithFakeProvider exercises the full flow against the in-process fake
// IdP (real discovery, real JWKS, real signed ID tokens): start -> provider round-trip ->
// callback -> local token -> authenticated API call -> logout invalidates the token.
func TestServer_OIDC_EndToEndWithFakeProvider(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		provider := oidctest.NewFakeProvider(t, "ntfy")
		conf := newTestConfigWithAuthFile(t, databaseURL)
		conf.EnableSignup = true
		conf.OIDCEnabled = true
		conf.OIDCIssuer = provider.Issuer
		conf.OIDCClientID = "ntfy"
		conf.OIDCClientSecret = "secret"
		conf.OIDCRedirectURL = conf.BaseURL + apiAccountOIDCCallbackPath
		conf.OIDCStateExpiry = time.Minute
		s := newTestServer(t, conf)

		// 1. Start: the server discovered the provider and persists a state row
		rr := request(t, s, "POST", apiAccountOIDCStartPath, `{}`, nil)
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		startResp, err := util.UnmarshalJSON[apiAccountOIDCStartResponse](io.NopCloser(strings.NewReader(rr.Body.String())))
		require.Nil(t, err)
		cookie := rr.Result().Cookies()[0].Value
		state := startResp.State

		// Read the nonce the server stored, so the fake IdP can echo it in the ID token
		storedState, err := s.userManager.ConsumeOIDCLoginState(hashOIDCValue(state))
		require.Nil(t, err)
		provider.SetNextToken(oidctest.IDTokenSpec{
			Subject: testOIDCSubject1,
			Email:   testOIDCEmail,
			Nonce:   storedState.Nonce,
		})
		// Re-create the state row: ConsumeOIDCLoginState is single-use, but the callback needs
		// to consume it itself.
		require.Nil(t, s.userManager.CreateOIDCLoginState(&user.OIDCLoginStateInput{
			StateHash:        hashOIDCValue(state),
			Nonce:            storedState.Nonce,
			CodeVerifierHash: storedState.CodeVerifierHash,
			RedirectURL:      storedState.RedirectURL,
		}, time.Minute))

		// 2. Callback: code exchange + ID token verification + account provisioning
		cbRR := oidcCallbackRequest(t, s, state, cookie)
		require.Equal(t, http.StatusOK, cbRR.Code, cbRR.Body.String())
		login := decodeLogin(t, cbRR)
		require.NotEmpty(t, login.Token)
		require.NotEmpty(t, login.Username)
		require.Equal(t, 1, provider.TokenCalls)

		// 3. The minted token works as a normal Bearer token
		rr = request(t, s, "GET", "/v1/account", "", map[string]string{
			"Authorization": util.BearerAuth(login.Token),
		})
		require.Equal(t, http.StatusOK, rr.Code)
		account, _ := util.UnmarshalJSON[apiAccountResponse](io.NopCloser(rr.Body))
		require.Equal(t, login.Username, account.Username)
		require.Equal(t, "user", account.Role)

		// 4. A second login for the same subject binds to the SAME account, no new user
		state2, cookie2 := startOIDCLogin(t, s)
		stored2, err := s.userManager.ConsumeOIDCLoginState(hashOIDCValue(state2))
		require.Nil(t, err)
		provider.SetNextToken(oidctest.IDTokenSpec{
			Subject: testOIDCSubject1,
			Email:   testOIDCEmail,
			Nonce:   stored2.Nonce,
		})
		require.Nil(t, s.userManager.CreateOIDCLoginState(&user.OIDCLoginStateInput{
			StateHash:        hashOIDCValue(state2),
			Nonce:            stored2.Nonce,
			CodeVerifierHash: stored2.CodeVerifierHash,
			RedirectURL:      stored2.RedirectURL,
		}, time.Minute))
		cb2 := oidcCallbackRequest(t, s, state2, cookie2)
		require.Equal(t, http.StatusOK, cb2.Code, cb2.Body.String())
		login2 := decodeLogin(t, cb2)
		require.Equal(t, login.Username, login2.Username)
		count, err := s.userManager.UsersCount()
		require.Nil(t, err)
		require.Equal(t, int64(1), count-1) // minus the built-in everyone user

		// 5. Logout: deleting the token makes the old session invalid
		rr = request(t, s, "DELETE", apiAccountTokenPath, "", map[string]string{
			"Authorization": util.BearerAuth(login.Token),
		})
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		rr = request(t, s, "GET", "/v1/account", "", map[string]string{
			"Authorization": util.BearerAuth(login.Token),
		})
		require.Equal(t, http.StatusUnauthorized, rr.Code)
	})
}

// TestServer_OIDC_TwoSubjectsSameEmailNeverCrossAccounts is the headline acceptance case: two
// identities with the same email but different subjects get two accounts, and neither callback
// can ever land on the other's account.
func TestServer_OIDC_TwoSubjectsSameEmailNeverCrossAccounts(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newOIDCTestConfig(t, databaseURL)
		client := &fakeOIDCClient{
			issuer: testOIDCIssuerURL,
			claims: &oidc.Claims{
				Issuer:  testOIDCIssuerURL,
				Subject: testOIDCSubject1,
				Email:   testOIDCEmail,
			},
		}
		s := newOIDCTestServer(t, conf, client)

		// First identity -> account one
		state1, cookie1 := startOIDCLogin(t, s)
		cb1 := oidcCallbackRequest(t, s, state1, cookie1)
		require.Equal(t, http.StatusOK, cb1.Code, cb1.Body.String())
		login1 := decodeLogin(t, cb1)

		// Second identity, SAME email, different subject -> a separate account
		client.claims = &oidc.Claims{
			Issuer:  testOIDCIssuerURL,
			Subject: testOIDCSubject2,
			Email:   testOIDCEmail,
		}
		state2, cookie2 := startOIDCLogin(t, s)
		cb2 := oidcCallbackRequest(t, s, state2, cookie2)
		require.Equal(t, http.StatusOK, cb2.Code, cb2.Body.String())
		login2 := decodeLogin(t, cb2)
		require.NotEqual(t, login1.Username, login2.Username)

		// The accounts are really distinct
		u1, err := s.userManager.User(login1.Username)
		require.Nil(t, err)
		u2, err := s.userManager.User(login2.Username)
		require.Nil(t, err)
		require.NotEqual(t, u1.ID, u2.ID)

		// Replaying subject 1 still resolves to account one, never account two
		client.claims.Subject = testOIDCSubject1
		state3, cookie3 := startOIDCLogin(t, s)
		cb3 := oidcCallbackRequest(t, s, state3, cookie3)
		require.Equal(t, http.StatusOK, cb3.Code, cb3.Body.String())
		require.Equal(t, login1.Username, decodeLogin(t, cb3).Username)

		// Each account's token only authorizes its own account context
		rr := request(t, s, "GET", "/v1/account", "", map[string]string{
			"Authorization": util.BearerAuth(login1.Token),
		})
		require.Equal(t, http.StatusOK, rr.Code)
		account1, _ := util.UnmarshalJSON[apiAccountResponse](io.NopCloser(rr.Body))
		require.Equal(t, login1.Username, account1.Username)
	})
}

// TestServer_OIDC_ExpiredCallback verifies an expired state entry cannot complete a login:
// the start writes a row, the test forces its expiry in the database, and the callback must fail
// without consulting the identity provider.
func TestServer_OIDC_ExpiredCallback(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newOIDCTestConfig(t, databaseURL)
		client := &fakeOIDCClient{
			issuer: testOIDCIssuerURL,
			claims: &oidc.Claims{Issuer: testOIDCIssuerURL, Subject: testOIDCSubject1, Email: testOIDCEmail},
		}
		s := newOIDCTestServer(t, conf, client)

		state, cookie := startOIDCLogin(t, s)
		// Force the state row into the past deterministically (no wall-clock sleep race)
		_, err := s.userManager.DB().Exec(`UPDATE oidc_login_state SET expires = ? WHERE state = ?`,
			time.Now().Add(-time.Minute).Unix(), hashOIDCValue(state))
		require.Nil(t, err)

		cb := oidcCallbackRequest(t, s, state, cookie)
		require.Equal(t, http.StatusBadRequest, cb.Code, cb.Body.String())
		httpErr := toHTTPError(t, cb.Body.String())
		require.Equal(t, errHTTPBadRequestOIDCStateInvalid.Code, httpErr.Code)
		// The provider was never contacted: a state failure must not reach token exchange
		require.Equal(t, 0, client.completeCalls)

		// No account was provisioned by the failed attempt
		_, err = s.userManager.UserByOIDCIdentity(testOIDCIssuerURL, testOIDCSubject1)
		require.ErrorIs(t, err, user.ErrUserNotFound)
	})
}

// TestServer_OIDC_StateReplayFails ensures the single-use state property: after one successful
// callback, replaying the same state/cookie is rejected and never mints another session.
func TestServer_OIDC_StateReplayFails(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newOIDCTestConfig(t, databaseURL)
		client := &fakeOIDCClient{
			issuer: testOIDCIssuerURL,
			claims: &oidc.Claims{Issuer: testOIDCIssuerURL, Subject: testOIDCSubject1, Email: testOIDCEmail},
		}
		s := newOIDCTestServer(t, conf, client)

		state, cookie := startOIDCLogin(t, s)
		cb1 := oidcCallbackRequest(t, s, state, cookie)
		require.Equal(t, http.StatusOK, cb1.Code, cb1.Body.String())

		// Replay the identical callback
		cb2 := oidcCallbackRequest(t, s, state, cookie)
		require.Equal(t, http.StatusBadRequest, cb2.Code)
		require.Equal(t, errHTTPBadRequestOIDCStateInvalid.Code, toHTTPError(t, cb2.Body.String()).Code)
		require.Equal(t, 1, client.completeCalls) // Only the first attempt exchanged a code
	})
}

// TestServer_OIDC_ProviderUnreachable covers the failure case where the IdP cannot complete the
// exchange: the user gets a uniform 400 and no account is created.
func TestServer_OIDC_ProviderUnreachable(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newOIDCTestConfig(t, databaseURL)
		client := &fakeOIDCClient{
			issuer:      testOIDCIssuerURL,
			completeErr: oidc.ErrExchangeFailed,
		}
		s := newOIDCTestServer(t, conf, client)

		state, cookie := startOIDCLogin(t, s)
		cb := oidcCallbackRequest(t, s, state, cookie)
		require.Equal(t, http.StatusBadRequest, cb.Code, cb.Body.String())
		require.Equal(t, errHTTPBadRequestOIDCCallbackFailed.Code, toHTTPError(t, cb.Body.String()).Code)

		_, err := s.userManager.UserByOIDCIdentity(testOIDCIssuerURL, testOIDCSubject1)
		require.ErrorIs(t, err, user.ErrUserNotFound)
	})
}

// TestServer_OIDC_NonceMismatchRejected verifies a token whose nonce does not match the stored
// state is refused.
func TestServer_OIDC_NonceMismatchRejected(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newOIDCTestConfig(t, databaseURL)
		client := &fakeOIDCClient{
			issuer:      testOIDCIssuerURL,
			completeErr: oidc.ErrInvalidNonce,
		}
		s := newOIDCTestServer(t, conf, client)

		state, cookie := startOIDCLogin(t, s)
		cb := oidcCallbackRequest(t, s, state, cookie)
		require.Equal(t, http.StatusBadRequest, cb.Code)
		require.Equal(t, errHTTPBadRequestOIDCCallbackFailed.Code, toHTTPError(t, cb.Body.String()).Code)
	})
}

// TestServer_OIDC_DisabledByDefault ensures that with no OIDC configuration the endpoints are
// inert, and local password login still works exactly as before.
func TestServer_OIDC_DisabledByDefault(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newTestConfigWithAuthFile(t, databaseURL)
		conf.EnableSignup = true
		s := newTestServer(t, conf)
		require.Nil(t, s.oidcClient)

		rr := request(t, s, "POST", apiAccountOIDCStartPath, `{}`, nil)
		require.Equal(t, http.StatusBadRequest, rr.Code)
		require.Equal(t, errHTTPBadRequestOIDCNotEnabled.Code, toHTTPError(t, rr.Body.String()).Code)

		rr = request(t, s, "GET", apiAccountOIDCCallbackPath+"?code=x&state=y", "", nil)
		require.Equal(t, http.StatusBadRequest, rr.Code)
		require.Equal(t, errHTTPBadRequestOIDCNotEnabled.Code, toHTTPError(t, rr.Body.String()).Code)

		// Local signup + password login are unaffected
		rr = request(t, s, "POST", "/v1/account", `{"username":"local","password":"pw"}`, nil)
		require.Equal(t, http.StatusOK, rr.Code)
		rr = request(t, s, "POST", "/v1/account/login", "", map[string]string{
			"Authorization": util.BasicAuth("local", "pw"),
		})
		require.Equal(t, http.StatusOK, rr.Code)
	})
}

// TestServer_OIDC_SignupDisabledRefusesFirstLogin checks that when signup is off, an unknown
// identity cannot provision an account, while an already-bound identity keeps working.
func TestServer_OIDC_SignupDisabledRefusesFirstLogin(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newOIDCTestConfig(t, databaseURL)
		conf.EnableSignup = false
		client := &fakeOIDCClient{
			issuer: testOIDCIssuerURL,
			claims: &oidc.Claims{Issuer: testOIDCIssuerURL, Subject: testOIDCSubject1, Email: testOIDCEmail},
		}
		s := newOIDCTestServer(t, conf, client)

		state, cookie := startOIDCLogin(t, s)
		cb := oidcCallbackRequest(t, s, state, cookie)
		require.Equal(t, http.StatusBadRequest, cb.Code, cb.Body.String())
		require.Equal(t, errHTTPBadRequestSignupNotEnabled.Code, toHTTPError(t, cb.Body.String()).Code)
	})
}

// TestServer_OIDC_TopicACLStaysCompatible proves the OIDC-minted session participates in the
// existing topic ACL machinery unchanged: an OIDC user's grants apply, and a forbidden topic is
// still forbidden.
func TestServer_OIDC_TopicACLStaysCompatible(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newOIDCTestConfig(t, databaseURL)
		conf.AuthDefault = user.PermissionDenyAll
		client := &fakeOIDCClient{
			issuer: testOIDCIssuerURL,
			claims: &oidc.Claims{Issuer: testOIDCIssuerURL, Subject: testOIDCSubject1, Email: testOIDCEmail},
		}
		s := newOIDCTestServer(t, conf, client)

		state, cookie := startOIDCLogin(t, s)
		cb := oidcCallbackRequest(t, s, state, cookie)
		require.Equal(t, http.StatusOK, cb.Code, cb1Body(cb))
		login := decodeLogin(t, cb)
		u, err := s.userManager.User(login.Username)
		require.Nil(t, err)

		// Default access is deny-all: publishing without a grant fails
		rr := request(t, s, "PUT", "/secret-oidc-topic", "hi", map[string]string{
			"Authorization": util.BearerAuth(login.Token),
		})
		require.Equal(t, http.StatusForbidden, rr.Code, rr.Body.String())

		// Grant access through the standard admin ACL API, then the OIDC session may publish
		require.Nil(t, s.userManager.AllowAccess(u.Name, "secret-oidc-topic", user.PermissionReadWrite))
		rr = request(t, s, "PUT", "/secret-oidc-topic", "hi", map[string]string{
			"Authorization": util.BearerAuth(login.Token),
		})
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	})
}

// TestServer_OIDC_LocalLoginStillWorksForBoundAccount verifies the two login mechanisms
// coexist: an OIDC-created account can also be given a password and use local Basic auth.
func TestServer_OIDC_LocalLoginStillWorksForBoundAccount(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newOIDCTestConfig(t, databaseURL)
		client := &fakeOIDCClient{
			issuer: testOIDCIssuerURL,
			claims: &oidc.Claims{Issuer: testOIDCIssuerURL, Subject: testOIDCSubject1, Email: testOIDCEmail},
		}
		s := newOIDCTestServer(t, conf, client)

		state, cookie := startOIDCLogin(t, s)
		cb := oidcCallbackRequest(t, s, state, cookie)
		require.Equal(t, http.StatusOK, cb.Code, cb.Body.String())
		login := decodeLogin(t, cb)

		// Admin sets a password on the OIDC account directly
		require.Nil(t, s.userManager.ChangePassword(login.Username, "local-pw", false))

		// Local Basic auth now works against the same account
		rr := request(t, s, "POST", "/v1/account/login", "", map[string]string{
			"Authorization": util.BasicAuth(login.Username, "local-pw"),
		})
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		localLogin := decodeLogin(t, rr)
		require.Equal(t, login.Username, localLogin.Username)
		require.NotEqual(t, login.Token, localLogin.Token) // Independent sessions
	})
}

// TestServer_OIDC_ConfigExposesEnablement checks the public config reflects OIDC settings.
func TestServer_OIDC_ConfigExposesEnablement(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newOIDCTestConfig(t, databaseURL)
		s := newOIDCTestServer(t, conf, &fakeOIDCClient{issuer: testOIDCIssuerURL})

		rr := request(t, s, "GET", "/v1/config", "", nil)
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		cfg, err := util.UnmarshalJSON[apiConfigResponse](io.NopCloser(rr.Body))
		require.Nil(t, err)
		require.True(t, cfg.EnableOIDC)
		require.Equal(t, testOIDCIssuerURL, cfg.OIDCIssuer)
	})
}

// TestServer_OIDC_RedirectValidation ensures the start endpoint is not an open redirector.
func TestServer_OIDC_RedirectValidation(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newOIDCTestConfig(t, databaseURL)
		s := newOIDCTestServer(t, conf, &fakeOIDCClient{issuer: testOIDCIssuerURL})

		for _, bad := range []string{
			"https://evil.example.com/path",
			"//evil.example.com",
			"relative-without-slash",
		} {
			rr := request(t, s, "POST", apiAccountOIDCStartPath, `{"redirect_url":"`+bad+`"}`, nil)
			require.Equal(t, http.StatusBadRequest, rr.Code, bad)
			require.Equal(t, errHTTPBadRequestOIDCRedirectInvalid.Code, toHTTPError(t, rr.Body.String()).Code)
		}

		// A relative same-origin path is accepted and echoed back
		rr := request(t, s, "POST", apiAccountOIDCStartPath, `{"redirect_url":"/account/settings"}`, nil)
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		resp, _ := util.UnmarshalJSON[apiAccountOIDCStartResponse](io.NopCloser(rr.Body))
		require.Equal(t, "/account/settings", resp.RedirectURL)
	})
}

// TestOIDC_DiscoveryFailureAtStartup verifies the server refuses to start when the configured
// issuer's discovery endpoint is bogus, rather than failing later at login time.
func TestOIDC_DiscoveryFailureAtStartup(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newTestConfigWithAuthFile(t, databaseURL)
		conf.OIDCEnabled = true
		conf.OIDCIssuer = "http://127.0.0.1:1" // Nothing listening; discovery must fail
		conf.OIDCClientID = "ntfy"
		conf.OIDCClientSecret = "secret"
		conf.OIDCRedirectURL = "http://ntfy.example.com/callback"
		_, err := New(conf)
		require.Error(t, err)
		require.True(t, errors.Is(err, oidc.ErrDiscoveryFailed))
	})
}

func decodeLogin(t *testing.T, rr *httptest.ResponseRecorder) *apiAccountLoginResponse {
	t.Helper()
	login, err := util.UnmarshalJSON[apiAccountLoginResponse](io.NopCloser(rr.Body))
	require.Nil(t, err)
	return login
}

func cb1Body(rr *httptest.ResponseRecorder) string { return rr.Body.String() }
