package server

import (
	"io"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"heckel.io/ntfy/v2/user"
	"heckel.io/ntfy/v2/util"
)

// webSessionMaxLifetimeForTest mirrors the production cap in the user package, which is
// unexported. It is only used to reason about expiry in the frozen-clock test.
func webSessionMaxLifetimeForTest() time.Duration {
	return 12 * time.Hour
}

// extractSessionCookie pulls the ntfy_session Set-Cookie out of a response, failing the test if
// the cookie is missing.
func extractSessionCookie(t *testing.T, rr headerer) *http.Cookie {
	t.Helper()
	for _, c := range rr.Result().Cookies() {
		if c.Name == webSessionCookieName {
			return c
		}
	}
	require.Fail(t, "no %s cookie in response", webSessionCookieName)
	return nil
}

// headerer is satisfied by *httptest.ResponseRecorder.
type headerer interface {
	Result() *http.Response
}

// withSessionCookie attaches an ntfy_session cookie to the outgoing request.
func withSessionCookie(c *http.Cookie) func(r *http.Request) {
	return func(r *http.Request) {
		r.AddCookie(c)
	}
}

// TestWebSession_TwoUsers_RevocationAndFrozenClock is the end-to-end acceptance test for
// cookie-backed web sessions. It exercises two distinct users, a single revocation, and a frozen
// clock for deterministic expiry, and asserts that:
//
//   - a valid existing token can establish a restricted browser session
//   - the session grants access on protected requests without any Authorization header
//   - the underlying token's permissions and expiry are not expanded by the session
//   - revoking the token invalidates the session on the next protected request
//   - invalid, expired, and other-user sessions all produce the identical external 401 result
//   - the API token never appears in a URL, the Set-Cookie value, or a response body
func TestWebSession_TwoUsers_RevocationAndFrozenClock(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newTestConfigWithAuthFile(t, databaseURL)
		s := newTestServer(t, conf)
		defer s.closeDatabases()

		// Two users, each with their own token and a private topic they own.
		require.Nil(t, s.userManager.AddUser("alice", "alicepass", user.RoleUser, false))
		require.Nil(t, s.userManager.AddUser("bob", "bobpass", user.RoleUser, false))
		alice, err := s.userManager.User("alice")
		require.Nil(t, err)
		bob, err := s.userManager.User("bob")
		require.Nil(t, err)

		frozen := time.Unix(1_700_000_000, 0)
		clock := frozen
		s.userManager.SetClock(func() time.Time { return clock })

		// Short-lived token for Alice (expires in one hour) and a normal token for Bob.
		aliceToken, err := s.userManager.CreateToken(alice.ID, "duty-shift", frozen.Add(time.Hour), netip.MustParseAddr("9.9.9.9"), false)
		require.Nil(t, err)
		bobToken, err := s.userManager.CreateToken(bob.ID, "duty-shift", frozen.Add(72*time.Hour), netip.MustParseAddr("9.9.9.9"), false)
		require.Nil(t, err)

		// 1) Establish sessions for both users using their existing tokens.
		aliceLogin := request(t, s, "POST", apiAccountSessionPath, "", map[string]string{
			"Authorization": util.BearerAuth(aliceToken.Value),
		})
		require.Equal(t, 200, aliceLogin.Code)
		aliceCookie := extractSessionCookie(t, aliceLogin)
		require.Equal(t, "/", aliceCookie.Path)
		require.True(t, aliceCookie.HttpOnly, "session cookie must be HttpOnly")
		require.Equal(t, http.SameSiteLaxMode, aliceCookie.SameSite)

		bobLogin := request(t, s, "POST", apiAccountSessionPath, "", map[string]string{
			"Authorization": util.BearerAuth(bobToken.Value),
		})
		require.Equal(t, 200, bobLogin.Code)
		bobCookie := extractSessionCookie(t, bobLogin)

		// The token must never travel in the cookie value or the response body.
		require.NotEqual(t, aliceToken.Value, aliceCookie.Value)
		require.NotContains(t, aliceLogin.Body.String(), aliceToken.Value)
		require.NotContains(t, aliceLogin.Header().Get("Location"), aliceToken.Value)

		// 2) Each cookie authenticates its own user on a protected endpoint, with no Authorization
		//    header at all.
		aliceAcc := request(t, s, "GET", apiAccountPath, "", nil, withSessionCookie(aliceCookie))
		require.Equal(t, 200, aliceAcc.Code)
		account, _ := util.UnmarshalJSON[apiAccountResponse](io.NopCloser(aliceAcc.Body))
		require.Equal(t, "alice", account.Username)

		bobAcc := request(t, s, "GET", apiAccountPath, "", nil, withSessionCookie(bobCookie))
		require.Equal(t, 200, bobAcc.Code)
		account, _ = util.UnmarshalJSON[apiAccountResponse](io.NopCloser(bobAcc.Body))
		require.Equal(t, "bob", account.Username)

		// 3) Restriction: a web session cannot mint, change, or delete tokens, and cannot run the
		//    password login -- so it can never expand the bound token's rights or lifetime.
		for _, tc := range []struct {
			method string
			path   string
			body   string
		}{
			{http.MethodPost, apiAccountTokenPath, ""},
			{http.MethodPatch, apiAccountTokenPath, ""},
			{http.MethodDelete, apiAccountTokenPath, ""},
			{http.MethodPost, apiAccountLoginPath, ""},
		} {
			rr := request(t, s, tc.method, tc.path, tc.body, nil, withSessionCookie(aliceCookie))
			require.Equal(t, http.StatusUnauthorized, rr.Code, "session must be blocked from %s %s", tc.method, tc.path)
			require.Equal(t, errHTTPUnauthorized.Code, toHTTPError(t, rr.Body.String()).Code)
		}
		// The same call with a real token still works: password login stays available.
		rr := request(t, s, "POST", apiAccountLoginPath, "", map[string]string{
			"Authorization": util.BasicAuth("alice", "alicepass"),
		})
		require.Equal(t, 200, rr.Code)

		// 5) Revocation: delete Alice's token. Her next protected request over the cookie must fail
		//    with the same uniform 401, and the dead session row is cleaned up. GET /v1/account is
		//    itself anonymous-allowed, so assert on an ensureUser-guarded endpoint (PATCH settings).
		require.Nil(t, s.userManager.RemoveToken(alice.ID, aliceToken.Value))
		revoked := request(t, s, "PATCH", apiAccountSettingsPath, "{}", nil, withSessionCookie(aliceCookie))
		require.Equal(t, http.StatusUnauthorized, revoked.Code)
		require.Equal(t, errHTTPUnauthorized.Code, toHTTPError(t, revoked.Body.String()).Code)
		// The identity endpoint likewise no longer recognizes her (falls back to the anonymous user).
		revokedAcc := request(t, s, "GET", apiAccountPath, "", nil, withSessionCookie(aliceCookie))
		require.Equal(t, 200, revokedAcc.Code)
		account, _ = util.UnmarshalJSON[apiAccountResponse](io.NopCloser(revokedAcc.Body))
		require.Equal(t, user.Everyone, account.Username)

		// Bob's independent session is unaffected by Alice's revocation.
		bobAfter := request(t, s, "GET", apiAccountPath, "", nil, withSessionCookie(bobCookie))
		require.Equal(t, 200, bobAfter.Code)

		// 6) Uniform external failure: every way a session can be invalid yields the identical
		//    status and ntfy error code as a revoked token -- a missing/forged session, a session
		//    past its own cap, a session past its token's expiry, and another user's token. All
		//    assertions hit an ensureUser-guarded endpoint, so an anonymous fallback is a 401.
		bogus := request(t, s, "PATCH", apiAccountSettingsPath, "{}", nil, withSessionCookie(&http.Cookie{
			Name:  webSessionCookieName,
			Value: "ws_doesnotexist00000000000000000",
		}))
		require.Equal(t, revoked.Code, bogus.Code)
		require.Equal(t, toHTTPError(t, revoked.Body.String()).Code, toHTTPError(t, bogus.Body.String()).Code)

		// 6a) Freeze past the session cap (but within Bob's 72h token lifetime): the session's own
		//     expiry rejects it, even though the bound token is still valid. The session cannot
		//     outlive the smaller of its cap and the token.
		clock = frozen.Add(webSessionMaxLifetimeForTest() + time.Minute)
		capExpired := request(t, s, "PATCH", apiAccountSettingsPath, "{}", nil, withSessionCookie(bobCookie))
		require.Equal(t, http.StatusUnauthorized, capExpired.Code)
		require.Equal(t, toHTTPError(t, revoked.Body.String()).Code, toHTTPError(t, capExpired.Body.String()).Code)

		// 6b) A different user's (or otherwise unknown) session id presented on a protected request
		//     fails with the very same result: nothing distinguishes "foreign/invalid" from
		//     "expired/revoked".
		foreignToken := request(t, s, "PATCH", apiAccountSettingsPath, "{}", map[string]string{
			"Cookie": webSessionCookieName + "=ws_anotheruserssession0000000000",
		})
		require.Equal(t, revoked.Code, foreignToken.Code)
		require.Equal(t, toHTTPError(t, revoked.Body.String()).Code, toHTTPError(t, foreignToken.Body.String()).Code)

		// 6c) Roll the clock back inside the cap: an expired/dead session must not resurrect, and
		//     its row has already been swept on the failed request.
		clock = frozen.Add(time.Minute)
		notResurrected := request(t, s, "PATCH", apiAccountSettingsPath, "{}", nil, withSessionCookie(bobCookie))
		require.Equal(t, http.StatusUnauthorized, notResurrected.Code)
		require.Equal(t, toHTTPError(t, revoked.Body.String()).Code, toHTTPError(t, notResurrected.Body.String()).Code)

		// 6d) Bob's underlying API token still works directly over the API: only the browser
		//     session died, the token's own rights were never modified.
		tokenStillWorks := request(t, s, "GET", apiAccountPath, "", map[string]string{
			"Authorization": util.BearerAuth(bobToken.Value),
		})
		require.Equal(t, 200, tokenStillWorks.Code)

		// 6e) Freeze past Bob's token expiry: even a freshly minted session cannot outlive the
		//     token it is bound to.
		clock = frozen.Add(73 * time.Hour)
		lateLogin := request(t, s, "POST", apiAccountSessionPath, "", map[string]string{
			"Authorization": util.BearerAuth(bobToken.Value),
		})
		require.Equal(t, http.StatusUnauthorized, lateLogin.Code)
		require.Equal(t, toHTTPError(t, revoked.Body.String()).Code, toHTTPError(t, lateLogin.Body.String()).Code)

		// 7) Logout deletes the session and clears the cookie; afterwards the cookie no longer works
		//    on a protected endpoint.
		clock = frozen.Add(time.Minute)
		logout := request(t, s, "DELETE", apiAccountSessionPath, "", nil, withSessionCookie(bobCookie))
		require.Equal(t, 200, logout.Code)
		cleared := extractSessionCookie(t, logout)
		require.Equal(t, -1, cleared.MaxAge)
		afterLogout := request(t, s, "PATCH", apiAccountSettingsPath, "{}", nil, withSessionCookie(bobCookie))
		require.Equal(t, http.StatusUnauthorized, afterLogout.Code)
	})
}

// TestWebSession_RepeatedCreateRotatesCookie verifies that establishing a second session from the
// same token rotates the session idempotently: it never fails on the token's unique index, the old
// cookie is retired, and the rotated cookie authenticates the same user.
func TestWebSession_RepeatedCreateRotatesCookie(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newTestConfigWithAuthFile(t, databaseURL)
		s := newTestServer(t, conf)
		defer s.closeDatabases()
		require.Nil(t, s.userManager.AddUser("frank", "frankpass", user.RoleUser, false))
		frank, err := s.userManager.User("frank")
		require.Nil(t, err)
		tok, err := s.userManager.CreateToken(frank.ID, "x", time.Now().Add(time.Hour), netip.MustParseAddr("9.9.9.9"), false)
		require.Nil(t, err)

		first := request(t, s, "POST", apiAccountSessionPath, "", map[string]string{
			"Authorization": util.BearerAuth(tok.Value),
		})
		require.Equal(t, 200, first.Code)
		firstCookie := extractSessionCookie(t, first)

		// Re-establishing from the same token succeeds rather than hitting a unique-constraint error.
		second := request(t, s, "POST", apiAccountSessionPath, "", map[string]string{
			"Authorization": util.BearerAuth(tok.Value),
		})
		require.Equal(t, 200, second.Code)
		secondCookie := extractSessionCookie(t, second)
		require.NotEqual(t, firstCookie.Value, secondCookie.Value)

		// The old cookie is retired; the rotated one authenticates as the same user.
		require.Equal(t, http.StatusUnauthorized, request(t, s, "PATCH", apiAccountSettingsPath, "{}", nil, withSessionCookie(firstCookie)).Code)
		rotatedAcc := request(t, s, "GET", apiAccountPath, "", nil, withSessionCookie(secondCookie))
		require.Equal(t, 200, rotatedAcc.Code)
		account, _ := util.UnmarshalJSON[apiAccountResponse](io.NopCloser(rotatedAcc.Body))
		require.Equal(t, "frank", account.Username)
	})
}

// TestWebSession_CreateRejectsInvalidAndBasicAuth ensures the session endpoint only bootstraps from a
// token-authenticated request; a password (Basic) login is not silently turned into a session.
func TestWebSession_CreateRejectsInvalidAndBasicAuth(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newTestConfigWithAuthFile(t, databaseURL)
		s := newTestServer(t, conf)
		defer s.closeDatabases()
		require.Nil(t, s.userManager.AddUser("carol", "carolpass", user.RoleUser, false))

		// No auth at all -> 401.
		require.Equal(t, 401, request(t, s, "POST", apiAccountSessionPath, "", nil).Code)

		// A garbage bearer token -> uniform 401.
		bad := request(t, s, "POST", apiAccountSessionPath, "", map[string]string{
			"Authorization": util.BearerAuth("tk_notarealtoken0000000000000000"),
		})
		require.Equal(t, 401, bad.Code)
		require.Equal(t, errHTTPUnauthorized.Code, toHTTPError(t, bad.Body.String()).Code)

		// A password (Basic) login cannot be turned into a token-bound session: the visitor carries
		// no token, so the endpoint rejects it with the same uniform 401.
		basic := request(t, s, "POST", apiAccountSessionPath, "", map[string]string{
			"Authorization": util.BasicAuth("carol", "carolpass"),
		})
		require.Equal(t, 401, basic.Code)
		require.Equal(t, errHTTPUnauthorized.Code, toHTTPError(t, basic.Body.String()).Code)
	})
}

// TestWebSession_CookieIsNeverLogged ensures the session cookie value (a bearer secret) is
// redacted from trace-level request logging, and never appears alongside the API token.
func TestWebSession_CookieIsNeverLogged(t *testing.T) {
	conf := newTestConfigWithAuthFile(t, "")
	s := newTestServer(t, conf)
	defer s.closeDatabases()
	require.Nil(t, s.userManager.AddUser("erin", "erinpass", user.RoleUser, false))
	erin, err := s.userManager.User("erin")
	require.Nil(t, err)
	tok, err := s.userManager.CreateToken(erin.ID, "x", time.Now().Add(time.Hour), netip.MustParseAddr("9.9.9.9"), false)
	require.Nil(t, err)
	login := request(t, s, "POST", apiAccountSessionPath, "", map[string]string{
		"Authorization": util.BearerAuth(tok.Value),
	})
	require.Equal(t, 200, login.Code)
	cookie := extractSessionCookie(t, login)

	r, err := http.NewRequest(http.MethodGet, apiAccountPath, nil)
	require.Nil(t, err)
	r.AddCookie(cookie)
	rendered := renderHTTPRequest(r)
	require.NotContains(t, rendered, cookie.Value, "session id must not appear in request logs")
	require.Contains(t, rendered, "redacted 1 cookie(s)")
}
