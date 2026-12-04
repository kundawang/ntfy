package user

import (
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// newSessionTestManager builds a manager with a frozen clock and returns the clock as a mutable
// variable, so a test can advance or rewind "time" deterministically.
func newSessionTestManager(t *testing.T, newManager newManagerFunc) (*Manager, *time.Time) {
	t.Helper()
	a := newTestManager(t, newManager, PermissionDenyAll)
	frozen := time.Unix(1_700_000_000, 0)
	clock := frozen
	a.SetClock(func() time.Time { return clock })
	return a, &clock
}

// TestWebSession_BoundToToken_RevocationAndExpiry verifies at the manager layer that a browser
// session is a capability-less view onto an API token: it starts only from a valid token, every
// authentication re-validates that token, revoking the token kills the session on the next call,
// and neither token expiry nor session expiry can be escaped. All failures are the uniform
// ErrUnauthenticated.
func TestWebSession_BoundToToken_RevocationAndExpiry(t *testing.T) {
	forEachBackend(t, func(t *testing.T, newManager newManagerFunc) {
		a, clockPtr := newSessionTestManager(t, newManager)
		clock := *clockPtr
		origin := netip.MustParseAddr("9.9.9.9")

		require.Nil(t, a.AddUser("alice", "pass", RoleUser, false))
		require.Nil(t, a.AddUser("bob", "pass", RoleUser, false))
		alice, err := a.User("alice")
		require.Nil(t, err)
		bob, err := a.User("bob")
		require.Nil(t, err)

		// Alice's token expires in one hour; Bob's in 72h.
		aliceToken, err := a.CreateToken(alice.ID, "short", clock.Add(time.Hour), origin, false)
		require.Nil(t, err)
		bobToken, err := a.CreateToken(bob.ID, "long", clock.Add(72*time.Hour), origin, false)
		require.Nil(t, err)

		// A session cannot be created from a non-existent token.
		_, err = a.CreateWebSession("tk_doesnotexist000000000000000000", origin)
		require.ErrorIs(t, err, ErrUnauthenticated)

		// Both valid tokens can open sessions.
		aliceSession, err := a.CreateWebSession(aliceToken.Value, origin)
		require.Nil(t, err)
		bobSession, err := a.CreateWebSession(bobToken.Value, origin)
		require.Nil(t, err)
		require.NotEqual(t, aliceToken.Value, aliceSession.ID)
		require.Equal(t, alice.ID, aliceSession.UserID)
		// Session expiry is capped by the token's own expiry.
		require.False(t, aliceSession.Expires.After(aliceToken.Expires))

		// Sessions authenticate and return the right user.
		u, _, err := a.AuthenticateWebSession(aliceSession.ID)
		require.Nil(t, err)
		require.Equal(t, "alice", u.Name)
		u, _, err = a.AuthenticateWebSession(bobSession.ID)
		require.Nil(t, err)
		require.Equal(t, "bob", u.Name)

		// Unknown / malformed session IDs are the same uniform error.
		_, _, err = a.AuthenticateWebSession("ws_doesnotexist00000000000000000")
		require.ErrorIs(t, err, ErrUnauthenticated)
		_, _, err = a.AuthenticateWebSession("too-short")
		require.ErrorIs(t, err, ErrUnauthenticated)

		// Revoking Alice's token invalidates her session on the next call, and the dead session is
		// swept as part of the failure.
		require.Nil(t, a.RemoveToken(alice.ID, aliceToken.Value))
		_, _, err = a.AuthenticateWebSession(aliceSession.ID)
		require.ErrorIs(t, err, ErrUnauthenticated)
		_, err = a.webSessionByID(aliceSession.ID)
		require.ErrorIs(t, err, ErrWebSessionNotFound)

		// Bob's session is unaffected.
		u, _, err = a.AuthenticateWebSession(bobSession.ID)
		require.Nil(t, err)
		require.Equal(t, "bob", u.Name)

		// Advancing the clock past the session cap (but inside Bob's token life) expires the
		// session without touching the token, which still authenticates directly.
		*clockPtr = clock.Add(webSessionMaxLifetime + time.Minute)
		_, _, err = a.AuthenticateWebSession(bobSession.ID)
		require.ErrorIs(t, err, ErrUnauthenticated)
		u, err = a.AuthenticateToken(bobToken.Value)
		require.Nil(t, err)
		require.Equal(t, "bob", u.Name)

		// Advancing past Bob's token expiry also blocks any new session from being opened.
		*clockPtr = clock.Add(73 * time.Hour)
		_, err = a.CreateWebSession(bobToken.Value, origin)
		require.ErrorIs(t, err, ErrUnauthenticated)
	})
}

// TestWebSession_ExpiryCappedByToken ensures that even a long-lived token cannot give a session a
// lifetime beyond the smaller of the token expiry and the fixed session cap.
func TestWebSession_ExpiryCappedByToken(t *testing.T) {
	forEachBackend(t, func(t *testing.T, newManager newManagerFunc) {
		a, clockPtr := newSessionTestManager(t, newManager)
		clock := *clockPtr
		origin := netip.MustParseAddr("9.9.9.9")

		require.Nil(t, a.AddUser("carol", "pass", RoleUser, false))
		carol, err := a.User("carol")
		require.Nil(t, err)

		// Token expires in 30 minutes -- sooner than the session cap.
		shortToken, err := a.CreateToken(carol.ID, "soon", clock.Add(30*time.Minute), origin, false)
		require.Nil(t, err)
		session, err := a.CreateWebSession(shortToken.Value, origin)
		require.Nil(t, err)
		require.Equal(t, shortToken.Expires.Unix(), session.Expires.Unix(), "session must not outlive its token")

		// A token valid far beyond the cap yields a session limited by the cap, not the token.
		longToken, err := a.CreateToken(carol.ID, "later", clock.Add(365*24*time.Hour), origin, false)
		require.Nil(t, err)
		longSession, err := a.CreateWebSession(longToken.Value, origin)
		require.Nil(t, err)
		require.Equal(t, clock.Add(webSessionMaxLifetime).Unix(), longSession.Expires.Unix())
		require.True(t, longSession.Expires.Before(longToken.Expires))
	})
}

// TestWebSession_RepeatedCreateRotatesIdempotently verifies that establishing a second session
// from the same token does not fail on the token's unique constraint: the existing row is replaced
// with a fresh session ID, and the old ID stops working while the new one authenticates.
func TestWebSession_RepeatedCreateRotatesIdempotently(t *testing.T) {
	forEachBackend(t, func(t *testing.T, newManager newManagerFunc) {
		a, clockPtr := newSessionTestManager(t, newManager)
		clock := *clockPtr
		origin := netip.MustParseAddr("9.9.9.9")

		require.Nil(t, a.AddUser("erin", "pass", RoleUser, false))
		erin, err := a.User("erin")
		require.Nil(t, err)
		tok, err := a.CreateToken(erin.ID, "x", clock.Add(time.Hour), origin, false)
		require.Nil(t, err)

		first, err := a.CreateWebSession(tok.Value, origin)
		require.Nil(t, err)
		u, _, err := a.AuthenticateWebSession(first.ID)
		require.Nil(t, err)
		require.Equal(t, "erin", u.Name)

		// Second session from the same token must not error on the unique token index.
		second, err := a.CreateWebSession(tok.Value, origin)
		require.Nil(t, err)
		require.NotEqual(t, first.ID, second.ID, "repeated login rotates the session id")

		// The old session ID is gone; the new one works.
		_, _, err = a.AuthenticateWebSession(first.ID)
		require.ErrorIs(t, err, ErrUnauthenticated)
		u, _, err = a.AuthenticateWebSession(second.ID)
		require.Nil(t, err)
		require.Equal(t, "erin", u.Name)

		// Only one row remains for the token.
		sessions, err := a.countWebSessionsForUser(erin.ID)
		require.Nil(t, err)
		require.Equal(t, 1, sessions)
	})
}

// TestWebSession_RemoveIsIdempotent confirms logout-style removal succeeds whether or not the
// session exists, and that removing a user sweeps their sessions.
func TestWebSession_RemoveIsIdempotent(t *testing.T) {
	forEachBackend(t, func(t *testing.T, newManager newManagerFunc) {
		a, clockPtr := newSessionTestManager(t, newManager)
		clock := *clockPtr
		origin := netip.MustParseAddr("9.9.9.9")

		require.Nil(t, a.AddUser("dave", "pass", RoleUser, false))
		dave, err := a.User("dave")
		require.Nil(t, err)
		tok, err := a.CreateToken(dave.ID, "x", clock.Add(time.Hour), origin, false)
		require.Nil(t, err)
		session, err := a.CreateWebSession(tok.Value, origin)
		require.Nil(t, err)

		require.Nil(t, a.RemoveWebSession(session.ID))
		require.Nil(t, a.RemoveWebSession(session.ID)) // Idempotent
		require.Nil(t, a.RemoveWebSession("ws_neverexisted0000000000000000"))

		// Re-create, then remove via user deletion path.
		session, err = a.CreateWebSession(tok.Value, origin)
		require.Nil(t, err)
		require.Nil(t, a.RemoveWebSessionsByUser(dave.ID))
		_, _, err = a.AuthenticateWebSession(session.ID)
		require.ErrorIs(t, err, ErrUnauthenticated)
	})
}
