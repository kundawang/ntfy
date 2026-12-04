package user

import (
	"net/netip"
	"time"

	"heckel.io/ntfy/v2/util"
)

const (
	webSessionIDPrefix = "ws_"
	webSessionIDLength = 32
	// webSessionMaxLifetime caps a browser session independently of the token. The session can
	// never outlive the token it is bound to (its Expires is min(token expiry, this duration)),
	// but even long-lived tokens get periodically re-baselined.
	webSessionMaxLifetime = 12 * time.Hour
)

// SetClock overrides the manager's clock. It exists for tests that need to freeze time to
// exercise token/session expiry deterministically; production code always uses time.Now.
func (a *Manager) SetClock(now func() time.Time) {
	a.now = now
}

// GenerateWebSessionID returns a fresh, random, opaque session identifier. Only this value (never
// the API token) is sent to the browser, where it lives in an HttpOnly cookie.
func GenerateWebSessionID() string {
	return util.RandomLowerStringPrefix(webSessionIDPrefix, webSessionIDLength)
}

// CreateWebSession establishes a browser session bound to the given raw API token. The token is
// authenticated first, so only a currently valid token can open a session. The session's expiry is
// capped by the token's own expiry, so the session can never outlive -- and never expand -- the
// token. The raw token is persisted server-side only; the returned WebSession.ID is the sole value
// handed to the browser.
func (a *Manager) CreateWebSession(rawToken string, origin netip.Addr) (*WebSession, error) {
	u, err := a.AuthenticateToken(rawToken)
	if err != nil {
		return nil, err
	}
	t, err := a.Token(u.ID, rawToken)
	if err != nil {
		return nil, err
	}
	now := a.now()
	expires := t.Expires
	if maxExpiry := now.Add(webSessionMaxLifetime); maxExpiry.Before(expires) {
		expires = maxExpiry // Never live longer than the cap, and never longer than the token
	}
	session := &WebSession{
		ID:         GenerateWebSessionID(),
		Token:      rawToken,
		UserID:     u.ID,
		Created:    now,
		LastAccess: now,
		Expires:    expires,
	}
	if _, err := a.db.Exec(a.queries.upsertWebSession,
		session.ID, session.Token, session.UserID,
		session.Created.Unix(), session.LastAccess.Unix(), session.Expires.Unix(),
	); err != nil {
		return nil, err
	}
	// Record the access against the underlying token, so the token's last-access stats reflect
	// browser traffic as well as direct API use.
	go a.EnqueueTokenUpdate(rawToken, &TokenUpdate{LastAccess: now, LastOrigin: origin})
	return session, nil
}

// AuthenticateWebSession validates a cookie-backed browser session and returns the user it
// belongs to. A session carries no authority of its own: on every call it re-authenticates the
// underlying API token via AuthenticateToken, which fails once the token is revoked or expired.
// Thus revoking the token (or letting it expire) invalidates the session on the next protected
// request, and the session never grants more than the token itself allows. All failure modes
// return the same ErrUnauthenticated so callers cannot distinguish a missing, expired, revoked,
// or foreign session from the outside.
func (a *Manager) AuthenticateWebSession(id string) (*User, *WebSession, error) {
	if len(id) != webSessionIDLength {
		return nil, nil, ErrUnauthenticated
	}
	session, err := a.webSessionByID(id)
	if err != nil {
		return nil, nil, ErrUnauthenticated
	} else if a.now().Unix() >= session.Expires.Unix() {
		_ = a.RemoveWebSession(session.ID) // Best-effort housekeeping
		return nil, nil, ErrUnauthenticated
	}
	// Re-validate the bound token on every request: revocation and token expiry take effect here,
	// and the user's current role/ACL are loaded fresh. AuthenticateToken returns the uniform
	// ErrUnauthenticated regardless of why the token no longer works.
	u, err := a.AuthenticateToken(session.Token)
	if err != nil {
		_ = a.RemoveWebSession(session.ID) // Token gone (revoked/expired): drop the dead session too
		return nil, nil, ErrUnauthenticated
	}
	now := a.now()
	session.LastAccess = now
	if _, err := a.db.Exec(a.queries.updateWebSessionAccess, now.Unix(), session.ID); err != nil {
		return nil, nil, ErrUnauthenticated
	}
	return u, session, nil
}

// RemoveWebSession deletes the browser session with the given ID. It returns nil even if the
// session did not exist, so logout is idempotent.
func (a *Manager) RemoveWebSession(id string) error {
	if _, err := a.db.Exec(a.queries.deleteWebSession, id); err != nil {
		return err
	}
	return nil
}

// RemoveWebSessionsByUser deletes every browser session belonging to the given user, e.g. when
// the account is removed.
func (a *Manager) RemoveWebSessionsByUser(userID string) error {
	_, err := a.db.Exec(a.queries.deleteWebSessionsByUser, userID)
	return err
}

// RemoveExpiredWebSessions sweeps sessions whose own expiry has elapsed. Expiry is already
// enforced on read, so this is housekeeping only.
func (a *Manager) RemoveExpiredWebSessions() error {
	_, err := a.db.Exec(a.queries.deleteExpiredWebSessions, a.now().Unix())
	return err
}

// countWebSessionsForUser returns how many browser sessions currently belong to a user. It is
// used by tests to assert that re-establishing a session from the same token rotates rather than
// duplicates the row.
func (a *Manager) countWebSessionsForUser(userID string) (int, error) {
	var count int
	if err := a.db.QueryRow(a.queries.countWebSessionsForUser, userID).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

// webSessionByID loads a session by its opaque ID, returning ErrWebSessionNotFound if absent.
func (a *Manager) webSessionByID(id string) (*WebSession, error) {
	rows, err := a.db.Query(a.queries.selectWebSession, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, ErrWebSessionNotFound
	}
	var s WebSession
	var created, lastAccess, expires int64
	if err := rows.Scan(&s.ID, &s.Token, &s.UserID, &created, &lastAccess, &expires); err != nil {
		return nil, err
	}
	s.Created = time.Unix(created, 0)
	s.LastAccess = time.Unix(lastAccess, 0)
	s.Expires = time.Unix(expires, 0)
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &s, nil
}
