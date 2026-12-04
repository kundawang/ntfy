package user

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"heckel.io/ntfy/v2/db"
	"heckel.io/ntfy/v2/log"
	"heckel.io/ntfy/v2/util"
)

const (
	// DefaultOIDCLoginStateExpiry bounds the authorization-code round trip: the browser has
	// this long to come back from the identity provider before the state entry is refused.
	DefaultOIDCLoginStateExpiry = 10 * time.Minute
)

// OIDCCreateUserParams carries the information needed to provision a local account on a
// first OIDC login. Username is the caller-chosen, AllowedUsername-validated local name.
type OIDCCreateUserParams struct {
	Username string
	Issuer   string
	Subject  string
	Email    string // Stored on the binding for diagnostics; never used to resolve logins
}

// DB exposes the underlying database handle for tests that need to manipulate rows directly
// (e.g. forcing a state entry's expiry). Production code should use the typed manager methods.
func (a *Manager) DB() *db.DB {
	return a.db
}

// CreateOIDCUser provisions a new local user and binds the (issuer, subject) identity to it in
// a single transaction. It fails (and creates nothing) if the identity is already bound, or if
// the username is taken. The new account gets a random unusable password hash placeholder: an
// OIDC-only account cannot be entered through local password login, and a local user can later
// set a password through the normal change/reset flows.
func (a *Manager) CreateOIDCUser(params *OIDCCreateUserParams) (*User, error) {
	if !AllowedUsername(params.Username) || params.Issuer == "" || params.Subject == "" {
		return nil, ErrInvalidArgument
	}
	hash, err := HashPassword(util.RandomString(32), a.config.BcryptCost)
	if err != nil {
		return nil, err
	}
	err = db.ExecTx(a.db, func(tx *sql.Tx) error {
		if err := a.addUserTx(tx, params.Username, hash, RoleUser, false); err != nil {
			return err
		}
		var userID string
		if err := tx.QueryRow(a.queries.selectUserIDFromUsername, params.Username).Scan(&userID); err != nil {
			return err
		}
		now := time.Now().Unix()
		if _, err := tx.Exec(a.queries.insertOIDCIdentity, userID, params.Issuer, params.Subject, params.Email, now); err != nil {
			if isUniqueConstraintError(err) {
				return ErrOIDCIdentityExists
			}
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return a.User(params.Username)
}

// BindOIDCIdentity binds an (issuer, subject) identity to an existing local user. Used when an
// already-provisioned local account should gain OIDC login. The per-user/per-issuer unique
// index makes a second identity from the same issuer on one account fail, so a local account
// maps to at most one subject per issuer.
func (a *Manager) BindOIDCIdentity(userID, issuer, subject, email string) error {
	if issuer == "" || subject == "" {
		return ErrInvalidArgument
	}
	now := time.Now().Unix()
	if _, err := a.db.Exec(a.queries.insertOIDCIdentity, userID, issuer, subject, email, now); err != nil {
		if isUniqueConstraintError(err) {
			return ErrOIDCIdentityExists
		}
		return err
	}
	return nil
}

// OIDCIdentity returns the binding for the given (issuer, subject), or ErrUserNotFound when no
// local account is bound to that identity. Email claims are deliberately not consulted: two
// identities sharing an email but carrying different subjects resolve independently and can
// never be confused with each other.
func (a *Manager) OIDCIdentity(issuer, subject string) (*OIDCIdentity, error) {
	rows, err := a.db.Query(a.queries.selectOIDCIdentity, issuer, subject)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, ErrUserNotFound
	}
	return a.scanOIDCIdentity(rows)
}

// UserByOIDCIdentity resolves an (issuer, subject) pair to the bound local user, or
// ErrUserNotFound when nothing is bound. A soft-deleted user is rejected the same way as an
// unbound identity, so an expired/deactivated account cannot be re-entered through OIDC.
func (a *Manager) UserByOIDCIdentity(issuer, subject string) (*User, error) {
	identity, err := a.OIDCIdentity(issuer, subject)
	if err != nil {
		return nil, err
	}
	u, err := a.UserByID(identity.UserID)
	if err != nil {
		return nil, err
	}
	if u.Deleted {
		log.Tag(tag).Field("user_id", u.ID).Trace("OIDC login refused: user marked deleted")
		return nil, ErrUserNotFound
	}
	return u, nil
}

// TouchOIDCIdentity stamps the last-login time (and refreshes the stored email claim) on a
// binding after a successful callback. Errors are non-fatal for the login itself and only logged.
func (a *Manager) TouchOIDCIdentity(issuer, subject, email string) {
	if _, err := a.db.Exec(a.queries.updateOIDCIdentityLastLogin, time.Now().Unix(), email, issuer, subject); err != nil {
		log.Tag(tag).Err(err).Warn("Failed to update OIDC identity last-login")
	}
}

func (a *Manager) scanOIDCIdentity(rows *sql.Rows) (*OIDCIdentity, error) {
	var identity OIDCIdentity
	if err := rows.Scan(&identity.UserID, &identity.Issuer, &identity.Subject, &identity.Email, &identity.Created, &identity.LastLogin); err != nil {
		return nil, err
	} else if err := rows.Err(); err != nil {
		return nil, err
	}
	return &identity, nil
}

// CreateOIDCLoginState persists a new authorization-code flow state. The raw state token and
// PKCE verifier are supplied as their SHA-256 hashes, so the database never holds a value that
// could complete a login by itself.
func (a *Manager) CreateOIDCLoginState(input *OIDCLoginStateInput, ttl time.Duration) error {
	if input == nil || input.StateHash == "" || input.Nonce == "" || input.CodeVerifierHash == "" {
		return ErrInvalidArgument
	}
	now := time.Now()
	if _, err := a.db.Exec(a.queries.insertOIDCLoginState, input.StateHash, input.Nonce, input.CodeVerifierHash, input.RedirectURL, now.Add(ttl).Unix(), now.Unix()); err != nil {
		return err
	}
	return nil
}

// ConsumeOIDCLoginState validates and single-use consumes an authorization-code state hash.
// It returns ErrOIDCStateNotFound when the token is unknown or expired, and deletes the row in
// every case, so a replayed callback (e.g. a double browser redirect) always fails: the second
// attempt finds nothing and can never mint a second session.
func (a *Manager) ConsumeOIDCLoginState(stateHash string) (*OIDCLoginState, error) {
	if stateHash == "" {
		return nil, ErrOIDCStateNotFound
	}
	rows, err := a.db.Query(a.queries.selectOIDCLoginState, stateHash, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	loginState, err := a.scanOIDCLoginState(rows)
	// Always delete: an expired-but-present row is excluded by the expiry predicate, and it must
	// not linger to be retried; an unknown hash likewise removes nothing harmlessly.
	if delErr := a.deleteOIDCLoginState(stateHash); delErr != nil {
		return nil, delErr
	}
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrOIDCStateNotFound
		}
		return nil, err
	}
	return loginState, nil
}

func (a *Manager) deleteOIDCLoginState(stateHash string) error {
	_, err := a.db.Exec(a.queries.deleteOIDCLoginState, stateHash)
	return err
}

func (a *Manager) scanOIDCLoginState(rows *sql.Rows) (*OIDCLoginState, error) {
	defer rows.Close()
	if !rows.Next() {
		return nil, sql.ErrNoRows
	}
	var loginState OIDCLoginState
	if err := rows.Scan(&loginState.StateHash, &loginState.Nonce, &loginState.CodeVerifierHash, &loginState.RedirectURL, &loginState.Expires, &loginState.Created); err != nil {
		return nil, err
	} else if err := rows.Err(); err != nil {
		return nil, err
	}
	return &loginState, nil
}

// RemoveExpiredOIDCLoginStates deletes authorization-code state rows whose TTL has elapsed.
// Expiry is also enforced on read, so this is housekeeping to bound table growth.
func (a *Manager) RemoveExpiredOIDCLoginStates() error {
	_, err := a.db.Exec(a.queries.deleteExpiredOIDCLoginStates, time.Now().Unix())
	return err
}

// asyncExpiredOIDCStateReapLoop periodically sweeps expired OIDC login state rows.
func (a *Manager) asyncExpiredOIDCStateReapLoop(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-a.quit:
			return
		case <-ticker.C:
			if err := a.RemoveExpiredOIDCLoginStates(); err != nil {
				log.Tag(tag).Err(err).Warn("Reaping expired OIDC login states failed")
			}
		}
	}
}

// SuggestOIDCUsername derives an AllowedUsername-valid local username from an email address or
// subject, adding a random suffix until an unused name is found. It never returns an error for
// ordinary inputs; the empty string falls back to "oidcuser".
func (a *Manager) SuggestOIDCUsername(email, subject string) (string, error) {
	base := sanitizeOIDCUsername(email)
	if base == "" {
		base = sanitizeOIDCUsername(subject)
	}
	if base == "" {
		base = "oidcuser"
	}
	for range 25 {
		candidate := fmt.Sprintf("%s-%s", base, util.RandomString(6))
		if !AllowedUsername(candidate) {
			continue
		}
		if _, err := a.User(candidate); errors.Is(err, ErrUserNotFound) {
			return candidate, nil
		}
	}
	return "", ErrInvalidArgument
}

// sanitizeOIDCUsername reduces an arbitrary claim value to the character set AllowedUsername
// permits ([-_.+@a-zA-Z0-9]), lower-cases it, and truncates to a length that leaves room for the
// random suffix appended by SuggestOIDCUsername.
func sanitizeOIDCUsername(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if at := strings.IndexByte(value, '@'); at >= 0 {
		value = value[:at] // "john.doe@example.com" -> "john.doe"
	}
	var b strings.Builder
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_' || r == '.' || r == '+':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	name := strings.Trim(b.String(), "-_.")
	if len(name) > 32 {
		name = strings.Trim(name[:32], "-_.")
	}
	return name
}
