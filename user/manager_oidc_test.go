package user

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"heckel.io/ntfy/v2/db"
	"heckel.io/ntfy/v2/db/pg"
	dbtest "heckel.io/ntfy/v2/db/test"
)

const (
	testOIDCIssuer  = "https://idp.example.com/realms/company"
	testOIDCIssuer2 = "https://idp2.example.com/"
	testSubjectA    = "sub-aaaa-1111"
	testSubjectB    = "sub-bbbb-2222"
	testSharedEmail = "shared@example.com"
)

// TestManager_OIDC_BindAndResolve covers the binding lifecycle on both backends: a created
// identity resolves to exactly one local user, last-login is stampable, and an unknown identity
// returns ErrUserNotFound.
func TestManager_OIDC_BindAndResolve(t *testing.T) {
	forEachBackend(t, func(t *testing.T, newManager newManagerFunc) {
		a := newTestManager(t, newManager, PermissionDenyAll)

		u, err := a.CreateOIDCUser(&OIDCCreateUserParams{
			Username: "alice",
			Issuer:   testOIDCIssuer,
			Subject:  testSubjectA,
			Email:    testSharedEmail,
		})
		require.Nil(t, err)
		require.Equal(t, "alice", u.Name)
		require.False(t, u.Provisioned)

		// The binding resolves back to the same user
		resolved, err := a.UserByOIDCIdentity(testOIDCIssuer, testSubjectA)
		require.Nil(t, err)
		require.Equal(t, u.ID, resolved.ID)

		identity, err := a.OIDCIdentity(testOIDCIssuer, testSubjectA)
		require.Nil(t, err)
		require.Equal(t, u.ID, identity.UserID)
		require.Equal(t, testSharedEmail, identity.Email)
		require.Equal(t, testOIDCIssuer, identity.Issuer)
		require.Equal(t, testSubjectA, identity.Subject)

		// Last-login stamp updates the row without changing the binding
		a.TouchOIDCIdentity(testOIDCIssuer, testSubjectA, "alice@new.example.com")
		identity, err = a.OIDCIdentity(testOIDCIssuer, testSubjectA)
		require.Nil(t, err)
		require.Equal(t, "alice@new.example.com", identity.Email)
		require.Greater(t, identity.LastLogin, int64(0))

		// Unknown identity and unknown issuer both look up nothing
		_, err = a.UserByOIDCIdentity(testOIDCIssuer, "does-not-exist")
		require.ErrorIs(t, err, ErrUserNotFound)
		_, err = a.UserByOIDCIdentity("https://other.example.com", testSubjectA)
		require.ErrorIs(t, err, ErrUserNotFound)
	})
}

// TestManager_OIDC_TwoSubjectsSameEmailAreDistinct is the core account-isolation guarantee:
// two identities carrying the same email claim but different subjects get two independent
// accounts and bindings. Neither subject can ever resolve to the other's account.
func TestManager_OIDC_TwoSubjectsSameEmailAreDistinct(t *testing.T) {
	forEachBackend(t, func(t *testing.T, newManager newManagerFunc) {
		a := newTestManager(t, newManager, PermissionDenyAll)

		u1, err := a.CreateOIDCUser(&OIDCCreateUserParams{
			Username: "user-one",
			Issuer:   testOIDCIssuer,
			Subject:  testSubjectA,
			Email:    testSharedEmail,
		})
		require.Nil(t, err)
		u2, err := a.CreateOIDCUser(&OIDCCreateUserParams{
			Username: "user-two",
			Issuer:   testOIDCIssuer,
			Subject:  testSubjectB,
			Email:    testSharedEmail, // Deliberately identical email, different subject
		})
		require.Nil(t, err)
		require.NotEqual(t, u1.ID, u2.ID)

		r1, err := a.UserByOIDCIdentity(testOIDCIssuer, testSubjectA)
		require.Nil(t, err)
		r2, err := a.UserByOIDCIdentity(testOIDCIssuer, testSubjectB)
		require.Nil(t, err)
		require.Equal(t, u1.ID, r1.ID)
		require.Equal(t, u2.ID, r2.ID)
		require.NotEqual(t, r1.ID, r2.ID)

		// The same subject at a different issuer is a third, unbound identity
		_, err = a.UserByOIDCIdentity(testOIDCIssuer2, testSubjectA)
		require.ErrorIs(t, err, ErrUserNotFound)
	})
}

// TestManager_OIDC_DuplicateBindingRejected ensures the unique constraints hold: the same
// (issuer, subject) cannot be bound twice, and one local user cannot take two identities from
// the same issuer.
func TestManager_OIDC_DuplicateBindingRejected(t *testing.T) {
	forEachBackend(t, func(t *testing.T, newManager newManagerFunc) {
		a := newTestManager(t, newManager, PermissionDenyAll)
		require.Nil(t, a.AddUser("bob", "pw", RoleUser, false))
		bob, err := a.User("bob")
		require.Nil(t, err)

		// First binding succeeds
		require.Nil(t, a.BindOIDCIdentity(bob.ID, testOIDCIssuer, testSubjectA, ""))

		// Same (issuer, subject) again -> rejected, even for the same user
		err = a.BindOIDCIdentity(bob.ID, testOIDCIssuer, testSubjectA, "")
		require.ErrorIs(t, err, ErrOIDCIdentityExists)

		// A second subject from the same issuer on the same user -> rejected by the
		// (user_id, issuer) unique index
		err = a.BindOIDCIdentity(bob.ID, testOIDCIssuer, testSubjectB, "")
		require.ErrorIs(t, err, ErrOIDCIdentityExists)

		// A different issuer on the same user is fine
		require.Nil(t, a.BindOIDCIdentity(bob.ID, testOIDCIssuer2, testSubjectA, ""))

		// CreateOIDCUser on an already-bound identity fails atomically (no stray user row)
		_, err = a.CreateOIDCUser(&OIDCCreateUserParams{
			Username: "charlie",
			Issuer:   testOIDCIssuer,
			Subject:  testSubjectA,
		})
		require.ErrorIs(t, err, ErrOIDCIdentityExists)
		_, err = a.User("charlie")
		require.ErrorIs(t, err, ErrUserNotFound)
	})
}

// TestManager_OIDC_LoginStateLifecycle verifies the single-use, expiring state store.
func TestManager_OIDC_LoginStateLifecycle(t *testing.T) {
	forEachBackend(t, func(t *testing.T, newManager newManagerFunc) {
		a := newTestManager(t, newManager, PermissionDenyAll)

		// Empty/invalid input is refused
		require.ErrorIs(t, a.CreateOIDCLoginState(nil, time.Minute), ErrInvalidArgument)
		require.ErrorIs(t, a.CreateOIDCLoginState(&OIDCLoginStateInput{StateHash: "x"}, time.Minute), ErrInvalidArgument)

		input := &OIDCLoginStateInput{
			StateHash:        "state-hash-1",
			Nonce:            "nonce-1",
			CodeVerifierHash: "verifier-hash-1",
			RedirectURL:      "/app.html",
		}
		require.Nil(t, a.CreateOIDCLoginState(input, time.Minute))

		// Consume returns the stored material
		state, err := a.ConsumeOIDCLoginState("state-hash-1")
		require.Nil(t, err)
		require.Equal(t, "nonce-1", state.Nonce)
		require.Equal(t, "verifier-hash-1", state.CodeVerifierHash)
		require.Equal(t, "/app.html", state.RedirectURL)

		// Replay fails: the row was consumed
		_, err = a.ConsumeOIDCLoginState("state-hash-1")
		require.ErrorIs(t, err, ErrOIDCStateNotFound)

		// Unknown and empty state hashes are refused
		_, err = a.ConsumeOIDCLoginState("unknown")
		require.ErrorIs(t, err, ErrOIDCStateNotFound)
		_, err = a.ConsumeOIDCLoginState("")
		require.ErrorIs(t, err, ErrOIDCStateNotFound)
	})
}

// TestManager_OIDC_LoginStateExpiry is the expired-callback acceptance at the storage layer: a
// state row past its TTL is not returned, and the sweep removes it.
func TestManager_OIDC_LoginStateExpiry(t *testing.T) {
	forEachBackend(t, func(t *testing.T, newManager newManagerFunc) {
		a := newTestManager(t, newManager, PermissionDenyAll)

		require.Nil(t, a.CreateOIDCLoginState(&OIDCLoginStateInput{
			StateHash:        "expired-state",
			Nonce:            "nonce-expired",
			CodeVerifierHash: "verifier-expired",
		}, -time.Minute)) // Already expired

		// Lookup is expiry-gated
		_, err := a.ConsumeOIDCLoginState("expired-state")
		require.ErrorIs(t, err, ErrOIDCStateNotFound)

		// The row was deleted even though the lookup failed
		require.Nil(t, a.RemoveExpiredOIDCLoginStates())
		var count int
		require.Nil(t, a.db.QueryRow(`SELECT COUNT(*) FROM oidc_login_state`).Scan(&count))
		require.Equal(t, 0, count)

		// A fresh state survives the sweep
		require.Nil(t, a.CreateOIDCLoginState(&OIDCLoginStateInput{
			StateHash:        "fresh-state",
			Nonce:            "nonce-fresh",
			CodeVerifierHash: "verifier-fresh",
		}, time.Minute))
		require.Nil(t, a.RemoveExpiredOIDCLoginStates())
		require.Nil(t, a.db.QueryRow(`SELECT COUNT(*) FROM oidc_login_state`).Scan(&count))
		require.Equal(t, 1, count)
	})
}

// TestManager_OIDC_DeletedUserCannotLogin ensures a soft-deleted account cannot be re-entered
// through its still-present OIDC binding.
func TestManager_OIDC_DeletedUserCannotLogin(t *testing.T) {
	forEachBackend(t, func(t *testing.T, newManager newManagerFunc) {
		a := newTestManager(t, newManager, PermissionDenyAll)
		u, err := a.CreateOIDCUser(&OIDCCreateUserParams{
			Username: "dave",
			Issuer:   testOIDCIssuer,
			Subject:  testSubjectA,
		})
		require.Nil(t, err)
		require.Nil(t, a.MarkUserRemoved(u))

		// The binding still exists, but resolution refuses the deleted user
		_, err = a.OIDCIdentity(testOIDCIssuer, testSubjectA)
		require.Nil(t, err)
		_, err = a.UserByOIDCIdentity(testOIDCIssuer, testSubjectA)
		require.True(t, errors.Is(err, ErrUserNotFound))
	})
}

// TestMigrationFrom11To12SQLite drives the OIDC schema migration explicitly on a database that
// is first taken back to version 11, asserting the new tables exist and are usable afterwards.
func TestMigrationFrom11To12SQLite(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "user.db")
	open := func() *Manager {
		return newTestManagerFromFile(t, filename, "", PermissionDenyAll, bcrypt.MinCost, DefaultUserStatsQueueWriterInterval)
	}
	a := open()
	testMigrationFrom11To12(t, a, `UPDATE schemaVersion SET version = 11 WHERE id = 1`,
		`DROP TABLE IF EXISTS user_oidc_identity`, `DROP TABLE IF EXISTS oidc_login_state`)
	checkMigrated11To12(t, open(), `SELECT version FROM schemaVersion WHERE id = 1`)
}

// TestMigrationFrom11To12Postgres is the PostgreSQL equivalent; skipped without a test database.
func TestMigrationFrom11To12Postgres(t *testing.T) {
	schemaDSN := dbtest.CreateTestPostgresSchema(t)
	open := func() *Manager {
		host, err := pg.Open(schemaDSN)
		require.Nil(t, err)
		a, err := NewPostgresManager(db.New(host, nil), &Config{
			DefaultAccess:       PermissionDenyAll,
			BcryptCost:          bcrypt.MinCost,
			QueueWriterInterval: DefaultUserStatsQueueWriterInterval,
		})
		require.Nil(t, err)
		t.Cleanup(func() { a.Close() })
		return a
	}
	a := open()
	testMigrationFrom11To12(t, a, `UPDATE schema_version SET version = 11 WHERE store = 'user'`,
		`DROP TABLE IF EXISTS user_oidc_identity`, `DROP TABLE IF EXISTS oidc_login_state`)
	checkMigrated11To12(t, open(), `SELECT version FROM schema_version WHERE store = 'user'`)
}

// testMigrationFrom11To12 reverts an up-to-date database to the pre-OIDC shape and closes it,
// so the next open performs the 11 -> 12 migration.
func testMigrationFrom11To12(t *testing.T, a *Manager, setVersionQuery, dropIdentityTable, dropStateTable string) {
	t.Helper()
	_, err := a.db.Exec(dropIdentityTable)
	require.Nil(t, err)
	_, err = a.db.Exec(dropStateTable)
	require.Nil(t, err)
	_, err = a.db.Exec(setVersionQuery)
	require.Nil(t, err)
	require.Nil(t, a.Close())
}

// checkMigrated11To12 asserts the migration ran and the OIDC tables accept the expected rows.
func checkMigrated11To12(t *testing.T, a *Manager, selectVersionQuery string) {
	t.Helper()
	var version int
	require.Nil(t, a.db.QueryRow(selectVersionQuery).Scan(&version))
	require.Equal(t, latestSchemaVersion, version)
	require.Nil(t, a.CreateOIDCLoginState(&OIDCLoginStateInput{
		StateHash:        "hash-1",
		Nonce:            "nonce-1",
		CodeVerifierHash: "verifier-1",
		RedirectURL:      "/app.html",
	}, time.Minute))
	state, err := a.ConsumeOIDCLoginState("hash-1")
	require.Nil(t, err)
	require.Equal(t, "nonce-1", state.Nonce)
	require.Equal(t, "verifier-1", state.CodeVerifierHash)
}

func TestManager_OIDC_SuggestUsername(t *testing.T) {
	forEachBackend(t, func(t *testing.T, newManager newManagerFunc) {
		a := newTestManager(t, newManager, PermissionDenyAll)
		require.Nil(t, a.AddUser("john-abcdef", "pw", RoleUser, false))

		name, err := a.SuggestOIDCUsername("John.Doe@example.com", "sub-123")
		require.Nil(t, err)
		require.True(t, AllowedUsername(name))
		require.Contains(t, name, "john.doe-")

		// Subject-only fallback
		name, err = a.SuggestOIDCUsername("", "sub-456")
		require.Nil(t, err)
		require.NotEmpty(t, name)
		require.True(t, AllowedUsername(name))

		// Empty everything still yields a usable name
		name, err = a.SuggestOIDCUsername("", "")
		require.Nil(t, err)
		require.True(t, AllowedUsername(name))

		// Suggested names do not collide with existing users
		_, err = a.User(name)
		require.ErrorIs(t, err, ErrUserNotFound)
	})
}
