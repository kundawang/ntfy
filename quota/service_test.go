package quota

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func testClock() (func() time.Time, func(time.Duration)) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	return func() time.Time { return now }, func(d time.Duration) { now = now.Add(d) }
}

func newTestService(t *testing.T) (*Service, func(time.Duration)) {
	t.Helper()
	clock, advance := testClock()
	secret := []byte("test-secret-0123456789abcdef")
	s := NewWithSecret(secret, clock)
	t.Cleanup(s.Close)
	return s, advance
}

func TestDayStableID_StableWithinDay(t *testing.T) {
	s, advance := newTestService(t)
	first := s.AnonymousID("ip:1.2.3.0")
	advance(time.Hour)
	second := s.AnonymousID("ip:1.2.3.0")
	require.Equal(t, first.String(), second.String())
	require.Equal(t, "20261130", first.Day())
	require.True(t, strings.HasPrefix(first.String(), "q_anon_20261130_"))
}

func TestDayStableID_ChangesAcrossDayBoundary(t *testing.T) {
	s, advance := newTestService(t)
	before := s.AnonymousID("ip:1.2.3.0")
	advance(13 * time.Hour) // 2026-12-01 01:00 UTC
	after := s.AnonymousID("ip:1.2.3.0")
	require.NotEqual(t, before.String(), after.String())
	require.Equal(t, "20261201", after.Day())
	require.True(t, strings.HasPrefix(after.String(), "q_anon_20261201_"))
}

func TestDayStableID_DiffersByIP(t *testing.T) {
	s, _ := newTestService(t)
	a := s.AnonymousID("ip:1.2.3.0")
	b := s.AnonymousID("ip:5.6.7.0")
	require.NotEqual(t, a.String(), b.String())
}

func TestDayStableID_SameMaskedPrefixSharesID(t *testing.T) {
	// Two hosts behind one shared egress prefix (the masked limiter key) get one identifier:
	// the receipt cannot tell the clients apart, which is the point.
	s, _ := newTestService(t)
	require.Equal(t, s.AnonymousID("ip:10.0.0.0").String(), s.AnonymousID("ip:10.0.0.0").String())
}

func TestDayStableID_AnonymousAndAuthenticatedSpacesDiffer(t *testing.T) {
	// Even when the limiter keys happen to be equal, the scopes must not share an identifier.
	s, _ := newTestService(t)
	anon := s.AnonymousID("ip:1.2.3.0")
	auth := s.AuthenticatedID("ip:1.2.3.0")
	require.NotEqual(t, anon.String(), auth.String())
	require.True(t, strings.HasPrefix(anon.String(), "q_anon_"))
	require.True(t, strings.HasPrefix(auth.String(), "q_user_"))

	// Two authenticated keys also differ from each other.
	other := s.AuthenticatedID("user:abc")
	require.NotEqual(t, auth.String(), other.String())
}

func TestDayStableID_NotReversible(t *testing.T) {
	s, _ := newTestService(t)
	id := s.AnonymousID("ip:1.2.3.0").String()
	// The identifier must not contain the limiter key or any part of the address
	require.NotContains(t, id, "1.2.3")
	require.NotContains(t, id, "ip:")
	require.Len(t, id, len("q_anon_20261130_")+dayStableIDLen)
}

func TestDayStableID_SecretDependentAndDeterministic(t *testing.T) {
	clock, _ := testClock()
	a := NewWithSecret([]byte("secret-a"), clock)
	b := NewWithSecret([]byte("secret-b"), clock)
	c := NewWithSecret([]byte("secret-a"), clock)
	t.Cleanup(a.Close)
	t.Cleanup(b.Close)
	t.Cleanup(c.Close)
	require.NotEqual(t, a.AnonymousID("ip:1.2.3.0").String(), b.AnonymousID("ip:1.2.3.0").String())
	require.Equal(t, a.AnonymousID("ip:1.2.3.0").String(), c.AnonymousID("ip:1.2.3.0").String())
}

func TestNewForCluster_IdentifiersMatchAcrossNodes(t *testing.T) {
	// Two "nodes" built from the same cluster secret mint identical identifiers; a node with a
	// different secret does not, and a blank secret still yields a working random-keyed service
	node1 := NewForCluster("shared-cluster-secret")
	node2 := NewForCluster("shared-cluster-secret")
	node3 := NewForCluster("other-cluster-secret")
	single := NewForCluster("")
	t.Cleanup(node1.Close)
	t.Cleanup(node2.Close)
	t.Cleanup(node3.Close)
	t.Cleanup(single.Close)
	require.Equal(t, node1.AnonymousID("ip:1.2.3.0").String(), node2.AnonymousID("ip:1.2.3.0").String())
	require.NotEqual(t, node1.AnonymousID("ip:1.2.3.0").String(), node3.AnonymousID("ip:1.2.3.0").String())
	require.NotEmpty(t, single.AnonymousID("ip:1.2.3.0").String())
}

func TestService_RecordsAllowedAndDenied(t *testing.T) {
	s, _ := newTestService(t)
	id := s.AnonymousID("ip:1.2.3.0")
	s.Record(id, KindMessages, OutcomeAllowed)
	s.Record(id, KindMessages, OutcomeAllowed)
	s.Record(id, KindMessages, OutcomeDenied)
	s.Record(id, KindRequests, OutcomeAllowed)
	stats := s.Stats(id)
	require.Equal(t, int64(2), stats[KindMessages][OutcomeAllowed])
	require.Equal(t, int64(1), stats[KindMessages][OutcomeDenied])
	require.Equal(t, int64(1), stats[KindRequests][OutcomeAllowed])
	require.Equal(t, int64(0), stats[KindRequests][OutcomeDenied])
}

func TestService_StatsAreIsolatedByID(t *testing.T) {
	s, _ := newTestService(t)
	a := s.AnonymousID("ip:1.2.3.0")
	b := s.AnonymousID("ip:5.6.7.0")
	s.Record(a, KindMessages, OutcomeDenied)
	require.Empty(t, s.Stats(b))
	require.Equal(t, int64(1), s.Stats(a)[KindMessages][OutcomeDenied])
}

func TestService_PrunesExpiredDays(t *testing.T) {
	s, advance := newTestService(t)
	old := s.AnonymousID("ip:1.2.3.0")
	s.Record(old, KindMessages, OutcomeAllowed)
	require.Len(t, s.days, 1)

	advance(25 * time.Hour) // A new UTC day; the old day's counters are now past retainDays
	s.prune()
	require.Empty(t, s.days)
	require.Empty(t, s.Stats(old)) // The old identifier's diagnostics are gone

	// The new day starts clean under a new identifier
	fresh := s.AnonymousID("ip:1.2.3.0")
	require.NotEqual(t, old.String(), fresh.String())
	require.Empty(t, s.Stats(fresh))
}

func TestService_RolloverDropsOldAndKeepsNew(t *testing.T) {
	s, advance := newTestService(t)
	dayOne := s.AnonymousID("ip:1.2.3.0")
	s.Record(dayOne, KindMessages, OutcomeAllowed)
	advance(25 * time.Hour)
	dayTwo := s.AnonymousID("ip:1.2.3.0")
	s.Record(dayTwo, KindMessages, OutcomeAllowed)
	s.prune()
	// The expired day is gone, the current day remains
	require.NotContains(t, s.days, dayOne.Day())
	require.Contains(t, s.days, dayTwo.Day())
	require.Empty(t, s.Stats(dayOne))
	require.Equal(t, int64(1), s.Stats(dayTwo)[KindMessages][OutcomeAllowed])
}

func TestService_PruneKeepsTheCurrentDay(t *testing.T) {
	s, advance := newTestService(t)
	id := s.AnonymousID("ip:1.2.3.0")
	s.Record(id, KindMessages, OutcomeAllowed)
	advance(pruneInterval) // Still the same UTC day
	s.prune()
	require.Contains(t, s.days, id.Day())
	require.Equal(t, int64(1), s.Stats(id)[KindMessages][OutcomeAllowed])
}

func TestService_RecordZeroIDIsNoOp(t *testing.T) {
	s, _ := newTestService(t)
	s.Record(DayStableID{}, KindMessages, OutcomeAllowed)
	require.Empty(t, s.days)
}
