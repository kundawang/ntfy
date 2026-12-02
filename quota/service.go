// Package quota mints the privacy-preserving identifier a rate-limit receipt is keyed to, and
// keeps the per-identifier diagnostic counters behind it. The identifier is an HMAC of the
// visitor's limiter key and the UTC day, truncated to a short opaque string: stable for one day
// for everyone sharing one limiter key, different the next day, and impossible to turn back into
// an IP address or user id without the server's secret. Nothing here ever sees message bodies,
// tokens or raw IPs: the limiter key (see package visitor) is the only identity input.
package quota

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"
)

const (
	tag = "quota"

	// dayStableIDLen is the length of the identifier's hex body (16 hex chars = 64 bits): long
	// enough that a day's identifiers cannot be guessed or enumerated, short enough for a header
	dayStableIDLen = 16

	// pruneInterval is how often the counters of past days are removed
	pruneInterval = 10 * time.Minute

	// retainDays is how many days of counters are kept: the current UTC day only. A day that has
	// ended is expired and removed on the next prune (within pruneInterval); a clock stepped back
	// a little cannot resurrect a pruned day, because a new day's identifiers are different anyway.
	retainDays = 1
)

// dayStableIDScope separates the identifier spaces so that identities can never be matched
// across them: an anonymous and an authenticated visitor must never share an identifier, even
// though a user without a tier shares the anonymous visitor's limiter key.
type dayStableIDScope string

const (
	scopeAnonymous     dayStableIDScope = "anon"
	scopeAuthenticated dayStableIDScope = "user"
)

// Outcome is what a limited request ended in
type Outcome uint8

const (
	// OutcomeAllowed is a request the limiter admitted
	OutcomeAllowed Outcome = iota
	// OutcomeDenied is a request the limiter rejected (a 429)
	OutcomeDenied
	numOutcomes
)

// Kind is the limited resource a counter row describes. It mirrors limit.Kind's stable names so
// the receipt says which limit fired without this package importing the limit package.
type Kind string

// The kinds receipts are kept for. The names must stay stable: they appear in receipts.
const (
	KindRequests  Kind = "requests"
	KindMessages  Kind = "messages"
	KindEmails    Kind = "emails"
	KindCalls     Kind = "calls"
	KindBandwidth Kind = "bandwidth"
	KindTopics    Kind = "topics"
	KindAccount   Kind = "account"
	KindAuth      Kind = "auth"
)

// DayStableID is the opaque, day-stable identifier a receipt exposes
type DayStableID struct {
	value string // "q_<scope>_<day>_<hex>"
	day   string // UTC day the identifier belongs to, "YYYYMMDD"
}

// String returns the identifier as carried in receipts and headers; it reveals no identity
func (id DayStableID) String() string {
	return id.value
}

// Day returns the UTC day the identifier belongs to, "YYYYMMDD"
func (id DayStableID) Day() string {
	return id.day
}

// IsZero reports whether the identifier is unset
func (id DayStableID) IsZero() bool {
	return id.value == ""
}

// Service mints identifiers and keeps their counters. It holds no identity beyond the HMAC
// inputs: an identifier cannot be reversed, and a restart with a new secret invalidates the old
// identifiers rather than extending their lifetime.
type Service struct {
	now    func() time.Time // Injectable clock, for tests
	secret []byte           // HMAC key; random per process unless one was supplied
	mu     sync.Mutex
	days   map[string]map[string]*dayCounters // UTC day -> identifier value -> counters
	stop   chan struct{}
	stopWG sync.WaitGroup
}

// dayCounters is one identifier's outcomes per kind for one day
type dayCounters struct {
	counters map[Kind][numOutcomes]int64
}

// New creates a Service with a random per-process secret and starts its prune loop
func New() *Service {
	return NewWithSecret(randomSecret(), time.Now)
}

// NewForCluster creates a Service whose identifiers every node of a cluster mint identically.
// The cluster secret is domain-separated before becoming the HMAC key, so it cannot be used to
// forge or verify anything else the secret protects. A blank secret yields a random one, which
// is fine on a single node, where identifiers only have to agree with themselves.
func NewForCluster(clusterSecret string) *Service {
	if clusterSecret == "" {
		return New()
	}
	derived := hmac.New(sha256.New, []byte(clusterSecret))
	derived.Write([]byte("ntfy-quota-day-stable-id-v1"))
	return NewWithSecret(derived.Sum(nil), time.Now)
}

// NewWithSecret creates a Service with the given secret and clock. The secret keeps identifiers
// stable across restarts when one is provided; a zero-length secret is replaced by a random one.
func NewWithSecret(secret []byte, now func() time.Time) *Service {
	if len(secret) == 0 {
		secret = randomSecret()
	}
	if now == nil {
		now = time.Now
	}
	s := &Service{
		now:    now,
		secret: secret,
		days:   make(map[string]map[string]*dayCounters),
		stop:   make(chan struct{}),
	}
	s.stopWG.Add(1)
	go s.runPrune()
	return s
}

// AnonymousID returns the day-stable identifier of an anonymous visitor (or an authenticated
// user without a tier, who shares the IP key's limits). The limiter key is "ip:<prefix>" and
// carries only the masked prefix, never the raw address.
func (s *Service) AnonymousID(limiterKey string) DayStableID {
	return s.id(scopeAnonymous, limiterKey)
}

// AuthenticatedID returns the day-stable identifier of a user whose limits are keyed to their
// account. It is in a separate identifier space from AnonymousID, so an account and an IP can
// never be linked through matching identifiers.
func (s *Service) AuthenticatedID(limiterKey string) DayStableID {
	return s.id(scopeAuthenticated, limiterKey)
}

// id mints "q_<scope>_<day>_<hmac>" for the given UTC day. The HMAC binds the scope, day and
// limiter key; nothing about the key can be recovered from the output.
func (s *Service) id(scope dayStableIDScope, limiterKey string) DayStableID {
	now := s.now().UTC()
	day := now.Format("20060102")
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(scope))
	mac.Write([]byte("|"))
	mac.Write([]byte(day))
	mac.Write([]byte("|"))
	mac.Write([]byte(limiterKey))
	sum := hex.EncodeToString(mac.Sum(nil))
	return DayStableID{
		value: "q_" + string(scope) + "_" + day + "_" + sum[:dayStableIDLen],
		day:   day,
	}
}

// Record notes one outcome of the given kind for the identifier, creating its row as needed.
// Only the identifier, the kind and the outcome are stored: no request content ever reaches here.
func (s *Service) Record(id DayStableID, kind Kind, outcome Outcome) {
	if id.IsZero() {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, ok := s.days[id.day]
	if !ok {
		rows = make(map[string]*dayCounters)
		s.days[id.day] = rows
	}
	row, ok := rows[id.value]
	if !ok {
		row = &dayCounters{counters: make(map[Kind][numOutcomes]int64)}
		rows[id.value] = row
	}
	counts := row.counters[kind]
	counts[outcome]++
	row.counters[kind] = counts
}

// Stats returns the identifier's counters for its day, for the kinds it has rows for
func (s *Service) Stats(id DayStableID) map[Kind][numOutcomes]int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	stats := make(map[Kind][numOutcomes]int64)
	if rows, ok := s.days[id.day]; ok {
		if row, ok := rows[id.value]; ok {
			for kind, counts := range row.counters {
				stats[kind] = counts
			}
		}
	}
	return stats
}

// runPrune removes every day older than retainDays until Close
func (s *Service) runPrune() {
	defer s.stopWG.Done()
	ticker := time.NewTicker(pruneInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.prune()
		case <-s.stop:
			return
		}
	}
}

// prune drops the counters of all days but the most recent retainDays
func (s *Service) prune() {
	cutoff := s.now().UTC().AddDate(0, 0, -(retainDays - 1)).Format("20060102")
	s.mu.Lock()
	defer s.mu.Unlock()
	for day := range s.days {
		if day < cutoff {
			delete(s.days, day)
		}
	}
}

// Close stops the prune loop. Idempotent.
func (s *Service) Close() {
	close(s.stop)
	s.stopWG.Wait()
}

// randomSecret returns 32 random bytes for the HMAC key
func randomSecret() []byte {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		panic("crypto/rand failed: " + err.Error()) // Should never happen on a sane system
	}
	return secret
}
