//go:build !nofirebase

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"firebase.google.com/go/v4/messaging"
	"github.com/stretchr/testify/require"
	"heckel.io/ntfy/v2/model"
	"heckel.io/ntfy/v2/user"
	"heckel.io/ntfy/v2/util"
)

// fakeFCMDeviceSender is a scriptable fake FCM for per-token delivery tests. It records every
// attempt (including retried ones), can script a 429 with Retry-After per token, report invalid
// tokens, and track in-flight concurrency.
type fakeFCMDeviceSender struct {
	mu            sync.Mutex
	attempts      []fakeFCMDeviceAttempt
	script        map[string][]error // Per-token error queue; nil/empty queue means success
	invalidTokens map[string]bool
	accepted      atomic.Int64

	inFlight    atomic.Int32
	maxInFlight atomic.Int32
	block       chan struct{} // When non-nil, every send blocks until this is closed
}

type fakeFCMDeviceAttempt struct {
	Token string
	Msg   *messaging.Message
}

func newFakeFCMDeviceSender() *fakeFCMDeviceSender {
	return &fakeFCMDeviceSender{
		script:        make(map[string][]error),
		invalidTokens: make(map[string]bool),
	}
}

// SendToToken implements firebaseDeviceTokenSender (the production token-send interface).
func (f *fakeFCMDeviceSender) SendToToken(_ context.Context, token string, m *messaging.Message) error {
	f.inFlight.Add(1)
	defer f.inFlight.Add(-1)
	for {
		cur := f.inFlight.Load()
		max := f.maxInFlight.Load()
		if cur <= max || f.maxInFlight.CompareAndSwap(max, cur) {
			break
		}
	}
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.attempts = append(f.attempts, fakeFCMDeviceAttempt{Token: token, Msg: m})
	if f.invalidTokens[token] {
		return errFCMInvalidToken
	}
	if q := f.script[token]; len(q) > 0 {
		err := q[0]
		f.script[token] = q[1:]
		return err
	}
	f.accepted.Add(1)
	return nil
}

// Send also implements the topic firebaseSender interface, so the fake can be wired through
// newFirebaseClient / newFirebaseDeviceDeliveryFromConfig.
func (f *fakeFCMDeviceSender) Send(_ *messaging.Message) error {
	f.accepted.Add(1)
	return nil
}

func (f *fakeFCMDeviceSender) snapshot() []fakeFCMDeviceAttempt {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append(make([]fakeFCMDeviceAttempt, 0, len(f.attempts)), f.attempts...)
}

func (f *fakeFCMDeviceSender) attemptCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.attempts)
}

func (f *fakeFCMDeviceSender) attemptsFor(token string) []fakeFCMDeviceAttempt {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]fakeFCMDeviceAttempt, 0)
	for _, a := range f.attempts {
		if a.Token == token {
			out = append(out, a)
		}
	}
	return out
}

func (f *fakeFCMDeviceSender) messagesFor(token string) []*messaging.Message {
	attempts := f.attemptsFor(token)
	msgs := make([]*messaging.Message, 0, len(attempts))
	for _, a := range attempts {
		msgs = append(msgs, a.Msg)
	}
	return msgs
}

func (f *fakeFCMDeviceSender) countTopic(topic string) int {
	count := 0
	for _, a := range f.snapshot() {
		if a.Msg != nil && a.Msg.Data["topic"] == topic {
			count++
		}
	}
	return count
}

func (f *fakeFCMDeviceSender) countMessageBody(body string) int {
	count := 0
	for _, a := range f.snapshot() {
		if a.Msg != nil && a.Msg.Data["message"] == body {
			count++
		}
	}
	return count
}

// script429 queues one FCM 429 response carrying the given Retry-After value for a token.
func (f *fakeFCMDeviceSender) script429(token, retryAfter string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.script[token] = append(f.script[token], &firebaseSendError{
		err: errors.New("429 Too Many Requests"),
		response: &firebaseResponse{
			status:     http.StatusTooManyRequests,
			retryAfter: retryAfter,
		},
	})
}

// recordedSleeper replaces the real retry wait in tests and records the requested delays.
type recordedSleeper struct {
	mu    sync.Mutex
	waits []time.Duration
}

func (s *recordedSleeper) sleep(_ context.Context, d time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.waits = append(s.waits, d)
	return nil
}

func (s *recordedSleeper) durations() []time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append(make([]time.Duration, 0, len(s.waits)), s.waits...)
}

func newTestDeviceDelivery(fake *fakeFCMDeviceSender, auther user.Auther) (*firebaseDeviceDelivery, *recordedSleeper) {
	d := newFirebaseDeviceDelivery(fake, auther)
	sleeper := &recordedSleeper{}
	d.sleep = sleeper.sleep
	return d, sleeper
}

func deviceRegisterBody(token, device string, topics ...string) string {
	b, _ := json.Marshal(apiFirebaseDeviceRegisterRequest{
		Token:         token,
		Device:        device,
		Subscriptions: topics,
	})
	return string(b)
}

// fcmEnvelopeTarget extracts the top-level FCM targeting fields from the serialized message.
// The SDK marks messaging.Message.Token deprecated in favor of Fid, but FCM registration tokens
// are still carried by the "token" JSON field, so tests assert the wire contract directly.
func fcmEnvelopeTarget(t *testing.T, m *messaging.Message) (token, topic string) {
	t.Helper()
	raw, err := json.Marshal(m)
	require.NoError(t, err)
	var envelope struct {
		Token string `json:"token"`
		Topic string `json:"topic"`
	}
	require.NoError(t, json.Unmarshal(raw, &envelope))
	return envelope.Token, envelope.Topic
}

// TestFirebaseDeviceScenario is the end-to-end slice verification called for in the task:
// fake FCM, two devices, a duplicate (idempotent) registration, one scripted 429 with
// Retry-After, and the permission checks around subscription revocation. It drives the real
// HTTP handlers and the real dispatch hook through an in-process Server.
func TestFirebaseDeviceScenario(t *testing.T) {
	conf := newTestConfig(t, "")
	s := newTestServer(t, conf)

	fake := newFakeFCMDeviceSender()
	delivery, sleeper := newTestDeviceDelivery(fake, &testAuther{Allow: true})
	s.firebaseDevices = delivery

	jsonHeaders := map[string]string{"Content-Type": "application/json"}

	// Two devices report their COMPLETE subscription sets.
	rr := request(t, s, http.MethodPut, apiFirebaseDevicesPath,
		deviceRegisterBody("fcm-token-A", "device-A", "news", "secret"), jsonHeaders)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.Equal(t, `{"success":true}`+"\n", rr.Body.String())

	rr = request(t, s, http.MethodPut, apiFirebaseDevicesPath,
		deviceRegisterBody("fcm-token-B", "device-B", "news"), jsonHeaders)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

	// Duplicate registration of device A with the identical full set must be idempotent:
	// still exactly two tokens, no duplicate records.
	rr = request(t, s, http.MethodPut, apiFirebaseDevicesPath,
		deviceRegisterBody("fcm-token-A", "device-A", "secret", "news"), jsonHeaders) // reordered, same set
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.Equal(t, 2, delivery.registry.Len())
	require.Len(t, delivery.registry.TokensForTopic("news"), 2)
	require.Len(t, delivery.registry.TokensForTopic("secret"), 1)

	// One 429 with Retry-After: 2s is scripted for device A's first send.
	fake.script429("fcm-token-A", "2")

	// Publish to "news": both devices are subscribed. The fan-out runs asynchronously via
	// the dispatch hook; wait for the three FCM attempts (A: 429 + retry, B: one).
	rr = request(t, s, http.MethodPut, "/news", "hello news", nil)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	waitFor(t, func() bool { return fake.attemptCount() >= 3 })

	// Send counts: three attempts total, but only two messages accepted by FCM (the 429
	// attempt was rejected and retried). Per token: A was attempted twice, B once.
	require.Equal(t, 3, fake.attemptCount())
	require.Equal(t, int64(2), fake.accepted.Load())
	require.Len(t, fake.attemptsFor("fcm-token-A"), 2)
	require.Len(t, fake.attemptsFor("fcm-token-B"), 1)
	// The 429's Retry-After was honored as the retry delay (the test sleeper records it
	// instead of really sleeping).
	require.Equal(t, []time.Duration{2 * time.Second}, sleeper.durations())

	// Every recorded message is a token-targeted send with no topic envelope.
	for _, a := range fake.snapshot() {
		envToken, envTopic := fcmEnvelopeTarget(t, a.Msg)
		require.Equal(t, "", envTopic)
		require.NotEmpty(t, envToken)
		require.Equal(t, a.Token, envToken) // Envelope matches the send argument
	}
	msgsA := fake.messagesFor("fcm-token-A")
	require.Len(t, msgsA, 2)
	lastA := msgsA[len(msgsA)-1]
	envToken, envTopic := fcmEnvelopeTarget(t, lastA)
	require.Equal(t, "fcm-token-A", envToken)
	require.Equal(t, "", envTopic)
	require.Equal(t, "message", lastA.Data["event"])
	require.Equal(t, "news", lastA.Data["topic"])
	require.Equal(t, "hello news", lastA.Data["message"])
	msgsB := fake.messagesFor("fcm-token-B")
	require.Len(t, msgsB, 1)
	require.Equal(t, "hello news", msgsB[0].Data["message"])

	// Publish to "secret": only device A's full set contains it; the protected body goes out.
	rr = request(t, s, http.MethodPut, "/secret", "top-secret-content", nil)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	waitFor(t, func() bool { return fake.countTopic("secret") >= 1 })
	require.Equal(t, 1, fake.countTopic("secret"))
	secretMsgs := fake.messagesFor("fcm-token-A")
	var secretMsg *messaging.Message
	for _, m := range secretMsgs {
		if m.Data["topic"] == "secret" {
			secretMsg = m
		}
	}
	require.NotNil(t, secretMsg)
	require.Equal(t, "top-secret-content", secretMsg.Data["message"])

	// Subscription revocation: device A re-reports its COMPLETE set without "secret". This is
	// the full-state sync contract: the omitted topic is unsubscribed immediately.
	rr = request(t, s, http.MethodPut, apiFirebaseDevicesPath,
		deviceRegisterBody("fcm-token-A", "device-A", "news"), jsonHeaders)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.Equal(t, 2, delivery.registry.Len()) // Token still registered for "news"
	require.Empty(t, delivery.registry.TokensForTopic("secret"))
	require.Len(t, delivery.registry.TokensForTopic("news"), 2)

	// A further publish to the revoked topic must not reach any device. The zero-candidate
	// fan-out makes no FCM call; give the async hook a moment to run and then assert the
	// attempt set is unchanged and the revoked body never left the server.
	beforeRevokePublish := fake.attemptCount()
	rr = request(t, s, http.MethodPut, "/secret", "secret-after-revoke", nil)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	time.Sleep(300 * time.Millisecond)
	require.Equal(t, beforeRevokePublish, fake.attemptCount())
	require.Equal(t, 0, fake.countMessageBody("secret-after-revoke"))
	require.Equal(t, 1, fake.countTopic("secret")) // Only the pre-revocation send exists
}

// TestFirebaseDeviceDelivery_ACLRevocationDowngradesContent verifies the second permission
// layer: even with a stale registry entry, a principal without read permission receives only
// a poll_request (generic "New message"), never the protected body.
func TestFirebaseDeviceDelivery_ACLRevocationDowngradesContent(t *testing.T) {
	fake := newFakeFCMDeviceSender()
	d, _ := newTestDeviceDelivery(fake, &testAuther{Allow: false}) // ACL denies read
	d.registry.Upsert(&firebaseDevice{Token: "tok-protected", DeviceID: "dev-x", Subscriptions: []string{"protected"}})

	m := model.NewDefaultMessage("protected", "super-secret-payload")
	rep := d.Deliver(context.Background(), m)
	require.Equal(t, 1, rep.Candidates)
	require.Equal(t, 1, rep.Sent)
	require.Equal(t, 0, rep.Failed)

	msgs := fake.messagesFor("tok-protected")
	require.Len(t, msgs, 1)
	fbm := msgs[0]
	envToken, envTopic := fcmEnvelopeTarget(t, fbm)
	require.Equal(t, "tok-protected", envToken)
	require.Equal(t, "", envTopic)
	require.Equal(t, "poll_request", fbm.Data["event"])
	require.Equal(t, newMessageBody, fbm.Data["message"])
	require.NotContains(t, fbm.Data["message"], "super-secret-payload")
	raw, err := json.Marshal(fbm)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "super-secret-payload")
}

// TestFirebaseDeviceDelivery_AllowedSendsFullContent is the allow-side counterpart of the
// downgrade test.
func TestFirebaseDeviceDelivery_AllowedSendsFullContent(t *testing.T) {
	fake := newFakeFCMDeviceSender()
	d, _ := newTestDeviceDelivery(fake, &testAuther{Allow: true})
	d.registry.Upsert(&firebaseDevice{Token: "tok-ok", Subscriptions: []string{"open"}})

	rep := d.Deliver(context.Background(), model.NewDefaultMessage("open", "public-body"))
	require.Equal(t, 1, rep.Sent)
	msgs := fake.messagesFor("tok-ok")
	require.Len(t, msgs, 1)
	require.Equal(t, "message", msgs[0].Data["event"])
	require.Equal(t, "public-body", msgs[0].Data["message"])
}

// TestFirebaseDeviceDelivery_InvalidTokenCleanup verifies that FCM-reported dead tokens are
// removed from the registry and counted, while healthy tokens keep receiving.
func TestFirebaseDeviceDelivery_InvalidTokenCleanup(t *testing.T) {
	fake := newFakeFCMDeviceSender()
	fake.invalidTokens["dead-token"] = true
	d, _ := newTestDeviceDelivery(fake, &testAuther{Allow: true})
	d.registry.Upsert(&firebaseDevice{Token: "good-token", Subscriptions: []string{"t"}})
	d.registry.Upsert(&firebaseDevice{Token: "dead-token", Subscriptions: []string{"t"}})

	rep := d.Deliver(context.Background(), model.NewDefaultMessage("t", "hi"))
	require.Equal(t, 2, rep.Candidates)
	require.Equal(t, 1, rep.Sent)
	require.Equal(t, 1, rep.Invalid)
	require.Equal(t, 1, rep.Failed)
	require.Equal(t, 1, d.registry.Len())
	_, ok := d.registry.Get("dead-token")
	require.False(t, ok, "invalid token must be cleaned up")
	_, ok = d.registry.Get("good-token")
	require.True(t, ok, "valid token must remain registered")
}

// TestFirebaseDeviceDelivery_BoundedConcurrency verifies the semaphore bounds concurrent FCM
// calls even with many candidate tokens.
func TestFirebaseDeviceDelivery_BoundedConcurrency(t *testing.T) {
	fake := newFakeFCMDeviceSender()
	fake.block = make(chan struct{})
	d, _ := newTestDeviceDelivery(fake, &testAuther{Allow: true})
	d.concurrency = 4
	const n = 20
	for i := 0; i < n; i++ {
		d.registry.Upsert(&firebaseDevice{
			Token:         fmt.Sprintf("tok-%02d", i),
			Subscriptions: []string{"bulk"},
		})
	}

	done := make(chan *firebaseDeviceDeliveryReport, 1)
	go func() { done <- d.Deliver(context.Background(), model.NewDefaultMessage("bulk", "x")) }()
	waitFor(t, func() bool { return fake.maxInFlight.Load() == 4 })
	require.LessOrEqual(t, fake.maxInFlight.Load(), int32(4))
	close(fake.block)

	rep := <-done
	require.Equal(t, n, rep.Candidates)
	require.Equal(t, n, rep.Sent)
	require.Equal(t, 0, rep.Failed)
	require.Equal(t, int32(4), fake.maxInFlight.Load())
}

// TestFirebaseDeviceRegistry_IdempotentFullSetAndRotation covers the store semantics directly:
// full-set replacement, duplicate reports, token rotation via device id, and deletion.
func TestFirebaseDeviceRegistry_IdempotentFullSetAndRotation(t *testing.T) {
	r := newFirebaseDeviceRegistry()

	d1 := r.Upsert(&firebaseDevice{Token: "t1", DeviceID: "dev1", Subscriptions: []string{"a", "b"}})
	require.Equal(t, []string{"a", "b"}, d1.Subscriptions)

	// Full-set report without "a" replaces the set.
	r.Upsert(&firebaseDevice{Token: "t1", DeviceID: "dev1", Subscriptions: []string{"b"}})
	require.Equal(t, 1, r.Len())
	require.Empty(t, r.TokensForTopic("a"))
	require.Len(t, r.TokensForTopic("b"), 1)

	// Repeating the same report is idempotent.
	r.Upsert(&firebaseDevice{Token: "t1", DeviceID: "dev1", Subscriptions: []string{"b"}})
	require.Equal(t, 1, r.Len())

	// Same stable device id with a rotated token retires the old token.
	r.Upsert(&firebaseDevice{Token: "t1-new", DeviceID: "dev1", Subscriptions: []string{"b"}})
	require.Equal(t, 1, r.Len())
	_, ok := r.Get("t1")
	require.False(t, ok)
	_, ok = r.Get("t1-new")
	require.True(t, ok)

	// A second device joins the topic; token dedup means two candidates max.
	r.Upsert(&firebaseDevice{Token: "t2", DeviceID: "dev2", Subscriptions: []string{"b"}})
	require.Len(t, r.TokensForTopic("b"), 2)

	require.True(t, r.RemoveDevice("dev2"))
	require.Equal(t, 1, r.Len())
	require.True(t, r.RemoveToken("t1-new"))
	require.Equal(t, 0, r.Len())
	require.False(t, r.RemoveToken("missing"))
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Unix(1700000000, 0)
	futureHTTPDate := now.Add(30 * time.Second).UTC().Format(http.TimeFormat)
	pastHTTPDate := now.Add(-10 * time.Second).UTC().Format(http.TimeFormat)
	cases := []struct {
		name  string
		value string
		want  time.Duration
		ok    bool
	}{
		{"delta seconds", "2", 2 * time.Second, true},
		{"zero seconds", "0", 0, true},
		{"negative seconds clamp", "-5", 0, true},
		{"http date future", futureHTTPDate, 30 * time.Second, true},
		{"http date past clamps zero", pastHTTPDate, 0, true},
		{"garbage", "soon", 0, false},
		{"empty", "", 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseRetryAfter(tc.value, now)
			require.Equal(t, tc.ok, ok)
			if ok {
				require.Equal(t, tc.want, got)
			}
		})
	}
}

func TestFCMRetryDelay_Classification(t *testing.T) {
	now := time.Now()
	delay, ok := fcmRetryDelay(&firebaseSendError{
		response: &firebaseResponse{status: http.StatusTooManyRequests, retryAfter: "30"},
	}, 1, now, 60*time.Second)
	require.True(t, ok)
	require.Equal(t, 30*time.Second, delay)

	// Retry-After above the cap is clamped.
	delay, ok = fcmRetryDelay(&firebaseSendError{
		response: &firebaseResponse{status: http.StatusTooManyRequests, retryAfter: "999"},
	}, 1, now, 60*time.Second)
	require.True(t, ok)
	require.Equal(t, 60*time.Second, delay)

	// Missing Retry-After falls back to exponential backoff (attempt 1 -> 1s).
	delay, ok = fcmRetryDelay(&firebaseSendError{
		response: &firebaseResponse{status: http.StatusTooManyRequests},
	}, 1, now, 60*time.Second)
	require.True(t, ok)
	require.Equal(t, time.Second, delay)

	// Second failure backs off longer.
	delay, ok = fcmRetryDelay(&firebaseSendError{
		response: &firebaseResponse{status: http.StatusTooManyRequests},
	}, 2, now, 60*time.Second)
	require.True(t, ok)
	require.Equal(t, 2*time.Second, delay)

	// Non-429 errors are not retried by this path.
	_, ok = fcmRetryDelay(&firebaseSendError{
		response: &firebaseResponse{status: http.StatusInternalServerError},
	}, 1, now, 60*time.Second)
	require.False(t, ok)
	_, ok = fcmRetryDelay(errors.New("network down"), 1, now, 60*time.Second)
	require.False(t, ok)

	// Invalid-token sentinel is classified as dead.
	require.True(t, isInvalidFCMTokenError(errFCMInvalidToken))
	require.False(t, isInvalidFCMTokenError(&firebaseSendError{
		err:      errors.New("boom"),
		response: &firebaseResponse{status: http.StatusBadRequest},
	}))
}

// TestServer_FirebaseDevices_DisabledByDefault locks the optional semantics: without the
// feature wired, the API is 404 (and enabling the config flag without a Firebase key does not
// activate it either).
func TestServer_FirebaseDevices_DisabledByDefault(t *testing.T) {
	s := newTestServer(t, newTestConfig(t, ""))
	rr := request(t, s, http.MethodPut, apiFirebaseDevicesPath,
		deviceRegisterBody("tok", "dev", "t"), map[string]string{"Content-Type": "application/json"})
	require.Equal(t, http.StatusNotFound, rr.Code)
	rr = request(t, s, http.MethodDelete, apiFirebaseDevicesPath,
		`{"token":"tok"}`, map[string]string{"Content-Type": "application/json"})
	require.Equal(t, http.StatusNotFound, rr.Code)

	conf := newTestConfig(t, "")
	conf.FirebaseDeviceDelivery = true // Flag on, but no firebase-key-file -> no delivery slice
	s2 := newTestServer(t, conf)
	require.Nil(t, s2.firebaseDevices)
	rr = request(t, s2, http.MethodPut, apiFirebaseDevicesPath,
		deviceRegisterBody("tok", "dev", "t"), map[string]string{"Content-Type": "application/json"})
	require.Equal(t, http.StatusNotFound, rr.Code)
}

// TestServer_FirebaseDevices_Validation covers request validation and the delete flow.
func TestServer_FirebaseDevices_Validation(t *testing.T) {
	s := newTestServer(t, newTestConfig(t, ""))
	d, _ := newTestDeviceDelivery(newFakeFCMDeviceSender(), &testAuther{Allow: true})
	s.firebaseDevices = d
	jsonHeaders := map[string]string{"Content-Type": "application/json"}

	// Missing/blank token -> 400 / 40070
	rr := request(t, s, http.MethodPut, apiFirebaseDevicesPath,
		deviceRegisterBody("   ", "dev", "t"), jsonHeaders)
	require.Equal(t, http.StatusBadRequest, rr.Code)
	require.Contains(t, rr.Body.String(), `"code":40070`)

	// Invalid topic name -> 400 / 40071
	rr = request(t, s, http.MethodPut, apiFirebaseDevicesPath,
		deviceRegisterBody("tok-bad-topic", "dev", "bad topic!"), jsonHeaders)
	require.Equal(t, http.StatusBadRequest, rr.Code)
	require.Contains(t, rr.Body.String(), `"code":40071`)

	// Too many subscriptions -> 400 / 40072
	topics := make([]string, firebaseDeviceMaxSubscriptions+1)
	for i := range topics {
		topics[i] = fmt.Sprintf("topic%03d", i)
	}
	body, _ := json.Marshal(apiFirebaseDeviceRegisterRequest{Token: "tok-many", Subscriptions: topics})
	rr = request(t, s, http.MethodPut, apiFirebaseDevicesPath, string(body), jsonHeaders)
	require.Equal(t, http.StatusBadRequest, rr.Code)
	require.Contains(t, rr.Body.String(), `"code":40072`)

	// Valid registration -> 200 and stored.
	rr = request(t, s, http.MethodPut, apiFirebaseDevicesPath,
		deviceRegisterBody("tok-ok", "dev-ok", "ok-topic", "other"), jsonHeaders)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.Equal(t, `{"success":true}`+"\n", rr.Body.String())
	require.Equal(t, 1, d.registry.Len())
	dev, ok := d.registry.Get("tok-ok")
	require.True(t, ok)
	require.Equal(t, []string{"ok-topic", "other"}, dev.Subscriptions) // Sorted

	// Delete by token -> unregistered.
	rr = request(t, s, http.MethodDelete, apiFirebaseDevicesPath,
		`{"token":"tok-ok"}`, jsonHeaders)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.Equal(t, 0, d.registry.Len())

	// Delete with neither token nor device -> 400.
	rr = request(t, s, http.MethodDelete, apiFirebaseDevicesPath, `{}`, jsonHeaders)
	require.Equal(t, http.StatusBadRequest, rr.Code)
}

// TestServer_FirebaseDevices_RealACLRevocation drives the slice through the real user manager
// with a default-deny auth file. The device registers anonymously (its delivery principal is
// anonymous), while an admin publishes (the publish write gate must pass). Before any read
// grant, the protected push is downgraded to a poll request with no content; after an Everyone
// read grant is written, the full content is delivered - proving ACL revocation/grant takes
// effect at delivery time.
func TestServer_FirebaseDevices_RealACLRevocation(t *testing.T) {
	conf := newTestConfigWithAuthFile(t, "")
	conf.AuthDefault = user.PermissionDenyAll // Anonymous (and any unlisted principal) cannot read/write
	s := newTestServer(t, conf)
	require.NotNil(t, s.userManager)
	require.NoError(t, s.userManager.AddUser("admin", "adminpass", user.RoleAdmin, false))
	adminHeaders := map[string]string{"Authorization": util.BasicAuth("admin", "adminpass")}

	fake := newFakeFCMDeviceSender()
	d, _ := newTestDeviceDelivery(fake, s.userManager) // Real ACL manager as authorizer
	s.firebaseDevices = d

	// The device reports its subscription set without credentials, so its stored principal is
	// the anonymous visitor. (The admin header here only exercises that registration is open
	// to the reporting device; the stored device user comes from the request visitor.)
	rr := request(t, s, http.MethodPut, apiFirebaseDevicesPath,
		deviceRegisterBody("tok-acl", "dev-acl", "protected"), map[string]string{"Content-Type": "application/json"})
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	dev, ok := d.registry.Get("tok-acl")
	require.True(t, ok)
	require.Nil(t, dev.User) // Anonymous device principal

	// An admin publishes past the write-authorization gate; delivery re-checks the anonymous
	// device's READ permission against the default-deny ACL.
	rr = request(t, s, http.MethodPut, "/protected", "acl-secret-before-grant", adminHeaders)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	waitFor(t, func() bool { return fake.attemptCount() >= 1 })
	msgs := fake.messagesFor("tok-acl")
	require.Len(t, msgs, 1)
	require.Equal(t, "poll_request", msgs[0].Data["event"])
	require.Equal(t, newMessageBody, msgs[0].Data["message"])
	raw, err := json.Marshal(msgs[0])
	require.NoError(t, err)
	require.NotContains(t, string(raw), "acl-secret-before-grant")

	// Grant anonymous read on the topic. The next delivery must carry the real content.
	require.NoError(t, s.userManager.AllowAccess(user.Everyone, "protected", user.PermissionRead))

	rr = request(t, s, http.MethodPut, "/protected", "acl-secret-after-grant", adminHeaders)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	waitFor(t, func() bool { return fake.countMessageBody("acl-secret-after-grant") >= 1 })
	require.Equal(t, 1, fake.countMessageBody("acl-secret-after-grant"))
	after := fake.messagesFor("tok-acl")
	require.Len(t, after, 2)
	require.Equal(t, "message", after[1].Data["event"])
	require.Equal(t, "acl-secret-after-grant", after[1].Data["message"])
}

// TestFirebaseDeviceDelivery_CoexistsWithTopicPush verifies the optional slice is additive:
// when the legacy topic Firebase client and the new per-token delivery are both wired, one
// publish still goes to the FCM topic (old clients) AND to the registered tokens (new clients),
// each exactly the expected number of sends.
func TestFirebaseDeviceDelivery_CoexistsWithTopicPush(t *testing.T) {
	s := newTestServer(t, newTestConfig(t, ""))

	topicSender := newTestFirebaseSender(100) // Existing topic-path fake (server_firebase_test.go)
	s.firebaseClient = newFirebaseClient(topicSender, &testAuther{Allow: true}, nil)

	tokenFake := newFakeFCMDeviceSender()
	d, _ := newTestDeviceDelivery(tokenFake, &testAuther{Allow: true})
	s.firebaseDevices = d
	jsonHeaders := map[string]string{"Content-Type": "application/json"}

	require.Equal(t, http.StatusOK, request(t, s, http.MethodPut, apiFirebaseDevicesPath,
		deviceRegisterBody("coexist-A", "dev-A", "both"), jsonHeaders).Code)
	require.Equal(t, http.StatusOK, request(t, s, http.MethodPut, apiFirebaseDevicesPath,
		deviceRegisterBody("coexist-B", "dev-B", "both"), jsonHeaders).Code)

	rr := request(t, s, http.MethodPut, "/both", "one message, two paths", nil)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

	// Legacy topic push: exactly one topic-addressed FCM message.
	waitFor(t, func() bool { return len(topicSender.Messages()) >= 1 })
	topicMsgs := topicSender.Messages()
	require.Len(t, topicMsgs, 1)
	envToken, envTopic := fcmEnvelopeTarget(t, topicMsgs[0])
	require.Equal(t, "both", envTopic)
	require.Equal(t, "", envToken) // Topic path is not token-addressed

	// New token path: two accepted, deduplicated token sends.
	waitFor(t, func() bool { return tokenFake.accepted.Load() >= 2 })
	require.Equal(t, int64(2), tokenFake.accepted.Load())
	require.Len(t, tokenFake.attemptsFor("coexist-A"), 1)
	require.Len(t, tokenFake.attemptsFor("coexist-B"), 1)
}

// TestNewFirebaseDeviceDeliveryFromConfig verifies the optional wiring: the delivery is built
// only when the flag is on and a Firebase client exists, and reuses the same token sender.
func TestNewFirebaseDeviceDeliveryFromConfig(t *testing.T) {
	fake := newFakeFCMDeviceSender()
	auther := &testAuther{Allow: true}
	fc := newFirebaseClient(fake, auther, nil)

	conf := NewConfig()
	conf.FirebaseDeviceDelivery = true
	conf.FirebaseDeviceConcurrency = 3
	d := newFirebaseDeviceDeliveryFromConfig(conf, fc, auther)
	require.NotNil(t, d)
	require.Equal(t, 3, d.concurrency)
	require.Same(t, fake, d.sender)
	require.NotNil(t, d.registry)

	// Flag off -> nil.
	confOff := NewConfig()
	require.Nil(t, newFirebaseDeviceDeliveryFromConfig(confOff, fc, auther))
	// No Firebase client (no key file) -> nil even with the flag on.
	require.Nil(t, newFirebaseDeviceDeliveryFromConfig(conf, nil, auther))
}
