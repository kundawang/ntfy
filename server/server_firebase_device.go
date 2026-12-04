//go:build !nofirebase

package server

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"firebase.google.com/go/v4/messaging"
	"heckel.io/ntfy/v2/log"
	"heckel.io/ntfy/v2/metrics"
	"heckel.io/ntfy/v2/model"
	"heckel.io/ntfy/v2/user"
)

const (
	// firebaseDeviceMaxSubscriptions bounds the complete subscription set a device reports in
	// one registration; it matches subscribeTopicsLimit (the edge rule and the subscribe API).
	firebaseDeviceMaxSubscriptions = subscribeTopicsLimit
	firebaseDeviceTokenMaxLength   = 4096
	firebaseDeviceIDMaxLength      = 128
	firebaseDeviceBodyLimit        = 64 * 1024

	// firebaseDeviceMaxAttempts is the total number of sends per token (initial + 429 retries).
	firebaseDeviceMaxAttempts = 3
	// firebaseDeviceRetryMaxWait caps a single Retry-After / backoff wait, so a hostile or
	// misbehaving FCM response cannot park a delivery worker for hours.
	firebaseDeviceRetryMaxWait = 60 * time.Second
	// firebaseDeviceRetryBaseBackoff is used when a 429 carries no parseable Retry-After.
	firebaseDeviceRetryBaseBackoff = time.Second
)

var (
	// errFCMInvalidToken marks a registration token that FCM rejected as invalid or unregistered.
	// The production sender wraps the SDK classifier with it; the test fake returns it directly.
	errFCMInvalidToken = errors.New("FCM registration token is invalid or no longer registered")
)

// apiFirebaseDeviceRegisterRequest is the full subscription set a device reports. The report is
// state-synchronized (PUT semantics): the server replaces the device's previous set wholesale,
// so an omitted topic is an unsubscription. Repeating the same report is idempotent.
type apiFirebaseDeviceRegisterRequest struct {
	Token         string   `json:"token"`
	Device        string   `json:"device,omitempty"`
	Subscriptions []string `json:"subscriptions"`
}

// apiFirebaseDeviceDeleteRequest unregisters a device by FCM token and/or stable device id.
type apiFirebaseDeviceDeleteRequest struct {
	Token  string `json:"token,omitempty"`
	Device string `json:"device,omitempty"`
}

// firebaseDevice is one registered FCM device and its complete current subscription set.
type firebaseDevice struct {
	Token         string
	DeviceID      string
	User          *user.User // Principal that registered the device (nil = anonymous); re-authorized per delivery
	Subscriptions []string   // Sorted and deduplicated; replaced on every full-set report
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// clone returns a copy safe to hand to callers outside the registry lock.
func (d *firebaseDevice) clone() *firebaseDevice {
	if d == nil {
		return nil
	}
	subs := make([]string, len(d.Subscriptions))
	copy(subs, d.Subscriptions)
	return &firebaseDevice{
		Token:         d.Token,
		DeviceID:      d.DeviceID,
		User:          d.User,
		Subscriptions: subs,
		CreatedAt:     d.CreatedAt,
		UpdatedAt:     d.UpdatedAt,
	}
}

// firebaseDeviceRegistry is the idempotent device store. It is keyed by FCM registration token,
// which is the identity used at delivery; the optional stable device id follows token rotation.
// This slice keeps the registry in memory (per node, like the Firebase topic client); a durable
// store can implement the same operations behind this type later.
type firebaseDeviceRegistry struct {
	mu       sync.RWMutex
	byToken  map[string]*firebaseDevice
	byDevice map[string]string // Stable device ID -> current FCM token
}

func newFirebaseDeviceRegistry() *firebaseDeviceRegistry {
	return &firebaseDeviceRegistry{
		byToken:  make(map[string]*firebaseDevice),
		byDevice: make(map[string]string),
	}
}

// Upsert inserts the device or replaces its record. The subscription set is replaced wholesale
// (full-report semantics). A repeated report with the same token never creates a second record,
// so delivery dedupes by token automatically. When the same device id reports a new token
// (FCM token rotation), the previous token record is retired.
func (r *firebaseDeviceRegistry) Upsert(d *firebaseDevice) *firebaseDevice {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if existing, ok := r.byToken[d.Token]; ok {
		d.CreatedAt = existing.CreatedAt
		if d.DeviceID == "" {
			d.DeviceID = existing.DeviceID
		}
	} else {
		d.CreatedAt = now
	}
	d.UpdatedAt = now
	if d.DeviceID != "" {
		if oldToken, ok := r.byDevice[d.DeviceID]; ok && oldToken != d.Token {
			delete(r.byToken, oldToken) // Token rotated: the old registration is dead
		}
		r.byDevice[d.DeviceID] = d.Token
	}
	r.byToken[d.Token] = d
	return d.clone()
}

// RemoveToken deletes the record for a token (used for explicit unregister and invalid-token
// cleanup). It reports whether a record existed.
func (r *firebaseDeviceRegistry) RemoveToken(token string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.byToken[token]
	if !ok {
		return false
	}
	delete(r.byToken, token)
	if d.DeviceID != "" && r.byDevice[d.DeviceID] == token {
		delete(r.byDevice, d.DeviceID)
	}
	return true
}

// RemoveDevice deletes the record currently mapped to a stable device id.
func (r *firebaseDeviceRegistry) RemoveDevice(deviceID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	token, ok := r.byDevice[deviceID]
	if !ok {
		return false
	}
	return r.removeTokenLocked(token)
}

func (r *firebaseDeviceRegistry) removeTokenLocked(token string) bool {
	d, ok := r.byToken[token]
	if !ok {
		return false
	}
	delete(r.byToken, token)
	if d.DeviceID != "" && r.byDevice[d.DeviceID] == token {
		delete(r.byDevice, d.DeviceID)
	}
	return true
}

// Get returns a snapshot of the device for a token.
func (r *firebaseDeviceRegistry) Get(token string) (*firebaseDevice, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.byToken[token]
	if !ok {
		return nil, false
	}
	return d.clone(), true
}

// Len returns the number of registered tokens.
func (r *firebaseDeviceRegistry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.byToken)
}

// TokensForTopic returns snapshots of every registered device whose complete set contains the
// topic, sorted by token for deterministic processing. Tokens are unique in the registry, so
// the result is already deduplicated.
func (r *firebaseDeviceRegistry) TokensForTopic(topic string) []*firebaseDevice {
	r.mu.RLock()
	defer r.mu.RUnlock()
	devices := make([]*firebaseDevice, 0)
	for _, d := range r.byToken {
		for _, t := range d.Subscriptions {
			if t == topic {
				devices = append(devices, d.clone())
				break
			}
		}
	}
	sort.Slice(devices, func(i, j int) bool { return devices[i].Token < devices[j].Token })
	return devices
}

// firebaseDeviceTokenSender sends one FCM message addressed to a registration token. The
// production implementation wraps the Firebase messaging client; tests provide a fake FCM.
type firebaseDeviceTokenSender interface {
	SendToToken(ctx context.Context, token string, m *messaging.Message) error
}

// firebaseDeviceDeliveryResult is the per-token outcome of one fan-out.
type firebaseDeviceDeliveryResult struct {
	Token    string
	DeviceID string
	Attempts int
	Sent     bool          // A send was accepted by FCM (possibly after a 429 retry)
	Invalid  bool          // Token was reported invalid and removed from the registry
	Waited   time.Duration // Total Retry-After/backoff delay actually waited
	Err      error
}

// firebaseDeviceDeliveryReport summarizes one publish's token fan-out.
type firebaseDeviceDeliveryReport struct {
	Topic      string
	Candidates int
	Sent       int
	Failed     int
	Invalid    int
	Retries    int
	Results    []firebaseDeviceDeliveryResult
}

// firebaseDeviceDelivery delivers one message to all registered tokens subscribed to the topic.
// Sends run with bounded concurrency; 429s are retried after the server-advertised Retry-After;
// invalid tokens are purged. The registry and sender are the only dependencies, which keeps the
// slice testable with a fake FCM.
type firebaseDeviceDelivery struct {
	registry     *firebaseDeviceRegistry
	sender       firebaseDeviceTokenSender
	auther       user.Auther
	concurrency  int
	maxAttempts  int
	retryMaxWait time.Duration
	// sleep waits out a retry delay; nil uses a context-aware timer. Tests replace it to record
	// the requested delay without sleeping.
	sleep func(ctx context.Context, d time.Duration) error
	now   func() time.Time
}

func newFirebaseDeviceDelivery(sender firebaseDeviceTokenSender, auther user.Auther) *firebaseDeviceDelivery {
	return &firebaseDeviceDelivery{
		registry:     newFirebaseDeviceRegistry(),
		sender:       sender,
		auther:       auther,
		concurrency:  DefaultFirebaseDeviceConcurrency,
		maxAttempts:  firebaseDeviceMaxAttempts,
		retryMaxWait: firebaseDeviceRetryMaxWait,
		now:          time.Now,
	}
}

// newFirebaseDeviceDeliveryFromConfig wires the token delivery slice. It is active only when
// experimental-firebase-devices is enabled and the regular Firebase client exists (i.e. a
// firebase-key-file is configured); otherwise it returns nil and the HTTP routes 404.
func newFirebaseDeviceDeliveryFromConfig(conf *Config, fc *firebaseClient, auther user.Auther) *firebaseDeviceDelivery {
	if conf == nil || !conf.FirebaseDeviceDelivery || fc == nil {
		return nil
	}
	sender, ok := fc.sender.(firebaseDeviceTokenSender)
	if !ok || sender == nil {
		return nil
	}
	d := newFirebaseDeviceDelivery(sender, auther)
	if conf.FirebaseDeviceConcurrency > 0 {
		d.concurrency = conf.FirebaseDeviceConcurrency
	}
	return d
}

// Deliver fans m out to the registered tokens for m.Topic and returns the outcome report. It is
// synchronous; the Server runs it in a goroutine from dispatch like the other side effects.
func (d *firebaseDeviceDelivery) Deliver(ctx context.Context, m *model.Message) *firebaseDeviceDeliveryReport {
	report := &firebaseDeviceDeliveryReport{Topic: m.Topic}
	if d == nil || d.registry == nil || d.sender == nil {
		return report
	}
	devices := d.registry.TokensForTopic(m.Topic)
	report.Candidates = len(devices)
	if len(devices) == 0 {
		return report
	}
	sem := make(chan struct{}, d.concurrency)
	results := make([]firebaseDeviceDeliveryResult, len(devices))
	var wg sync.WaitGroup
	for i, dev := range devices {
		wg.Add(1)
		go func(i int, dev *firebaseDevice) {
			defer wg.Done()
			results[i] = d.deliverOne(ctx, m, dev, sem)
		}(i, dev)
	}
	wg.Wait()
	report.Results = results
	for _, r := range results {
		switch {
		case r.Invalid:
			report.Invalid++
			report.Failed++
		case r.Sent:
			report.Sent++
			if r.Attempts > 1 {
				report.Retries++
			}
		default:
			report.Failed++
		}
	}
	return report
}

// deliverOne sends the message to a single token, retrying 429s per Retry-After and purging
// invalid tokens. The semaphore bounds actual in-flight FCM calls; retry waits happen outside it.
func (d *firebaseDeviceDelivery) deliverOne(ctx context.Context, m *model.Message, dev *firebaseDevice, sem chan struct{}) firebaseDeviceDeliveryResult {
	res := firebaseDeviceDeliveryResult{Token: dev.Token, DeviceID: dev.DeviceID}
	fbm, err := toFirebaseTargetMessage(m, d.auther, dev.User)
	if err != nil {
		res.Err = err
		return res
	}
	//lint:ignore SA1019 Message.Token is the FCM registration-token target (JSON "token");
	// the SDK's suggested Fid addresses Firebase Installation IDs, a different identifier.
	fbm.Token = dev.Token // Targeted send: address the token, never also the topic
	fbm.Topic = ""
	var lastErr error
	for attempt := 1; attempt <= d.maxAttempts; attempt++ {
		res.Attempts = attempt
		if err := ctx.Err(); err != nil {
			res.Err = err
			return res
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			res.Err = ctx.Err()
			return res
		}
		err := d.sender.SendToToken(ctx, dev.Token, fbm)
		<-sem
		if err == nil {
			res.Sent = true
			return res
		}
		lastErr = err
		if isInvalidFCMTokenError(err) {
			d.registry.RemoveToken(dev.Token) // Dead token: clean up so it is not retried
			res.Invalid = true
			res.Err = err
			return res
		}
		delay, retryable := fcmRetryDelay(err, attempt, d.now(), d.retryMaxWait)
		if !retryable || attempt >= d.maxAttempts {
			break
		}
		res.Waited += delay
		log.Tag(tagFirebase).
			Field("firebase_token", dev.Token).
			Field("firebase_retry_after_ms", delay.Milliseconds()).
			Debug("FCM token send rate-limited (429), waiting before retry")
		if err := d.wait(ctx, delay); err != nil {
			res.Err = err
			return res
		}
	}
	res.Err = lastErr
	return res
}

func (d *firebaseDeviceDelivery) wait(ctx context.Context, delay time.Duration) error {
	if d.sleep != nil {
		return d.sleep(ctx, delay)
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// fcmRetryDelay returns the wait before a retry and true if err is an FCM 429. The
// Retry-After value is honored (delta-seconds or HTTP date); a missing/unparseable header uses
// exponential backoff. The delay is capped at maxWait.
func fcmRetryDelay(err error, attempt int, now time.Time, maxWait time.Duration) (time.Duration, bool) {
	var sendErr *firebaseSendError
	if !errors.As(err, &sendErr) || sendErr.response == nil || sendErr.response.status != http.StatusTooManyRequests {
		return 0, false
	}
	delay := firebaseDeviceRetryBaseBackoff << (attempt - 1) // 1s, 2s, ...
	if parsed, ok := parseRetryAfter(sendErr.response.retryAfter, now); ok {
		delay = parsed
	}
	if delay <= 0 {
		delay = firebaseDeviceRetryBaseBackoff
	} else if delay > maxWait {
		delay = maxWait
	}
	return delay, true
}

// parseRetryAfter parses an HTTP Retry-After value: either delta-seconds (RFC 9110) or an
// HTTP-date. A negative/zero delta is accepted as zero wait.
func parseRetryAfter(value string, now time.Time) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	if seconds, err := strconv.Atoi(value); err == nil {
		if seconds < 0 {
			return 0, true
		}
		return time.Duration(seconds) * time.Second, true
	}
	if t, err := http.ParseTime(value); err == nil {
		delay := t.Sub(now)
		if delay < 0 {
			delay = 0
		}
		return delay, true
	}
	return 0, false
}

// isInvalidFCMTokenError reports whether FCM rejected the token as unknown/invalid. The
// production error is the SDK error wrapped in firebaseSendError; the test fake uses
// errFCMInvalidToken.
func isInvalidFCMTokenError(err error) bool {
	if errors.Is(err, errFCMInvalidToken) {
		return true
	}
	var sendErr *firebaseSendError
	if errors.As(err, &sendErr) {
		return messaging.IsUnregistered(sendErr.Unwrap())
	}
	return messaging.IsUnregistered(err)
}

// publishToFirebaseDevices is the dispatch side-effect hook: fan the message out to registered
// per-token devices. It runs as its own goroutine like sendToFirebase, so FCM latency and
// Retry-After waits never delay the publisher.
func (s *Server) publishToFirebaseDevices(v *visitor, m *model.Message) {
	d := s.firebaseDevices
	if d == nil {
		return
	}
	report := d.Deliver(context.Background(), m)
	for _, r := range report.Results {
		switch {
		case r.Invalid:
			metrics.FirebaseDeviceTokenRemoved.Inc()
		case r.Sent:
			metrics.FirebaseDeviceSendSuccess.Inc()
		default:
			metrics.FirebaseDeviceSendFailure.Inc()
		}
	}
	logvm(v, m).Tag(tagFirebase).
		Field("firebase_device_candidates", report.Candidates).
		Field("firebase_device_sent", report.Sent).
		Field("firebase_device_failed", report.Failed).
		Field("firebase_device_invalid_removed", report.Invalid).
		Debug("Published message to registered Firebase device tokens")
}

// handleFirebaseDeviceRegister implements PUT/POST /v1/firebase/devices: idempotent full-set
// registration of an FCM token. The stored set is the device's complete subscription set.
func (s *Server) handleFirebaseDeviceRegister(w http.ResponseWriter, r *http.Request, v *visitor) error {
	req, err := readJSONWithLimit[apiFirebaseDeviceRegisterRequest](r.Body, firebaseDeviceBodyLimit, false)
	if err != nil {
		return err
	}
	token := strings.TrimSpace(req.Token)
	deviceID := strings.TrimSpace(req.Device)
	if token == "" || len(token) > firebaseDeviceTokenMaxLength || len(deviceID) > firebaseDeviceIDMaxLength {
		return errHTTPBadRequestFirebaseDeviceTokenInvalid
	} else if len(req.Subscriptions) > firebaseDeviceMaxSubscriptions {
		return errHTTPBadRequestFirebaseDeviceTopicCountTooHigh
	}
	subscriptions := make([]string, 0, len(req.Subscriptions))
	seen := make(map[string]struct{}, len(req.Subscriptions))
	for _, raw := range req.Subscriptions {
		topic := strings.TrimSpace(raw)
		if !topicRegex.MatchString(topic) {
			return errHTTPBadRequestFirebaseDeviceTopicInvalid
		}
		if _, ok := seen[topic]; ok {
			continue // Deduplicate within the reported set
		}
		seen[topic] = struct{}{}
		subscriptions = append(subscriptions, topic)
	}
	sort.Strings(subscriptions)
	// At registration time an authenticated principal may only report topics it can read. The
	// same check is repeated at every delivery against the current ACL, so later revocation
	// takes effect even before the device re-reports its set.
	if u := v.User(); u != nil && s.userManager != nil {
		for _, topic := range subscriptions {
			if err := s.userManager.Authorize(u, topic, user.PermissionRead); err != nil {
				logvr(v, r).Tag(tagFirebase).Field("topic", topic).Err(err).Debug("Firebase device registration: access to topic not authorized")
				return errHTTPForbidden.Fields(log.Context{"topic": topic})
			}
		}
	}
	dev := s.firebaseDevices.registry.Upsert(&firebaseDevice{
		Token:         token,
		DeviceID:      deviceID,
		User:          v.User(),
		Subscriptions: subscriptions,
	})
	logvr(v, r).Tag(tagFirebase).
		Field("firebase_token", dev.Token).
		Field("firebase_device_id", dev.DeviceID).
		Field("firebase_topics", dev.Subscriptions).
		Debug("Registered Firebase device with %d subscriptions", len(dev.Subscriptions))
	return s.writeJSON(w, newSuccessResponse())
}

// handleFirebaseDeviceDelete implements DELETE /v1/firebase/devices: explicit unregistration.
func (s *Server) handleFirebaseDeviceDelete(w http.ResponseWriter, r *http.Request, _ *visitor) error {
	req, err := readJSONWithLimit[apiFirebaseDeviceDeleteRequest](r.Body, firebaseDeviceBodyLimit, true)
	if err != nil {
		return err
	}
	token := strings.TrimSpace(req.Token)
	deviceID := strings.TrimSpace(req.Device)
	if token == "" && deviceID == "" {
		return errHTTPBadRequestFirebaseDeviceTokenInvalid
	}
	if token != "" {
		s.firebaseDevices.registry.RemoveToken(token)
	}
	if deviceID != "" {
		s.firebaseDevices.registry.RemoveDevice(deviceID)
	}
	return s.writeJSON(w, newSuccessResponse())
}
