package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"heckel.io/ntfy/v2/limit"
	"heckel.io/ntfy/v2/quota"
	"heckel.io/ntfy/v2/user"
	"heckel.io/ntfy/v2/util"
)

// requestFrom builds and serves one request as if it came from the given client IP, so two
// clients behind one egress can be simulated without a proxy
func requestFrom(t *testing.T, s *Server, method, url, body, remoteAddr string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	rr := httptest.NewRecorder()
	r, err := http.NewRequest(method, url, strings.NewReader(body))
	require.Nil(t, err)
	r.RemoteAddr = remoteAddr
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	s.handle(rr, r)
	return rr
}

func TestQuotaReceipt_AccountAnonymous(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newTestConfigWithAuthFile(t, databaseURL)
		conf.VisitorMessageDailyLimit = 250
		s := newTestServer(t, conf)

		rr := requestFrom(t, s, "GET", "/v1/account", "", "1.2.3.4:1000", nil)
		require.Equal(t, 200, rr.Code)
		account, err := util.UnmarshalJSON[apiAccountResponse](io.NopCloser(rr.Body))
		require.Nil(t, err)
		require.NotNil(t, account.Quota)
		require.NotEmpty(t, account.Quota.VisitorID)
		require.Equal(t, account.Quota.VisitorID, rr.Header().Get("X-Quota-Visitor-ID"))
		require.Equal(t, time.Now().UTC().Format("20060102"), account.Quota.Day)
		require.NotContains(t, account.Quota.VisitorID, "1.2.3")
		require.NotZero(t, account.Quota.ExpiresAt)
		require.NotNil(t, account.Quota.Limit)
		require.Equal(t, "messages", account.Quota.Limit.Kind)
		require.Equal(t, "ip", account.Quota.Limit.Basis)
		require.Equal(t, int64(250), account.Quota.Limit.Quota)
		require.Equal(t, int64(86400), account.Quota.Limit.Window)
		require.Equal(t, int64(250), account.Quota.Limit.Remaining)
		require.False(t, account.Quota.Limit.Denied)
	})
}

func TestQuotaReceipt_TwoClientsSameEgressShareIdentifier(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newTestConfigWithAuthFile(t, databaseURL)
		conf.VisitorMessageDailyLimit = 250
		conf.VisitorPrefixBitsIPv4 = 30 // Both addresses fall in 1.2.3.4/30: one shared egress key
		s := newTestServer(t, conf)

		// Two different client addresses behind one shared egress: the masked limiter key is the
		// same, so the identifier and the 250/250 quota are shared.
		first := accountQuota(t, s, "1.2.3.4:1000")
		second := accountQuota(t, s, "1.2.3.5:1001")
		require.Equal(t, first.VisitorID, second.VisitorID)
		require.Equal(t, first.Limit.Quota, second.Limit.Quota)

		// One of them publishes: both see the shared count go down
		rr := requestFrom(t, s, "PUT", "/mytopic", "hello", "1.2.3.4:1000", nil)
		require.Equal(t, 200, rr.Code)
		require.Equal(t, first.VisitorID, rr.Header().Get("X-Quota-Visitor-ID"))
		after := accountQuota(t, s, "1.2.3.5:1001")
		require.Equal(t, first.VisitorID, after.VisitorID)
		require.Equal(t, int64(249), after.Limit.Remaining)
		require.Equal(t, int64(1), after.Limit.Allowed)
	})
}

func TestQuotaReceipt_DifferentIPsGetDifferentIdentifiers(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newTestConfigWithAuthFile(t, databaseURL)
		s := newTestServer(t, conf)

		a := accountQuota(t, s, "1.2.3.4:1000")
		b := accountQuota(t, s, "5.6.7.8:1000")
		require.NotEqual(t, a.VisitorID, b.VisitorID)
	})
}

func TestQuotaReceipt_DailyMessageLimitRejection(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newTestConfigWithAuthFile(t, databaseURL)
		conf.VisitorMessageDailyLimit = 2
		conf.VisitorPrefixBitsIPv4 = 30 // Both clients share one egress key
		s := newTestServer(t, conf)

		require.Equal(t, 200, requestFrom(t, s, "PUT", "/mytopic", "a", "1.2.3.4:1000", nil).Code)
		require.Equal(t, 200, requestFrom(t, s, "PUT", "/mytopic", "b", "1.2.3.5:1001", nil).Code)
		rr := requestFrom(t, s, "PUT", "/mytopic", "c", "1.2.3.4:1000", nil)
		require.Equal(t, 429, rr.Code)
		require.Equal(t, 42908, toHTTPError(t, rr.Body.String()).Code)

		// The 429 body carries the diagnostic receipt
		httpErr := toHTTPError(t, rr.Body.String())
		require.NotNil(t, httpErr.quota)
		receipt := httpErr.quota
		require.NotContains(t, receipt.VisitorID, "1.2.3")
		require.NotNil(t, receipt.Limit)
		require.True(t, receipt.Limit.Denied)
		require.Equal(t, "messages", receipt.Limit.Kind)
		require.Equal(t, int64(2), receipt.Limit.Quota)
		require.Equal(t, int64(0), receipt.Limit.Remaining)
		require.Equal(t, int64(2), receipt.Limit.Allowed)
		require.Equal(t, int64(1), receipt.Limit.Rejected) // This rejection is counted too

		// The same identifier appears on the account endpoint, where the rejection is visible
		account := accountQuota(t, s, "1.2.3.5:1001")
		require.Equal(t, receipt.VisitorID, account.VisitorID)
		require.Equal(t, int64(2), account.Limit.Allowed)
		require.Equal(t, int64(1), account.Limit.Rejected)

		// RateLimit headers still describe the daily window
		require.Contains(t, rr.Header().Values("RateLimit-Policy"), `"messages";q=2;w=86400`)
		// The identifier is also available without parsing the JSON body
		require.Equal(t, receipt.VisitorID, rr.Header().Get("X-Quota-Visitor-ID"))
	})
}

func TestQuotaReceipt_RequestLimitRejection(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newTestConfigWithAuthFile(t, databaseURL)
		conf.VisitorRequestLimitBurst = 2
		conf.VisitorRequestLimitReplenish = time.Hour
		s := newTestServer(t, conf)

		// Publishes go through limitRequests; GET /v1/account itself is not request-limited
		require.Equal(t, 200, requestFrom(t, s, "PUT", "/mytopic", "a", "1.2.3.4:1000", nil).Code)
		require.Equal(t, 200, requestFrom(t, s, "PUT", "/mytopic", "b", "1.2.3.4:1000", nil).Code)
		rr := requestFrom(t, s, "PUT", "/mytopic", "c", "1.2.3.4:1000", nil)
		require.Equal(t, 429, rr.Code)
		require.Equal(t, 42901, toHTTPError(t, rr.Body.String()).Code)
		receipt := toHTTPError(t, rr.Body.String()).quota
		require.NotNil(t, receipt)
		require.True(t, receipt.Limit.Denied)
		require.Equal(t, "requests", receipt.Limit.Kind)
		require.Equal(t, int64(2), receipt.Limit.Quota)
	})
}

func TestQuotaReceipt_AuthenticatedAndAnonymousDoNotMix(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newTestConfigWithAuthFile(t, databaseURL)
		s := newTestServer(t, conf)
		require.Nil(t, s.userManager.AddUser("phil", "mypass", user.RoleUser, false))

		// A user without a tier is still IP-keyed: their identifier must stay in the anonymous
		// space and match the anonymous visitor of the same egress
		anonymous := accountQuota(t, s, "9.9.9.9:1000")
		noTier := accountQuota(t, s, "9.9.9.9:1001", map[string]string{"Authorization": util.BasicAuth("phil", "mypass")})
		require.Equal(t, anonymous.VisitorID, noTier.VisitorID)
		require.True(t, strings.HasPrefix(noTier.VisitorID, "q_anon_"))

		// Give the user a tier: the limits are now keyed to the account and move to the user space
		require.Nil(t, s.userManager.AddTier(&user.Tier{
			Code:         "tier1",
			Name:         "Tier 1",
			MessageLimit: 1000,
		}))
		require.Nil(t, s.userManager.ChangeTier("phil", "tier1"))

		tiered := accountQuota(t, s, "9.9.9.9:1002", map[string]string{"Authorization": util.BasicAuth("phil", "mypass")})
		require.NotEqual(t, anonymous.VisitorID, tiered.VisitorID)
		require.True(t, strings.HasPrefix(tiered.VisitorID, "q_user_"))
		require.Equal(t, "tier", tiered.Limit.Basis)
		require.Equal(t, int64(1000), tiered.Limit.Quota)

		// The same account from a different IP keeps its account identifier; the anonymous
		// identifier at that IP is unrelated
		tieredOtherIP := accountQuota(t, s, "8.8.8.8:1000", map[string]string{"Authorization": util.BasicAuth("phil", "mypass")})
		require.Equal(t, tiered.VisitorID, tieredOtherIP.VisitorID)
		otherAnon := accountQuota(t, s, "8.8.8.8:1001")
		require.NotEqual(t, tiered.VisitorID, otherAnon.VisitorID)
		require.True(t, strings.HasPrefix(otherAnon.VisitorID, "q_anon_"))
	})
}

func TestQuotaReceipt_ProxyHeadersFollowTrustedProxyRules(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newTestConfigWithAuthFile(t, databaseURL)
		conf.BehindProxy = true
		conf.ProxyTrustedPrefixes = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
		s := newTestServer(t, conf)

		// A trusted proxy's X-Forwarded-For determines the client: the identifier follows the
		// forwarded address, not the proxy's socket
		viaProxy := requestFrom(t, s, "GET", "/v1/account", "", "10.1.2.3:1000", map[string]string{
			"X-Forwarded-For": "1.2.3.4",
		})
		require.Equal(t, 200, viaProxy.Code)
		forwarded := accountQuotaOf(t, viaProxy)
		direct := accountQuota(t, s, "1.2.3.4:1000")
		require.Equal(t, direct.VisitorID, forwarded.VisitorID)

		// A header that contains only trusted-proxy hops is stripped completely, so the request
		// falls back to the socket address: a client cannot claim an identity in the trusted range
		stripped := requestFrom(t, s, "GET", "/v1/account", "", "9.9.9.9:1000", map[string]string{
			"X-Forwarded-For": "10.9.9.9",
		})
		require.Equal(t, 200, stripped.Code)
		require.Equal(t, accountQuota(t, s, "9.9.9.9:1001").VisitorID, accountQuotaOf(t, stripped).VisitorID)

		// With behind-proxy off, every forwarded header is ignored and the socket decides
		conf.BehindProxy = false
		noProxy := requestFrom(t, s, "GET", "/v1/account", "", "9.9.9.9:1002", map[string]string{
			"X-Forwarded-For": "1.2.3.4",
		})
		require.Equal(t, accountQuota(t, s, "9.9.9.9:1003").VisitorID, accountQuotaOf(t, noProxy).VisitorID)
	})
}

func TestQuotaReceipt_NeverContainsBodyOrToken(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newTestConfigWithAuthFile(t, databaseURL)
		conf.VisitorMessageDailyLimit = 1
		s := newTestServer(t, conf)
		require.Nil(t, s.userManager.AddUser("phil", "mypass", user.RoleUser, false))

		secretBody := "super-secret-body-content"
		token := util.BasicAuth("phil", "mypass")
		require.Equal(t, 200, requestFrom(t, s, "PUT", "/mytopic", secretBody, "1.2.3.4:1000", map[string]string{
			"Authorization": token,
		}).Code)
		rr := requestFrom(t, s, "PUT", "/mytopic", secretBody, "1.2.3.4:1000", map[string]string{
			"Authorization": token,
		})
		require.Equal(t, 429, rr.Code)
		raw := rr.Body.String()
		require.NotContains(t, raw, secretBody)
		require.NotContains(t, raw, "mypass")
	})
}

func TestQuotaReceipt_IdentifierRolloverAndCountersExpire(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newTestConfigWithAuthFile(t, databaseURL)
		s := newTestServer(t, conf)

		// Produce a counter row for today's identifier
		require.Equal(t, 200, requestFrom(t, s, "PUT", "/mytopic", "hi", "1.2.3.4:1000", nil).Code)
		before := accountQuota(t, s, "1.2.3.4:1000")
		require.Equal(t, time.Now().UTC().Format("20060102"), before.Day)
		require.Equal(t, int64(1), before.Limit.Allowed)

		// The quota service is the only clock-dependent piece: replace it with one fixed in the
		// next UTC day, and point the visitor env at it
		tomorrow := time.Now().UTC().AddDate(0, 0, 1)
		s.quota.Close()
		s.quota = quota.NewWithSecret([]byte("rollover-test-secret-0123456789ab"), func() time.Time { return tomorrow })
		s.visitors.quota = s.quota

		after := accountQuota(t, s, "1.2.3.4:1000")
		require.Equal(t, tomorrow.Format("20060102"), after.Day)
		require.NotEqual(t, before.VisitorID, after.VisitorID)
		require.Equal(t, int64(0), after.Limit.Allowed) // The new day starts with no counters
	})
}

func TestQuotaReceipt_AuthFailureLimitRejection(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newTestConfigWithAuthFile(t, databaseURL)
		conf.VisitorAuthFailureLimitBurst = 2
		conf.VisitorAuthFailureLimitReplenish = time.Minute
		s := newTestServer(t, conf)

		headers := map[string]string{"Authorization": util.BasicAuth("phil", "wrong")}
		require.Equal(t, 401, requestFrom(t, s, "PUT", "/mytopic", "hi", "1.2.3.4:1000", headers).Code)
		require.Equal(t, 401, requestFrom(t, s, "PUT", "/mytopic", "hi", "1.2.3.4:1000", headers).Code)
		rr := requestFrom(t, s, "PUT", "/mytopic", "hi", "1.2.3.4:1000", headers)
		require.Equal(t, 429, rr.Code)
		require.Equal(t, 42909, toHTTPError(t, rr.Body.String()).Code)

		// A check-only limiter still yields a complete receipt: bucket quota, window and zero left
		receipt := toHTTPError(t, rr.Body.String()).quota
		require.NotNil(t, receipt)
		require.NotNil(t, receipt.Limit)
		require.True(t, receipt.Limit.Denied)
		require.Equal(t, "auth", receipt.Limit.Kind)
		require.Equal(t, int64(2), receipt.Limit.Quota)
		require.Equal(t, int64(0), receipt.Limit.Remaining)
		require.Greater(t, receipt.Limit.Window, int64(0))
		require.Greater(t, receipt.Limit.ResetAt, time.Now().Unix())
		require.Equal(t, receipt.VisitorID, rr.Header().Get("X-Quota-Visitor-ID"))
	})
}

func TestQuotaReceipt_AccountActionLimitRejection(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		conf := newTestConfigWithAuthFile(t, databaseURL)
		conf.EnableSignup = true
		conf.VisitorAccountCreationLimitBurst = 2
		conf.VisitorAccountCreationLimitReplenish = time.Minute
		s := newTestServer(t, conf)

		require.Equal(t, 200, requestFrom(t, s, "POST", "/v1/account",
			`{"username":"phil1","password":"mypass"}`, "1.2.3.4:1000", nil).Code)
		require.Equal(t, 200, requestFrom(t, s, "POST", "/v1/account",
			`{"username":"phil2","password":"mypass"}`, "1.2.3.4:1000", nil).Code)
		rr := requestFrom(t, s, "POST", "/v1/account",
			`{"username":"phil3","password":"mypass"}`, "1.2.3.4:1000", nil)
		require.Equal(t, 429, rr.Code)
		require.Equal(t, 42906, toHTTPError(t, rr.Body.String()).Code)
		receipt := toHTTPError(t, rr.Body.String()).quota
		require.NotNil(t, receipt)
		require.NotNil(t, receipt.Limit)
		require.True(t, receipt.Limit.Denied)
		require.Equal(t, "account", receipt.Limit.Kind)
		require.Equal(t, int64(2), receipt.Limit.Quota)
		require.Equal(t, int64(0), receipt.Limit.Remaining)
		// The two admitted signups are counted under the same identifier
		require.Equal(t, int64(2), receipt.Limit.Allowed)
		require.Equal(t, int64(1), receipt.Limit.Rejected)
	})
}

func TestQuotaReceipt_DecisionKindMapping(t *testing.T) {
	s := newTestServer(t, newTestConfig(t, ""))
	v := newVisitor(s.visitors, netip.MustParseAddr("1.2.3.4"), nil)
	require.Equal(t, quota.KindRequests, quotaKind(limit.KindRequests))
	require.Equal(t, quota.KindMessages, quotaKind(limit.KindMessages))
	require.Equal(t, quota.KindEmails, quotaKind(limit.KindEmails))
	require.Equal(t, quota.KindCalls, quotaKind(limit.KindCalls))
	require.Equal(t, quota.KindBandwidth, quotaKind(limit.KindBandwidth))
	require.Equal(t, quota.KindTopics, quotaKind(limit.KindTopics))
	require.Equal(t, quota.KindAccount, quotaKind(limit.KindAccount))
	require.Equal(t, quota.KindAuth, quotaKind(limit.KindAuth))
	require.Equal(t, quota.Kind(""), quotaKind(limit.KindFirebase)) // Firebase is not receipt-tracked
	require.NotNil(t, v)
}

// accountQuota fetches GET /v1/account as the given socket address and returns its quota receipt
func accountQuota(t *testing.T, s *Server, remoteAddr string, headers ...map[string]string) *apiQuotaReceipt {
	t.Helper()
	var h map[string]string
	if len(headers) > 0 {
		h = headers[0]
	}
	rr := requestFrom(t, s, "GET", "/v1/account", "", remoteAddr, h)
	require.Equal(t, 200, rr.Code)
	return accountQuotaOf(t, rr)
}

func accountQuotaOf(t *testing.T, rr *httptest.ResponseRecorder) *apiQuotaReceipt {
	t.Helper()
	account, err := util.UnmarshalJSON[apiAccountResponse](io.NopCloser(rr.Body))
	require.Nil(t, err)
	require.NotNil(t, account.Quota)
	return account.Quota
}
