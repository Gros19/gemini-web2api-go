package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// ─── 마스킹 ─────────────────────────────────────────────────────────────────

func TestMaskSensitiveData_PreservesNormalText(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		wantHas []string
		wantNot []string
	}{
		{
			name:    "task-99 is not a key",
			in:      "[scheduler] Dispatched task-99",
			wantHas: []string{"[scheduler] Dispatched task-99"},
			wantNot: []string{redactedValue},
		},
		{
			name:    "word containing sk- untouched",
			in:      "[conv] disk-usage report and desk-1234 are fine",
			wantHas: []string{"disk-usage report", "desk-1234"},
			wantNot: []string{redactedValue},
		},
		{
			name:    "every key masked, context kept",
			in:      `key first sk-aaaaaaaaaaaaaaaaaaaa then second sk-bbbb2222cccc done`,
			wantHas: []string{"key first ", " then second ", " done"},
			wantNot: []string{"sk-aaaa", "sk-bbbb"},
		},
		{
			name:    "bearer header keeps error body and status",
			in:      `upstream 401: {"error":{"code":401}} Authorization: Bearer sk-gemini-abcdefghij status=500`,
			wantHas: []string{`upstream 401: {"error":{"code":401}}`, `Authorization: Bearer `, `status=500`},
			wantNot: []string{"sk-gemini-abcdefghij"},
		},
		{
			name:    "cookie header keeps trailing cause",
			in:      "cookie: SID=abc123; HSID=def456 chat error 1100 upstream 302",
			wantHas: []string{"cookie: ", "SID=", "HSID=", " chat error 1100 upstream 302"},
			wantNot: []string{"abc123", "def456"},
		},
		{
			name:    "secure cookie name not truncated",
			in:      "__Secure-1PSID=verysecretvalue; __Secure-3PSID=othersecret",
			wantHas: []string{"__Secure-1PSID=" + redactedValue, "__Secure-3PSID=" + redactedValue},
			wantNot: []string{"verysecretvalue", "othersecret"},
		},
		{
			name:    "named credentials",
			in:      "POST /v1?token=abcdefgh12345678&x=1 api_key=zzzzzzzzzzzz",
			wantHas: []string{"&x=1", "token=" + redactedValue, "api_key=" + redactedValue},
			wantNot: []string{"abcdefgh12345678", "zzzzzzzzzzzz"},
		},
		{
			name:    "empty stays empty",
			in:      "",
			wantHas: nil,
			wantNot: []string{redactedValue},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := maskSensitiveData(tc.in)
			for _, want := range tc.wantHas {
				if !strings.Contains(got, want) {
					t.Errorf("maskSensitiveData(%q) = %q; want it to contain %q", tc.in, got, want)
				}
			}
			for _, bad := range tc.wantNot {
				if strings.Contains(got, bad) {
					t.Errorf("maskSensitiveData(%q) = %q; must not contain %q", tc.in, got, bad)
				}
			}
		})
	}
}

func TestMaskSensitiveData_Idempotent(t *testing.T) {
	in := "Authorization: Bearer sk-1234567890abcdef; SID=abcdef123456"
	once := maskSensitiveData(in)
	twice := maskSensitiveData(once)
	if once != twice {
		t.Fatalf("masking is not idempotent:\n once: %q\ntwice: %q", once, twice)
	}
}

func TestInsertRequest_SanitizesStoredError(t *testing.T) {
	insertRequest(&RequestRow{
		TS:     time.Now().Unix(),
		Model:  "test-mask",
		Status: 502,
		Error:  `upstream 401: {"error":{"code":401}} Authorization: Bearer sk-gemini-abcdefghij status=500`,
	})

	var got string
	if err := getDB().QueryRow(`SELECT error FROM requests WHERE model='test-mask' ORDER BY id DESC LIMIT 1`).Scan(&got); err != nil {
		t.Fatalf("read back request row: %v", err)
	}
	if strings.Contains(got, "sk-gemini-abcdefghij") {
		t.Fatalf("stored error leaked the API key: %q", got)
	}
	if !strings.Contains(got, `{"error":{"code":401}}`) || !strings.Contains(got, "status=500") {
		t.Fatalf("stored error lost its context: %q", got)
	}
}

// ─── 로그인 레이트리밋 ────────────────────────────────────────────────────

func TestLoginLimiter_OnlyFailuresCount(t *testing.T) {
	l := &loginLimiter{attempts: make(map[string][]time.Time)}
	ip := "203.0.113.9"

	// Successful logins (allow → reset) never use up the budget.
	for i := 0; i < 25; i++ {
		if !l.allow(ip) {
			t.Fatalf("normal login blocked at attempt %d", i)
		}
		l.reset(ip)
	}

	// Exactly the failure budget, then blocked.
	for i := 0; i < loginMaxFailures; i++ {
		if !l.allow(ip) {
			t.Fatalf("blocked after only %d failures", i)
		}
		l.fail(ip)
	}
	if l.allow(ip) {
		t.Fatalf("expected block after %d failures", loginMaxFailures)
	}

	// A later success clears the counter so the operator is never locked out.
	l.reset(ip)
	if !l.allow(ip) {
		t.Fatal("expected allow right after a successful login")
	}
}

func TestLoginLimiter_WindowExpiry(t *testing.T) {
	l := &loginLimiter{attempts: make(map[string][]time.Time)}
	ip := "198.51.100.7"
	for i := 0; i < loginMaxFailures; i++ {
		l.fail(ip)
	}
	if l.allow(ip) {
		t.Fatal("expected block inside the window")
	}

	l.mu.Lock()
	old := time.Now().Add(-loginWindow - time.Minute)
	for i := range l.attempts[ip] {
		l.attempts[ip][i] = old
	}
	l.mu.Unlock()

	if !l.allow(ip) {
		t.Fatal("expected allow once the window has passed")
	}
}

func TestLoginLimiter_SweepsStaleAddresses(t *testing.T) {
	l := &loginLimiter{attempts: make(map[string][]time.Time)}
	stale := time.Now().Add(-loginWindow - time.Hour)
	l.mu.Lock()
	for i := 0; i < 100; i++ {
		l.attempts["198.51.100."+itoa(i)] = []time.Time{stale}
	}
	l.mu.Unlock()

	l.allow("192.0.2.1")

	l.mu.Lock()
	n := len(l.attempts)
	l.mu.Unlock()
	if n > 1 {
		t.Fatalf("expected stale addresses to be swept, %d entries left", n)
	}
}

func TestHandleAdminLogin_SuccessDoesNotCount(t *testing.T) {
	oldCfg := cfg
	defer func() { cfg = oldCfg }()
	cfg.AdminToken = "test-admin-token"
	cfg.TrustedProxies = nil

	const remote = "192.0.2.55:40000"
	loginLimiterInstance.reset("192.0.2.55")

	doLogin := func(token string) int {
		body := `{"token":"` + token + `"}`
		req := httptest.NewRequest("POST", "/admin/api/login", strings.NewReader(body))
		req.RemoteAddr = remote
		w := httptest.NewRecorder()
		handleAdminLogin(w, req)
		return w.Code
	}

	// Nine wrong guesses must not lock the correct token out.
	for i := 0; i < loginMaxFailures-1; i++ {
		if code := doLogin("wrong"); code != http.StatusUnauthorized {
			t.Fatalf("wrong token #%d: got %d, want 401", i+1, code)
		}
	}
	if code := doLogin("test-admin-token"); code != http.StatusOK {
		t.Fatalf("correct token after %d failures: got %d, want 200", loginMaxFailures-1, code)
	}
	// The successful login cleared the failure history.
	if code := doLogin("wrong"); code != http.StatusUnauthorized {
		t.Fatalf("got %d after successful login, want 401 (not 429)", code)
	}
	loginLimiterInstance.reset("192.0.2.55")
}

func TestHandleAdminLogin_BlocksAfterFailures(t *testing.T) {
	oldCfg := cfg
	defer func() { cfg = oldCfg }()
	cfg.AdminToken = "test-admin-token"
	cfg.TrustedProxies = nil

	const ip = "192.0.2.56"
	loginLimiterInstance.reset(ip)
	t.Cleanup(func() { loginLimiterInstance.reset(ip) })

	for i := 0; i < loginMaxFailures; i++ {
		req := httptest.NewRequest("POST", "/admin/api/login", strings.NewReader(`{"token":"nope"}`))
		req.RemoteAddr = ip + ":40001"
		w := httptest.NewRecorder()
		handleAdminLogin(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("failure #%d: got %d, want 401", i+1, w.Code)
		}
	}

	// Even the right token is refused now — that is the point of the limiter.
	req := httptest.NewRequest("POST", "/admin/api/login", strings.NewReader(`{"token":"test-admin-token"}`))
	req.RemoteAddr = ip + ":40002"
	w := httptest.NewRecorder()
	handleAdminLogin(w, req)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("after %d failures: got %d, want 429", loginMaxFailures, w.Code)
	}
}

// ─── X-Forwarded-For 신뢰 경계 ────────────────────────────────────────────

func TestGetClientIP_IgnoresSpoofedForwardedFor(t *testing.T) {
	oldCfg := cfg
	defer func() { cfg = oldCfg }()

	cfg.TrustedProxies = nil
	req := httptest.NewRequest("POST", "/admin/api/login", nil)
	req.RemoteAddr = "203.0.113.7:5555"
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	req.Header.Set("X-Real-IP", "5.6.7.8")
	if got := getClientIP(req); got != "203.0.113.7" {
		t.Fatalf("untrusted peer: got %q, want the peer address 203.0.113.7", got)
	}

	cfg.TrustedProxies = []string{"10.0.0.0/8", "127.0.0.1", "::1"}
	req.RemoteAddr = "10.1.2.3:443"
	req.Header.Set("X-Forwarded-For", "9.9.9.9, 198.51.100.9, 10.1.2.3")
	if got := getClientIP(req); got != "198.51.100.9" {
		t.Fatalf("trusted proxy: got %q, want 198.51.100.9 (rightmost non-proxy)", got)
	}

	// A spoofed entry left of the real one must not become the key.
	req.Header.Set("X-Forwarded-For", "9.9.9.9, 198.51.100.9")
	if got := getClientIP(req); got != "198.51.100.9" {
		t.Fatalf("spoof attempt: got %q, want 198.51.100.9", got)
	}

	// Loopback proxy with IPv6 form.
	req.RemoteAddr = "[::1]:8080"
	req.Header.Set("X-Forwarded-For", "198.51.100.20")
	if got := getClientIP(req); got != "198.51.100.20" {
		t.Fatalf("loopback proxy: got %q, want 198.51.100.20", got)
	}
}

// ─── 토큰 없는 관리자 API 노출 차단 ──────────────────────────────────────

func TestAdminAPI_EmptyTokenIsLocalOnly(t *testing.T) {
	oldCfg := cfg
	defer func() { cfg = oldCfg }()
	cfg.AdminToken = ""

	req := httptest.NewRequest("GET", "/admin/api/apikey", nil)
	req.RemoteAddr = "203.0.113.5:41234"
	w := httptest.NewRecorder()
	requireAuth(handleAdminAPIKey)(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("remote request without token: got %d, want 403", w.Code)
	}
	if strings.Contains(w.Body.String(), getAPIKey()) && getAPIKey() != "" {
		t.Fatal("remote request leaked the API key")
	}
	if !strings.Contains(w.Body.String(), "admin_token") {
		t.Fatalf("expected the error to explain the missing admin_token, got %q", w.Body.String())
	}

	// The same request from this machine still works (local admin UX).
	local := httptest.NewRequest("GET", "/admin/api/apikey", nil)
	local.RemoteAddr = "127.0.0.1:50000"
	lw := httptest.NewRecorder()
	requireAuth(handleAdminAPIKey)(lw, local)
	if lw.Code != http.StatusOK {
		t.Fatalf("loopback request: got %d, want 200", lw.Code)
	}
}

func TestAdminAPI_LocalOnlyDoesNotTrustProxyForwarding(t *testing.T) {
	oldCfg := cfg
	defer func() { cfg = oldCfg }()
	cfg.AdminToken = ""
	cfg.TrustedProxies = []string{"127.0.0.1", "::1"}

	// A reverse proxy on this host forwards a remote caller: loopback peer,
	// remote client address. Without a token that must not count as local.
	req := httptest.NewRequest("GET", "/admin/api/apikey", nil)
	req.RemoteAddr = "127.0.0.1:40000"
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	w := httptest.NewRecorder()
	requireAuth(handleAdminAPIKey)(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("proxied remote caller: got %d, want 403", w.Code)
	}

	// Same loopback peer with no forwarding header is a local operator.
	local := httptest.NewRequest("GET", "/admin/api/apikey", nil)
	local.RemoteAddr = "127.0.0.1:40001"
	lw := httptest.NewRecorder()
	requireAuth(handleAdminAPIKey)(lw, local)
	if lw.Code != http.StatusOK {
		t.Fatalf("local caller: got %d, want 200", lw.Code)
	}
}

func TestAdminAPI_TokenRequiredWhenConfigured(t *testing.T) {
	oldCfg := cfg
	defer func() { cfg = oldCfg }()
	cfg.AdminToken = "test-admin-token"

	req := httptest.NewRequest("GET", "/admin/api/apikey", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	w := httptest.NewRecorder()
	requireAuth(handleAdminAPIKey)(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("missing credentials: got %d, want 401", w.Code)
	}

	req.Header.Set("Authorization", "Bearer test-admin-token")
	w = httptest.NewRecorder()
	requireAuth(handleAdminAPIKey)(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("bearer token: got %d, want 200", w.Code)
	}
}

// ─── 413 JSON 형식 ───────────────────────────────────────────────────────

func withRequestBodyLimit(t *testing.T, limit int) {
	t.Helper()
	prev := rtCfg()
	rtMu.Lock()
	rtVal.MaxRequestBodyBytes = limit
	rtMu.Unlock()
	t.Cleanup(func() {
		rtMu.Lock()
		rtVal = prev
		rtMu.Unlock()
	})
}

func decodeOpenAIError(t *testing.T, body []byte) (code, typ, msg string) {
	t.Helper()
	var res struct {
		Error struct {
			Message string `json:"message"`
			Type    string `json:"type"`
			Code    string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("413 body is not JSON: %v (%q)", err, body)
	}
	return res.Error.Code, res.Error.Type, res.Error.Message
}

func TestRequestTooLarge_ChatCompletionsJSON(t *testing.T) {
	withRequestBodyLimit(t, 64)

	body := `{"model":"gemini-3.6-flash","messages":[{"role":"user","content":"` + strings.Repeat("a", 512) + `"}]}`
	req := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(body))
	w := httptest.NewRecorder()
	handleChatCompletions(w, req)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %d, want 413", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("413 content-type = %q, want JSON", ct)
	}
	code, typ, msg := decodeOpenAIError(t, w.Body.Bytes())
	if code != "payload_too_large" || typ != "invalid_request_error" || !strings.Contains(msg, "max_request_body_bytes") {
		t.Fatalf("unexpected 413 error object: code=%q type=%q message=%q", code, typ, msg)
	}
}

func TestRequestTooLarge_ResponsesJSON(t *testing.T) {
	withRequestBodyLimit(t, 64)

	body := `{"model":"gemini-3.6-flash","input":"` + strings.Repeat("b", 512) + `"}`
	req := httptest.NewRequest("POST", "/v1/responses", strings.NewReader(body))
	w := httptest.NewRecorder()
	handleResponses(w, req)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %d, want 413", w.Code)
	}
	code, _, _ := decodeOpenAIError(t, w.Body.Bytes())
	if code != "payload_too_large" {
		t.Fatalf("unexpected 413 error code %q", code)
	}
}

func TestRequestTooLarge_VideosJSON(t *testing.T) {
	withRequestBodyLimit(t, 64)

	// The videos endpoint keeps a media-sized floor (single image cap + 1MB), so
	// a body has to exceed that floor — not the plain JSON limit — to be refused.
	limit := maxRequestBody()
	if limit < maxImageBytes+(1<<20) {
		limit = maxImageBytes + (1 << 20)
	}
	body := `{"model":"gemini-video","prompt":"` + strings.Repeat("c", int(limit)+1024) + `"}`
	req := httptest.NewRequest("POST", "/v1/videos", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handleCreateVideo(w, req)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %d, want 413", w.Code)
	}
	code, _, _ := decodeOpenAIError(t, w.Body.Bytes())
	if code != "payload_too_large" {
		t.Fatalf("unexpected 413 error code %q", code)
	}
}

func TestVideoBodyLimit_KeepsMediaFloor(t *testing.T) {
	withRequestBodyLimit(t, 64)
	if got := maxRequestBody(); got != 64 {
		t.Fatalf("plain JSON limit: got %d, want 64", got)
	}
	// A normal (small) video JSON body must still be accepted; the media floor
	// exists for input_reference uploads.
	body := `{"model":"gemini-video","prompt":"` + strings.Repeat("e", 256) + `"}`
	req := httptest.NewRequest("POST", "/v1/videos", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handleCreateVideo(w, req)
	if w.Code == http.StatusRequestEntityTooLarge {
		t.Fatal("small video JSON body was refused by the body limit")
	}
}

func TestRequestTooLarge_MCP(t *testing.T) {
	withRequestBodyLimit(t, 64)

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"pad":"` + strings.Repeat("d", 512) + `"}}`
	req := httptest.NewRequest("POST", "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handleMCPHTTP(w, req)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %d, want 413", w.Code)
	}
	var res struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatalf("413 body is not JSON: %v (%q)", err, w.Body.String())
	}
	if !strings.Contains(res.Error.Message, "too large") {
		t.Fatalf("unexpected MCP 413 message: %q", res.Error.Message)
	}
}

func TestRequestBodyUnderLimitIsAccepted(t *testing.T) {
	withRequestBodyLimit(t, 4096)

	// An unknown model is rejected right after the body is read, so reaching that
	// 400 proves the body cleared the size gate without calling upstream.
	body := `{"model":"definitely-not-a-model","messages":[{"role":"user","content":"hi"}]}`
	req := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(body))
	w := httptest.NewRecorder()
	handleChatCompletions(w, req)

	if w.Code == http.StatusRequestEntityTooLarge {
		t.Fatalf("body of %d bytes rejected with a 4096-byte limit", len(body))
	}
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "unknown model") {
		t.Fatalf("got %d %q, want 400 unknown model (body should pass the size gate)", w.Code, w.Body.String())
	}
}

// itoa avoids importing strconv only for the sweep test.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
