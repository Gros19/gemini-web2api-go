# Security Improvements Report

**Date:** 2026-11-29  
**Repository:** gemini-web2api-go  
**Audit Scope:** Authentication, data storage, request handling, TLS fingerprinting, rate limiting

---

## 1. Admin Authentication Hardening

### Issue: CWE-598 (Incorrect Error Handling)
- **Problem:** Admin panel accepted authentication via URL query parameter (`?token=***`), which leaks to proxy logs, browser history, and analytics
- **Fix:** Removed query-token authentication path. Only cookie-session and `Authorization: Bearer` checks remain
- **File:** `internal/app/admin.go`

### Issue: CWE-614 (Sensitive Cookie in HTTPS Session Without 'Secure' Attribute)
- **Problem:** Admin session cookie was not marked `Secure`, allowing transmission over unencrypted HTTP
- **Fix:** Cookie `Secure` flag set to `true` when `X-Forwarded-Proto == "https"` or `r.TLS != nil`
- **File:** `internal/app/admin.go`

### Issue: Empty Admin Token Bypass
- **Problem:** `cfg.AdminToken == ""` returned `true`, allowing unauthenticated admin access — with the default `host: 0.0.0.0` this exposed `GET /admin/api/apikey` to anyone who could reach the port
- **Fix:** With an empty token the admin UI/API now only accepts requests whose peer address is loopback (`authOK` → `isLocalRequest`); remote callers get `403` with a message telling them to set `admin_token`. A loopback peer reached through a trusted reverse proxy that reports a non-loopback client (X-Forwarded-For) is treated as remote. A startup warning (`checkAdminAuthConfig`) still explains this when the host is not a loopback address
- **File:** `internal/app/admin.go`, `internal/app/app.go`

---

## 2. Request Body Size Limits

### Issue: CWE-400 (Unrestricted Resource Consumption)
- **Problem:** `/v1/chat/completions` and `/v1/responses` endpoints read unlimited request bodies, enabling memory exhaustion attacks
- **Fix:** 
  - Added `MaxRequestBodyBytes` config field (default: 10MB), exposed in the runtime config and the admin UI (`max_request_body_bytes`)
  - One shared helper (`readRequestBody`) caps `/v1/chat/completions`, `/v1/responses`, `/v1/videos` and the Gemini-native `/v1beta/models/...` endpoints; `/mcp` uses the same limit
  - Overflow returns `413` **with a JSON error body** (`code: payload_too_large`) like every other API error
  - `/v1/videos` keeps a media floor (`maxImageBytes + 1MB`) so reference-image uploads keep working
- **Files:** `internal/app/config.go`, `internal/app/runtime.go`, `internal/app/server.go`, `internal/app/videos.go`, `internal/app/mcp.go`, `internal/app/gemini_api.go`

---

## 3. Login Attempt Rate Limiting

### Issue: CWE-305 (Authentication Bypass)
- **Problem:** Admin login endpoint had no rate limiting, enabling brute-force attacks
- **Fix:** 
  - Added per-IP login rate limiter (10 **failed** attempts per 5-minute window); a successful login clears the counter, so normal operators cannot lock themselves out
  - Returns `429 Too Many Requests` when the failure budget is spent
  - Client IP comes from `RemoteAddr` unless the peer is a configured trusted proxy (`trusted_proxies` / `TRUSTED_PROXIES`); only then are `X-Forwarded-For` / `X-Real-IP` honoured (walked right-to-left), so forged headers cannot reset the counter
  - Stale address entries are swept so the map does not grow without bound
- **File:** `internal/app/admin.go`, `internal/app/config.go`

---

## 4. SQLite Plaintext Storage Warning

### Issue: CWE-312 (Cleartext Storage of Sensitive Information)
- **Problem:** SQLite database stores Google cookies and API keys in plaintext
- **Fix:** Added startup warning to stderr when using SQLite dialect, advising DB file permission restriction and backup encryption
- **File:** `internal/app/db.go`

---

## 5. Error Message Sanitization

### Issue: CWE-532 (Information Exposure Through Log Files)
- **Problem:** Error messages containing API keys, Google session cookies, and Authorization headers were stored in plaintext in the database
- **Fix:** 
  - `sanitizeError()` delegates to the shared `maskSensitiveData()` (see §6): it replaces **only the secret value** with `[REDACTED]`, keeps the rest of the message (status codes, error bodies), masks **every** occurrence and only at token boundaries
  - All error messages pass through it before DB insertion
- **File:** `internal/app/db.go`, `internal/app/logger.go`

---

## 6. Log Message Redaction

### Issue: CWE-532 (Information Exposure Through Log Files)
- **Problem:** Sensitive data (API keys, cookies, auth headers) could appear in application logs, and the first implementation matched the bare substring `sk-` — mangling ordinary lines such as `Dispatched task-99` and cutting 50–100 bytes around every match
- **Fix:** 
  - `maskSensitiveData()` uses token-boundary regexes: `sk-…` keys (`[A-Za-z0-9_-]{10,}` after a boundary), `Bearer <token>`, known Google cookie names (longest first, so `__Secure-1PSID=` is not read as `SID=`), and named credentials (`token=`, `api_key=`, `client_secret=`, …)
  - Only the secret value becomes `[REDACTED]`; surrounding text is preserved, **all** matches are replaced, and the result is idempotent
  - All log entries (both `cleanMsg` and `raw`) pass through it before storage
- **File:** `internal/app/logger.go`

---

## 7. TLS Fingerprint Documentation

### Information: TLS Client Fingerprinting
- **Implementation:** Uses `github.com/bogdanfinn/tls-client` library for Chrome 146 TLS fingerprint
- **Configuration:** `--impersonate` flag supports multiple profiles: `chrome_146`, `chrome_133`, `firefox_147`, `safari_16_0`, etc.
- **Limitation:** Fingerprint changes help bypass bot detection but are not 100% guaranteed
- **File:** `internal/app/client.go`

---

## 8. Rate Limiting Documentation

### Information: Per-Proxy Rate Limiting
- **Implementation:** Rate limits are applied per-proxy-ID, not per-IP
- **Configuration:** `per_ip_concurrent`, `per_ip_rpm`, `per_ip_rph` in runtime config
- **Limitation:** Multiple users sharing the same proxy will be subject to the same rate limit pool
- **File:** `internal/app/ratelimit.go`

---

## 9. README Security Section

### Documentation
- Added comprehensive security section to `README.md` covering:
  - TLS fingerprint handling
  - Request body size limits
  - Admin authentication
  - Data storage warnings
  - Rate limiting limitations
  - Security recommendations

---

## Build & Test Verification

All changes compile, vet and test cleanly:
```
go build ./...   # exit 0
go vet ./...     # exit 0
go test ./...    # ok gemini-web2api/internal/app
```

New regression tests live in `internal/app/security_hardening_test.go` (masking of multiple keys while keeping `task-99`, masked DB errors, failure-only login limiting, X-Forwarded-For spoofing, empty-token admin access, JSON 413 on every endpoint).

---

## Recommendations for Production Deployment

1. **Set `admin_token`** to a strong random value; never leave it empty
2. **Bind `host` to `127.0.0.1`** or use a trusted reverse proxy with `X-Forwarded-Proto`
3. **Restrict SQLite DB file permissions** to `600` and encrypt backups
4. **Use HTTPS reverse proxy** in production (nginx, Caddy, etc.)
5. **Review proxy pool URLs** to ensure no sensitive information is embedded
6. **Monitor logs** for `[REDACTED]` markers to verify sanitization is working
7. **Consider database migration** to MySQL/PostgreSQL for better access control

---

## CWE References

| CWE | Description | Status |
|-----|-------------|--------|
| CWE-305 | Authentication Bypass | Fixed (login rate limiting) |
| CWE-312 | Cleartext Storage | Documented + warning |
| CWE-400 | Unrestricted Resource Consumption | Fixed (body size limits) |
| CWE-532 | Information Exposure | Fixed (error/log sanitization) |
| CWE-598 | Incorrect Error Handling | Fixed (query-token removed) |
| CWE-614 | Sensitive Cookie Without Secure | Fixed (Secure flag added) |
