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
- **Problem:** `cfg.AdminToken == ""` returned `true`, allowing unauthenticated admin access
- **Fix:** Added `checkAdminAuthConfig()` startup warning when admin token is empty and host is not localhost
- **File:** `internal/app/admin.go`, `internal/app/app.go`

---

## 2. Request Body Size Limits

### Issue: CWE-400 (Unrestricted Resource Consumption)
- **Problem:** `/v1/chat/completions` and `/v1/responses` endpoints read unlimited request bodies, enabling memory exhaustion attacks
- **Fix:** 
  - Added `MaxRequestBodyBytes` config field (default: 10MB)
  - Both endpoints now use `io.LimitReader(r.Body, maxBytes+1)` and return `413 Payload Too Large` on overflow
- **Files:** `internal/app/config.go`, `internal/app/runtime.go`, `internal/app/server.go`

---

## 3. Login Attempt Rate Limiting

### Issue: CWE-305 (Authentication Bypass)
- **Problem:** Admin login endpoint had no rate limiting, enabling brute-force attacks
- **Fix:** 
  - Added per-IP login rate limiter (10 attempts per 5-minute window)
  - Returns `429 Too Many Requests` when limit exceeded
  - Client IP extracted from `X-Forwarded-For`, `X-Real-IP`, or `RemoteAddr`
- **File:** `internal/app/admin.go`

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
  - Added `sanitizeError()` function that masks:
    - API keys (`sk-...`)
    - Google session cookies (`SID=`, `SIDCC=`, `__Secure-1PSID=`, etc.)
    - Authorization headers (`Bearer ...`)
    - Cookie headers (`Cookie: ...`)
  - All error messages passed through `sanitizeError()` before DB insertion
- **File:** `internal/app/db.go`

---

## 6. Log Message Redaction

### Issue: CWE-532 (Information Exposure Through Log Files)
- **Problem:** Sensitive data (API keys, cookies, auth headers) could appear in application logs
- **Fix:** 
  - Added `maskSensitiveData()` function with same masking patterns as `sanitizeError()`
  - All log entries (both `cleanMsg` and `raw`) passed through `maskSensitiveData()` before storage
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

## Build Verification

All changes compile successfully:
```
go build ./internal/app/  # exit 0
```

---

## Recommendations for Production Deployment

1. **Set `admin_token`** to a strong random value; never leave it empty
2. **Bind `host` to `127.0.0.1`** or use a trusted reverse proxy with `X-Forwarded-Proto`
3. **Restrict SQLite DB file permissions** to `600` and encrypt backups
4. **Use HTTPS reverse proxy** in production (nginx, Caddy, etc.)
5. **Review proxy pool URLs** to ensure no sensitive information is embedded
6. **Monitor logs** for `[REDACTED_*]` markers to verify sanitization is working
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
