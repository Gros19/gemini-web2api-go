package app

import (
	"regexp"
	"strings"
	"sync"
	"time"
)


type LogEntry struct {
	ID        int64     `json:"id"`
	Timestamp time.Time `json:"ts"`
	TimeStr   string    `json:"time"`
	Level     string    `json:"level"`  
	Source    string    `json:"source"` 
	Message   string    `json:"message"`
	Raw       string    `json:"raw"`
}


type LogRingBuffer struct {
	mu       sync.RWMutex
	capacity int
	entries  []LogEntry
	nextID   int64
}


var globalLogBuffer = newLogRingBuffer(1000)

func newLogRingBuffer(capacity int) *LogRingBuffer {
	if capacity <= 0 {
		capacity = 1000
	}
	return &LogRingBuffer{
		capacity: capacity,
		entries:  make([]LogEntry, 0, capacity),
		nextID:   1,
	}
}

var tagRegexp = regexp.MustCompile(`^\[([a-zA-Z0-9_\-]+)\]\s*(.*)$`)



var (
	logHTTPErrRe = regexp.MustCompile(`(^|[^0-9#])(401|403|5\d\d)([^0-9]|$)`)
	log429Re     = regexp.MustCompile(`(^|[^0-9#])429([^0-9]|$)`)
)

// maskSensitiveData masks sensitive information in log messages (CWE-532)
// Masks API keys, Google cookies, and authorization headers
func maskSensitiveData(msg string) string {
	// Mask API keys (sk-...)
	if idx := strings.Index(msg, "sk-"); idx >= 0 {
		start := idx
		if start > 50 {
			start = idx - 50
		}
		end := idx + 50
		if end > len(msg) {
			end = len(msg)
		}
		msg = msg[:start] + "[REDACTED_API_KEY]" + msg[end:]
	}
	
	// Mask Google session cookies (SID=..., SIDCC=..., __Secure-...)
	cookiePatterns := []string{"SID=", "SIDCC=", "__Secure-1PSID=", "__Secure-3PSID=", "APISID=", "HSID=", "SSID="}
	for _, pattern := range cookiePatterns {
		if idx := strings.Index(msg, pattern); idx >= 0 {
			start := idx
			if start > 50 {
				start = idx - 50
			}
			end := idx + 100
			if end > len(msg) {
				end = len(msg)
			}
			msg = msg[:start] + "[REDACTED_GOOGLE_COOKIE]" + msg[end:]
		}
	}
	
	// Mask Authorization headers (Bearer ...)
	if idx := strings.Index(msg, "Bearer "); idx >= 0 {
		start := idx
		if start > 50 {
			start = idx - 50
		}
		end := idx + 100
		if end > len(msg) {
			end = len(msg)
		}
		msg = msg[:start] + "[REDACTED_AUTH_HEADER]" + msg[end:]
	}
	
	// Mask cookie values in general (cookie=... or Cookie: ...)
	if idx := strings.Index(strings.ToLower(msg), "cookie:"); idx >= 0 {
		start := idx
		if start > 50 {
			start = idx - 50
		}
		end := idx + 200
		if end > len(msg) {
			end = len(msg)
		}
		msg = msg[:start] + "[REDACTED_COOKIE_HEADER]" + msg[end:]
	}
	
	return msg
}


func parseLogMeta(msg string) (source, level, cleanMsg string) {
	cleanMsg = strings.TrimSpace(msg)
	source = "general"
	level = "INFO"

	
	if m := tagRegexp.FindStringSubmatch(cleanMsg); len(m) == 3 {
		source = strings.ToLower(m[1])
		cleanMsg = strings.TrimSpace(m[2])
	}

	lower := strings.ToLower(cleanMsg)
	
	if strings.Contains(lower, "failed") ||
		strings.Contains(lower, "failure") ||
		strings.Contains(lower, "error") ||
		strings.Contains(lower, "fail") ||
		strings.Contains(lower, "失败") ||
		strings.Contains(lower, "被风控") ||
		logHTTPErrRe.MatchString(cleanMsg) ||
		strings.Contains(lower, "panic") ||
		strings.Contains(lower, "拒绝") {
		level = "ERROR"
	} else if strings.Contains(lower, "warn") ||
		log429Re.MatchString(cleanMsg) ||
		strings.Contains(lower, "限流") ||
		strings.Contains(lower, "retry") ||
		strings.Contains(lower, "重试") ||
		strings.Contains(lower, "跳过") ||
		strings.Contains(lower, "cooldown") {
		level = "WARN"
	}

	return source, level, cleanMsg
}


func (b *LogRingBuffer) Add(now time.Time, msg, raw string) {
	b.mu.Lock()
	defer b.mu.Unlock()

	source, level, cleanMsg := parseLogMeta(msg)
	
	// Mask sensitive data in log messages (CWE-532)
	cleanMsg = maskSensitiveData(cleanMsg)
	raw = maskSensitiveData(raw)

	entry := LogEntry{
		ID:        b.nextID,
		Timestamp: now,
		TimeStr:   now.Format("15:04:05"),
		Level:     level,
		Source:    source,
		Message:   cleanMsg,
		Raw:       raw,
	}
	b.nextID++

	if len(b.entries) >= b.capacity {
		
		b.entries = append(b.entries[1:], entry)
	} else {
		b.entries = append(b.entries, entry)
	}
}


type LogFilter struct {
	Tail    int
	SinceID int64
	Source  string
	Level   string
	Query   string
}


func (b *LogRingBuffer) Query(f LogFilter) []LogEntry {
	b.mu.RLock()
	defer b.mu.RUnlock()

	tail := f.Tail
	if tail <= 0 {
		tail = 100
	}
	if tail > b.capacity {
		tail = b.capacity
	}

	sourceFilter := strings.ToLower(strings.TrimSpace(f.Source))
	levelFilter := strings.ToUpper(strings.TrimSpace(f.Level))
	qFilter := strings.ToLower(strings.TrimSpace(f.Query))

	var matched []LogEntry
	for _, entry := range b.entries {
		if f.SinceID > 0 && entry.ID <= f.SinceID {
			continue
		}
		if sourceFilter != "" && !strings.EqualFold(entry.Source, sourceFilter) {
			continue
		}
		if levelFilter != "" && entry.Level != levelFilter {
			continue
		}
		if qFilter != "" {
			if !strings.Contains(strings.ToLower(entry.Message), qFilter) &&
				!strings.Contains(strings.ToLower(entry.Raw), qFilter) &&
				!strings.Contains(strings.ToLower(entry.Source), qFilter) {
				continue
			}
		}
		matched = append(matched, entry)
	}

	if len(matched) > tail {
		matched = matched[len(matched)-tail:]
	}

	return matched
}


func (b *LogRingBuffer) Clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.entries = make([]LogEntry, 0, b.capacity)
}
