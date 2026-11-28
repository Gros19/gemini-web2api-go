package app

import (
	"encoding/json"
	"os"
	"sync"
)

type Config struct {
	Port           int    `json:"port"`
	Host           string `json:"host"`
	RetryAttempts  int    `json:"retry_attempts"`
	RetryDelaySec  int    `json:"retry_delay_sec"`
	RequestTimeout int    `json:"request_timeout_sec"`
	RetryOnTimeout bool   `json:"retry_on_timeout"`
	GeminiBL       string `json:"gemini_bl"`
	DefaultModel   string `json:"default_model"`
	LogRequests    bool   `json:"log_requests"`
	CookieFile     string `json:"cookie_file"`
	Proxy          string `json:"proxy"` 
	Impersonate    string `json:"impersonate"`
	DBPath         string `json:"db_path"`
	AdminToken     string `json:"admin_token"`
	AdminEnabled   bool   `json:"admin_enabled"`
	RetentionDays  int    `json:"retention_days"`

	
	
	PerIPConcurrent int `json:"per_ip_concurrent"` 
	PerIPRPM        int `json:"per_ip_rpm"`        
	PerIPRPH        int `json:"per_ip_rph"`        

	
	ProxyCooldownMin int `json:"proxy_cooldown_min"`
	
	FallbackDirect bool `json:"fallback_direct"`
	
	StrictProxyBinding bool `json:"strict_proxy_binding"`
	
	FallbackAnon bool `json:"fallback_anon"`
	
	GeminiBLAuto bool `json:"gemini_bl_auto"`
	
	MaxPromptBytes int `json:"max_prompt_bytes"`
	
	// MaxRequestBodyBytes limits the request body size (0 = unlimited, default 10MB)
	// Prevents memory exhaustion from oversized payloads (CWE-400)
	MaxRequestBodyBytes int `json:"max_request_body_bytes"`
	
	MultiTurn bool `json:"multi_turn"`
	
	
	AutoDeleteConversation bool `json:"auto_delete_conversation"`
	
	
	AnonFirst bool `json:"anon_first"`
	
	
	
	
	TemporaryChat bool `json:"temporary_chat"`
	
	
	ImageUpscale bool `json:"image_upscale"`
	
	
	WebChannel bool `json:"web_channel"`
	
	
	
	
	FirefoxFingerprint bool `json:"firefox_fingerprint"`
	
	
	StrictModel bool `json:"strict_model"`
	
	StrictModelCooldownMin int `json:"strict_model_cooldown_min"`
	
	StreamKeepaliveSec int `json:"stream_keepalive_sec"`
	
	
	
	StreamIdleTimeoutSec int `json:"stream_idle_timeout_sec"`
}

var (
	cfg     Config
	cfgOnce sync.Once
)

func defaultConfig() Config {
	return Config{
		Port:           8083,
		Host:           "0.0.0.0",
		RetryAttempts:  3,
		RetryDelaySec:  2,
		RequestTimeout: 180,
		RetryOnTimeout: true,
		GeminiBL:       "boq_gemini-web-uiserver_20261007.01_p0",
		DefaultModel:   "gemini-3.6-flash",
		LogRequests:    true,
		CookieFile:     "",
		Proxy:          "",
		Impersonate:    "chrome_146",
		DBPath:         "./data/gemini.db",
		AdminToken:     "",
		AdminEnabled:   true,
		RetentionDays:  30,
		
		
		
		PerIPConcurrent: 5,
		PerIPRPM:        30,
		PerIPRPH:        80,
		
		ProxyCooldownMin: 120,
		FallbackDirect:   false,
		FallbackAnon:     false,
		GeminiBLAuto:     true,
		
		
		MaxPromptBytes:         128000,
		MaxRequestBodyBytes:    10 * 1024 * 1024, // 10MB default
		MultiTurn:              false,
		AutoDeleteConversation: false,
		AnonFirst:              false,
		TemporaryChat:          false,
		ImageUpscale:           false,
		WebChannel:             false,
		FirefoxFingerprint:     false,
		StrictModel:            false,
		StrictModelCooldownMin: 300,
	}
}

func loadConfig(path string) error {
	cfg = defaultConfig()
	if path == "" {
		for _, p := range []string{"./config.json", os.ExpandEnv("$HOME/.config/gemini-web2api/config.json")} {
			if _, err := os.Stat(p); err == nil {
				path = p
				break
			}
		}
	}
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, &cfg)
}
