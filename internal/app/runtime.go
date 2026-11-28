package app

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
)













type RuntimeConfig struct {
	RetryAttempts   int    `json:"retry_attempts"`
	RetryDelaySec   int    `json:"retry_delay_sec"`
	RequestTimeout  int    `json:"request_timeout_sec"`
	DefaultModel    string `json:"default_model"`
	PerIPConcurrent int    `json:"per_ip_concurrent"`
	PerIPRPM        int    `json:"per_ip_rpm"`
	PerIPRPH        int    `json:"per_ip_rph"`
	RetentionDays   int    `json:"retention_days"`
	LogRequests     bool   `json:"log_requests"`
	Impersonate     string `json:"impersonate"`
	GeminiBL        string `json:"gemini_bl"`
	
	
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
	
	
	RetryOnTimeout bool `json:"retry_on_timeout"`
	
	
	StreamKeepaliveSec int `json:"stream_keepalive_sec"`
	
	
	
	
	StreamIdleTimeoutSec int `json:"stream_idle_timeout_sec"`
}

const runtimeConfigKey = "runtime_config"

var (
	rtMu  sync.RWMutex
	rtVal RuntimeConfig
)



func initRuntimeConfig() {
	base := RuntimeConfig{
		RetryAttempts:   cfg.RetryAttempts,
		RetryDelaySec:   cfg.RetryDelaySec,
		RequestTimeout:  cfg.RequestTimeout,
		RetryOnTimeout:  cfg.RetryOnTimeout,
		DefaultModel:    cfg.DefaultModel,
		PerIPConcurrent: cfg.PerIPConcurrent,
		PerIPRPM:        cfg.PerIPRPM,
		PerIPRPH:        cfg.PerIPRPH,
		RetentionDays:   cfg.RetentionDays,
		LogRequests:     cfg.LogRequests,
		Impersonate:     cfg.Impersonate,
		GeminiBL:        cfg.GeminiBL,

		ProxyCooldownMin:   cfg.ProxyCooldownMin,
		FallbackDirect:     cfg.FallbackDirect,
		StrictProxyBinding: cfg.StrictProxyBinding,
		FallbackAnon:       cfg.FallbackAnon,
		GeminiBLAuto:       cfg.GeminiBLAuto,
		MaxPromptBytes:     cfg.MaxPromptBytes,
		MultiTurn:          cfg.MultiTurn,

		AutoDeleteConversation: cfg.AutoDeleteConversation,
		AnonFirst:              cfg.AnonFirst,
		TemporaryChat:          cfg.TemporaryChat,
		ImageUpscale:           cfg.ImageUpscale,
		WebChannel:             cfg.WebChannel,
		FirefoxFingerprint:     cfg.FirefoxFingerprint,
		StrictModel:            cfg.StrictModel,
		StrictModelCooldownMin: cfg.StrictModelCooldownMin,
		StreamKeepaliveSec:     cfg.StreamKeepaliveSec,
		StreamIdleTimeoutSec:   cfg.StreamIdleTimeoutSec,
	}
	replaceRetiredDefault(&base)
	if raw := kvGet(runtimeConfigKey); raw != "" {
		saved := base
		if err := json.Unmarshal([]byte(raw), &saved); err == nil {
			
			replaceRetiredDefault(&saved)
			if err := validateRuntimeConfig(saved); err == nil {
				base = saved
			} else {
				logf("[config] 忽略 kv 里不合法的运行时配置: %v", err)
			}
		}
	}
	rtMu.Lock()
	rtVal = base
	rtMu.Unlock()
}


func rtCfg() RuntimeConfig {
	rtMu.RLock()
	defer rtMu.RUnlock()
	return rtVal
}






func replaceRetiredDefault(c *RuntimeConfig) {
	if m, ok := Models[c.DefaultModel]; ok && m.Retired != "" {
		fmt.Fprintf(os.Stderr, "[config] 默认模型 %s 已下线，改用 %s\n", c.DefaultModel, fallbackDefaultModel)
		c.DefaultModel = fallbackDefaultModel
	}
}






func validateRuntimeConfig(c RuntimeConfig) error {
	type rangeCheck struct {
		name     string
		v        int
		min, max int
	}
	for _, r := range []rangeCheck{
		{"retry_attempts", c.RetryAttempts, 1, 10},
		{"retry_delay_sec", c.RetryDelaySec, 0, 60},
		{"request_timeout_sec", c.RequestTimeout, 5, 1200},
		{"per_ip_concurrent", c.PerIPConcurrent, 0, 1000},
		{"per_ip_rpm", c.PerIPRPM, 0, 10000},
		{"per_ip_rph", c.PerIPRPH, 0, 100000},
		{"retention_days", c.RetentionDays, 1, 3650},
		{"proxy_cooldown_min", c.ProxyCooldownMin, 0, 10080},
		{"max_prompt_bytes", c.MaxPromptBytes, 0, 10000000},
		{"strict_model_cooldown_min", c.StrictModelCooldownMin, 0, 10080},
		{"stream_keepalive_sec", c.StreamKeepaliveSec, 0, 300},
		{"stream_idle_timeout_sec", c.StreamIdleTimeoutSec, 0, 600},
	} {
		if r.v < r.min || r.v > r.max {
			return fmt.Errorf("%s=%d 超出允许范围 [%d, %d]", r.name, r.v, r.min, r.max)
		}
	}
	if _, _, err := resolveModel(c.DefaultModel); err != nil {
		return fmt.Errorf("default_model 不可用: %v", err)
	}
	if c.Impersonate == "" {
		return fmt.Errorf("impersonate 不能为空")
	}
	if c.GeminiBL == "" {
		return fmt.Errorf("gemini_bl 不能为空")
	}
	return nil
}


func saveRuntimeConfig(next RuntimeConfig) error {
	if err := validateRuntimeConfig(next); err != nil {
		return err
	}
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := kvSet(runtimeConfigKey, string(b)); err != nil {
		return err
	}
	rtMu.Lock()
	rtVal = next
	rtMu.Unlock()
	logf("[config] 运行时配置已更新")
	return nil
}
