package config

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func baseEnv() map[string]string {
	return map[string]string{
		"API_TOKEN":           "test-secret-bearer-token-1234",
		"MIGADU_USER":         "admin@example.com",
		"MIGADU_TOKEN":        "migadu-secret",
		"MIGADU_DOMAIN":       "Example.COM",
		"MIGADU_DESTINATIONS": "Inbox@Example.com, backup@example.org, inbox@example.com",
	}
}

func mapGetenv(m map[string]string) func(string) string {
	return func(key string) string {
		return m[key]
	}
}

func TestLoadDefaultsAndNormalization(t *testing.T) {
	cfg, err := Load(mapGetenv(baseEnv()))
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}

	if cfg.ListenAddr != ":8080" {
		t.Errorf("ListenAddr = %q, want %q", cfg.ListenAddr, ":8080")
	}
	if cfg.MigaduDomain != "example.com" {
		t.Errorf("MigaduDomain = %q, want %q", cfg.MigaduDomain, "example.com")
	}
	if _, ok := cfg.AllowedDomains["example.com"]; !ok || len(cfg.AllowedDomains) != 1 {
		t.Errorf("AllowedDomains = %v, want {example.com}", cfg.AllowedDomains)
	}
	wantDests := []string{"inbox@example.com", "backup@example.org"}
	if !reflect.DeepEqual(cfg.Destinations, wantDests) {
		t.Errorf("Destinations = %v, want %v", cfg.Destinations, wantDests)
	}
	if cfg.MigaduBaseURL != "https://api.migadu.com/v1" {
		t.Errorf("MigaduBaseURL = %q, want default", cfg.MigaduBaseURL)
	}
	if cfg.AliasLength != 10 {
		t.Errorf("AliasLength = %d, want 10", cfg.AliasLength)
	}
	if cfg.UseDescriptionPrefix {
		t.Errorf("UseDescriptionPrefix = true, want false")
	}
	if cfg.CORSAllowedOrigin != "*" {
		t.Errorf("CORSAllowedOrigin = %q, want *", cfg.CORSAllowedOrigin)
	}
	if cfg.RequestTimeout != 10*time.Second {
		t.Errorf("RequestTimeout = %v, want 10s", cfg.RequestTimeout)
	}
}

func TestLoadAllCustomValues(t *testing.T) {
	env := baseEnv()
	env["LISTEN_ADDR"] = "127.0.0.1:9090"
	env["MIGADU_ALLOWED_DOMAINS"] = "Alias.Example.com, , xn--mnchen-3ya.de"
	env["MIGADU_BASE_URL"] = "https://migadu.local/v1/"
	env["ALIAS_LENGTH"] = "16"
	env["ALIAS_USE_DESCRIPTION_PREFIX"] = "true"
	env["CORS_ALLOWED_ORIGIN"] = "https://vault.example.com"
	env["MIGADU_TIMEOUT_SECONDS"] = "25"

	cfg, err := Load(mapGetenv(env))
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}

	if cfg.ListenAddr != "127.0.0.1:9090" {
		t.Errorf("ListenAddr = %q", cfg.ListenAddr)
	}
	for _, d := range []string{"example.com", "alias.example.com", "xn--mnchen-3ya.de"} {
		if _, ok := cfg.AllowedDomains[d]; !ok {
			t.Errorf("AllowedDomains missing %q: %v", d, cfg.AllowedDomains)
		}
	}
	if cfg.MigaduBaseURL != "https://migadu.local/v1" {
		t.Errorf("MigaduBaseURL = %q, want trailing slash trimmed", cfg.MigaduBaseURL)
	}
	if cfg.AliasLength != 16 {
		t.Errorf("AliasLength = %d, want 16", cfg.AliasLength)
	}
	if !cfg.UseDescriptionPrefix {
		t.Errorf("UseDescriptionPrefix = false, want true")
	}
	if cfg.CORSAllowedOrigin != "https://vault.example.com" {
		t.Errorf("CORSAllowedOrigin = %q", cfg.CORSAllowedOrigin)
	}
	if cfg.RequestTimeout != 25*time.Second {
		t.Errorf("RequestTimeout = %v, want 25s", cfg.RequestTimeout)
	}
}

func TestLoadLoopbackHTTPBaseURLsAndCORSModes(t *testing.T) {
	for _, baseURL := range []string{
		"http://localhost:8080/v1",
		"http://127.0.0.1:54321",
		"http://[::1]:8080/v1/",
	} {
		env := baseEnv()
		env["MIGADU_BASE_URL"] = baseURL
		if _, err := Load(mapGetenv(env)); err != nil {
			t.Errorf("Load(MIGADU_BASE_URL=%q) unexpected error: %v", baseURL, err)
		}
	}

	for _, rawNone := range []string{"none", "NONE", "  None  "} {
		env := baseEnv()
		env["CORS_ALLOWED_ORIGIN"] = rawNone
		cfg, err := Load(mapGetenv(env))
		if err != nil {
			t.Fatalf("Load(CORS_ALLOWED_ORIGIN=%q) error: %v", rawNone, err)
		}
		if cfg.CORSAllowedOrigin != "" {
			t.Errorf("CORSAllowedOrigin = %q, want empty string for %q", cfg.CORSAllowedOrigin, rawNone)
		}
	}

	for _, validOrigin := range []string{"*", "https://vault.example.com", "http://localhost:3000"} {
		env := baseEnv()
		env["CORS_ALLOWED_ORIGIN"] = validOrigin
		cfg, err := Load(mapGetenv(env))
		if err != nil {
			t.Fatalf("Load(CORS_ALLOWED_ORIGIN=%q) error: %v", validOrigin, err)
		}
		if cfg.CORSAllowedOrigin != validOrigin {
			t.Errorf("CORSAllowedOrigin = %q, want %q", cfg.CORSAllowedOrigin, validOrigin)
		}
	}

	for _, validTimeout := range []string{"1", "60"} {
		env := baseEnv()
		env["MIGADU_TIMEOUT_SECONDS"] = validTimeout
		if _, err := Load(mapGetenv(env)); err != nil {
			t.Errorf("Load(MIGADU_TIMEOUT_SECONDS=%q) unexpected error: %v", validTimeout, err)
		}
	}
}

func TestLoadValidationErrors(t *testing.T) {
	longLabel := strings.Repeat("a", 64) + ".com"
	longDomain := strings.Repeat("a.", 127) + "com" // 257 chars

	tests := []struct {
		name   string
		mutate func(map[string]string)
	}{
		{
			name:   "missing API_TOKEN",
			mutate: func(m map[string]string) { delete(m, "API_TOKEN") },
		},
		{
			name:   "short API_TOKEN",
			mutate: func(m map[string]string) { m["API_TOKEN"] = "123456789012345" },
		},
		{
			name:   "placeholder API_TOKEN",
			mutate: func(m map[string]string) { m["API_TOKEN"] = "change-me-to-a-long-random-bearer-token" },
		},
		{
			name:   "missing MIGADU_USER",
			mutate: func(m map[string]string) { m["MIGADU_USER"] = "   " },
		},
		{
			name:   "missing MIGADU_TOKEN",
			mutate: func(m map[string]string) { delete(m, "MIGADU_TOKEN") },
		},
		{
			name:   "missing MIGADU_DOMAIN",
			mutate: func(m map[string]string) { delete(m, "MIGADU_DOMAIN") },
		},
		{
			name:   "dotless MIGADU_DOMAIN",
			mutate: func(m map[string]string) { m["MIGADU_DOMAIN"] = "notadomain" },
		},
		{
			name:   "leading hyphen in MIGADU_DOMAIN",
			mutate: func(m map[string]string) { m["MIGADU_DOMAIN"] = "-bad.com" },
		},
		{
			name:   "trailing hyphen in MIGADU_DOMAIN",
			mutate: func(m map[string]string) { m["MIGADU_DOMAIN"] = "bad-.com" },
		},
		{
			name:   "underscore in MIGADU_DOMAIN",
			mutate: func(m map[string]string) { m["MIGADU_DOMAIN"] = "bad_domain.com" },
		},
		{
			name:   "empty label in MIGADU_DOMAIN",
			mutate: func(m map[string]string) { m["MIGADU_DOMAIN"] = "bad..com" },
		},
		{
			name:   "label over 63 chars in MIGADU_DOMAIN",
			mutate: func(m map[string]string) { m["MIGADU_DOMAIN"] = longLabel },
		},
		{
			name:   "domain over 253 chars in MIGADU_DOMAIN",
			mutate: func(m map[string]string) { m["MIGADU_DOMAIN"] = longDomain },
		},
		{
			name:   "invalid MIGADU_ALLOWED_DOMAINS",
			mutate: func(m map[string]string) { m["MIGADU_ALLOWED_DOMAINS"] = "ok.com, bad?domain.com" },
		},
		{
			name:   "missing MIGADU_DESTINATIONS",
			mutate: func(m map[string]string) { delete(m, "MIGADU_DESTINATIONS") },
		},
		{
			name:   "only commas in MIGADU_DESTINATIONS",
			mutate: func(m map[string]string) { m["MIGADU_DESTINATIONS"] = " , , " },
		},
		{
			name:   "invalid email in MIGADU_DESTINATIONS",
			mutate: func(m map[string]string) { m["MIGADU_DESTINATIONS"] = "not-an-email" },
		},
		{
			name:   "whitespace inside email in MIGADU_DESTINATIONS",
			mutate: func(m map[string]string) { m["MIGADU_DESTINATIONS"] = "Alice <alice@example.com>" },
		},
		{
			name:   "dotless domain in MIGADU_DESTINATIONS",
			mutate: func(m map[string]string) { m["MIGADU_DESTINATIONS"] = "user@localhost" },
		},
		{
			name:   "invalid DNS label in MIGADU_DESTINATIONS",
			mutate: func(m map[string]string) { m["MIGADU_DESTINATIONS"] = "user@-bad.com" },
		},
		{
			name:   "ftp scheme in MIGADU_BASE_URL",
			mutate: func(m map[string]string) { m["MIGADU_BASE_URL"] = "ftp://api.migadu.com" },
		},
		{
			name:   "remote http in MIGADU_BASE_URL",
			mutate: func(m map[string]string) { m["MIGADU_BASE_URL"] = "http://api.migadu.com/v1" },
		},
		{
			name:   "userinfo in MIGADU_BASE_URL",
			mutate: func(m map[string]string) { m["MIGADU_BASE_URL"] = "https://user:pass@api.migadu.com/v1" },
		},
		{
			name:   "query in MIGADU_BASE_URL",
			mutate: func(m map[string]string) { m["MIGADU_BASE_URL"] = "https://api.migadu.com/v1?x=1" },
		},
		{
			name:   "fragment in MIGADU_BASE_URL",
			mutate: func(m map[string]string) { m["MIGADU_BASE_URL"] = "https://api.migadu.com/v1#frag" },
		},
		{
			name:   "missing host in MIGADU_BASE_URL",
			mutate: func(m map[string]string) { m["MIGADU_BASE_URL"] = "https://:443" },
		},
		{
			name:   "CORS_ALLOWED_ORIGIN with trailing slash",
			mutate: func(m map[string]string) { m["CORS_ALLOWED_ORIGIN"] = "https://vault.example.com/" },
		},
		{
			name:   "CORS_ALLOWED_ORIGIN with path",
			mutate: func(m map[string]string) { m["CORS_ALLOWED_ORIGIN"] = "https://vault.example.com/app" },
		},
		{
			name:   "CORS_ALLOWED_ORIGIN with query",
			mutate: func(m map[string]string) { m["CORS_ALLOWED_ORIGIN"] = "https://vault.example.com?a=1" },
		},
		{
			name:   "CORS_ALLOWED_ORIGIN with userinfo",
			mutate: func(m map[string]string) { m["CORS_ALLOWED_ORIGIN"] = "https://u:p@vault.example.com" },
		},
		{
			name:   "CORS_ALLOWED_ORIGIN null",
			mutate: func(m map[string]string) { m["CORS_ALLOWED_ORIGIN"] = "null" },
		},
		{
			name:   "CORS_ALLOWED_ORIGIN uppercase scheme",
			mutate: func(m map[string]string) { m["CORS_ALLOWED_ORIGIN"] = "HTTPS://vault.example.com" },
		},
		{
			name:   "CORS_ALLOWED_ORIGIN missing host",
			mutate: func(m map[string]string) { m["CORS_ALLOWED_ORIGIN"] = "https://" },
		},
		{
			name:   "ALIAS_LENGTH too small",
			mutate: func(m map[string]string) { m["ALIAS_LENGTH"] = "5" },
		},
		{
			name:   "ALIAS_LENGTH too large",
			mutate: func(m map[string]string) { m["ALIAS_LENGTH"] = "33" },
		},
		{
			name:   "ALIAS_LENGTH non-int",
			mutate: func(m map[string]string) { m["ALIAS_LENGTH"] = "ten" },
		},
		{
			name:   "ALIAS_USE_DESCRIPTION_PREFIX invalid",
			mutate: func(m map[string]string) { m["ALIAS_USE_DESCRIPTION_PREFIX"] = "maybe" },
		},
		{
			name:   "MIGADU_TIMEOUT_SECONDS zero",
			mutate: func(m map[string]string) { m["MIGADU_TIMEOUT_SECONDS"] = "0" },
		},
		{
			name:   "MIGADU_TIMEOUT_SECONDS over 60",
			mutate: func(m map[string]string) { m["MIGADU_TIMEOUT_SECONDS"] = "61" },
		},
		{
			name:   "MIGADU_TIMEOUT_SECONDS non-int",
			mutate: func(m map[string]string) { m["MIGADU_TIMEOUT_SECONDS"] = "fast" },
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := baseEnv()
			tc.mutate(env)
			if _, err := Load(mapGetenv(env)); err == nil {
				t.Fatalf("Load() expected error for %s, got nil", tc.name)
			}
		})
	}

	if _, err := Load(nil); err == nil {
		t.Fatal("Load(nil) expected error, got nil")
	}
}

func TestLoadFromEnv(t *testing.T) {
	for k, v := range baseEnv() {
		t.Setenv(k, v)
	}
	t.Setenv("ALIAS_LENGTH", "12")

	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv() unexpected error: %v", err)
	}
	if cfg.AliasLength != 12 {
		t.Errorf("AliasLength = %d, want 12", cfg.AliasLength)
	}
}
