package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"migadu-alias/internal/alias"
	"migadu-alias/internal/config"
	"migadu-alias/internal/migadu"
)

type stubGenerator struct {
	fn    func(format, description string) (string, error)
	calls int
}

func (s *stubGenerator) Generate(format, description string) (string, error) {
	s.calls++
	if s.fn != nil {
		return s.fn(format, description)
	}
	return fmt.Sprintf("gen%d", s.calls), nil
}

type creatorCall struct {
	domain string
	req    migadu.CreateAliasRequest
}

type stubCreator struct {
	fn    func(ctx context.Context, domain string, req migadu.CreateAliasRequest) (*migadu.Alias, error)
	calls []creatorCall
}

func (s *stubCreator) CreateAlias(ctx context.Context, domain string, req migadu.CreateAliasRequest) (*migadu.Alias, error) {
	s.calls = append(s.calls, creatorCall{domain: domain, req: req})
	if s.fn != nil {
		return s.fn(ctx, domain, req)
	}
	return &migadu.Alias{
		LocalPart:    req.LocalPart,
		DomainName:   domain,
		Address:      req.LocalPart + "@" + domain,
		Destinations: req.Destinations,
		IsInternal:   req.IsInternal,
	}, nil
}

type stubTimeoutNetError struct{}

func (stubTimeoutNetError) Error() string   { return "i/o timeout" }
func (stubTimeoutNetError) Timeout() bool   { return true }
func (stubTimeoutNetError) Temporary() bool { return true }

func testConfig() *config.Config {
	return &config.Config{
		ListenAddr:   ":8080",
		APIToken:     "test-secret-api-bearer-token-1234",
		MigaduUser:   "admin@example.com",
		MigaduToken:  "secret-migadu-token-5678",
		MigaduDomain: "example.com",
		AllowedDomains: map[string]struct{}{
			"example.com":     {},
			"alt.example.com": {},
		},
		Destinations:         []string{"inbox@example.com"},
		MigaduBaseURL:        "https://api.migadu.com/v1",
		AliasLength:          10,
		UseDescriptionPrefix: false,
		CORSAllowedOrigin:    "https://vault.example.com",
		RequestTimeout:       10 * time.Second,
	}
}

func assertSecurityHeaders(t *testing.T, h http.Header) {
	t.Helper()
	if got := h.Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Errorf("Content-Type = %q, want %q", got, "application/json; charset=utf-8")
	}
	if got := h.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want %q", got, "nosniff")
	}
	if got := h.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want %q", got, "no-store")
	}
}

func TestHealthz(t *testing.T) {
	h := NewServer(testConfig(), &stubGenerator{}, &stubCreator{}, nil)

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
	assertSecurityHeaders(t, rec.Header())

	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("failed to decode body: %v", err)
	}
	if body["status"] != "ok" {
		t.Fatalf("expected status ok, got %q", body["status"])
	}
}

func TestNewServerNilDependencyGuards(t *testing.T) {
	cfg := testConfig()

	cases := []struct {
		name    string
		cfg     *config.Config
		gen     AliasGenerator
		creator AliasCreator
	}{
		{name: "nil config", cfg: nil, gen: &stubGenerator{}, creator: &stubCreator{}},
		{name: "nil generator", cfg: cfg, gen: nil, creator: &stubCreator{}},
		{name: "nil creator", cfg: cfg, gen: &stubGenerator{}, creator: nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := NewServer(tc.cfg, tc.gen, tc.creator, nil)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(`{}`))
			req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("expected 500, got %d (%s)", rec.Code, rec.Body.String())
			}
			assertSecurityHeaders(t, rec.Header())
		})
	}
}

func TestAliasesOptionsCORSAndVary(t *testing.T) {
	t.Run("specific origin sets Vary Origin", func(t *testing.T) {
		cfg := testConfig()
		cfg.CORSAllowedOrigin = "https://vault.example.com"
		h := NewServer(cfg, &stubGenerator{}, &stubCreator{}, nil)

		req := httptest.NewRequest(http.MethodOptions, "/api/v1/aliases", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusNoContent {
			t.Fatalf("expected status 204, got %d", rec.Code)
		}
		checks := map[string]string{
			"Access-Control-Allow-Origin":  cfg.CORSAllowedOrigin,
			"Access-Control-Allow-Methods": "POST, OPTIONS",
			"Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, X-Requested-With",
			"Access-Control-Max-Age":       "86400",
			"Vary":                         "Origin",
		}
		for k, want := range checks {
			if got := rec.Header().Get(k); got != want {
				t.Errorf("header %s = %q, want %q", k, got, want)
			}
		}
		if varyVals := rec.Header().Values("Vary"); len(varyVals) != 1 {
			t.Errorf("expected single Vary header, got %v", varyVals)
		}
	})

	t.Run("wildcard origin omits Vary Origin", func(t *testing.T) {
		cfg := testConfig()
		cfg.CORSAllowedOrigin = "*"
		h := NewServer(cfg, &stubGenerator{}, &stubCreator{}, nil)

		req := httptest.NewRequest(http.MethodOptions, "/api/v1/aliases", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusNoContent {
			t.Fatalf("expected status 204, got %d", rec.Code)
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
			t.Errorf("Access-Control-Allow-Origin = %q, want *", got)
		}
		if got := rec.Header().Get("Vary"); got != "" {
			t.Errorf("Vary = %q, want empty", got)
		}
	})

	t.Run("disabled CORS omits allow-origin and Vary", func(t *testing.T) {
		cfg := testConfig()
		cfg.CORSAllowedOrigin = ""
		h := NewServer(cfg, &stubGenerator{}, &stubCreator{}, nil)

		req := httptest.NewRequest(http.MethodOptions, "/api/v1/aliases", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusNoContent {
			t.Fatalf("expected status 204, got %d", rec.Code)
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Errorf("Access-Control-Allow-Origin = %q, want empty", got)
		}
		if got := rec.Header().Get("Vary"); got != "" {
			t.Errorf("Vary = %q, want empty", got)
		}
	})
}

func TestPathNormalizationAndOuterCORS(t *testing.T) {
	cfg := testConfig()
	h := NewServer(cfg, &stubGenerator{}, &stubCreator{}, nil)

	ts := httptest.NewServer(h)
	defer ts.Close()

	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	t.Run("OPTIONS //api/v1/aliases returns 204 without 301", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodOptions, ts.URL+"//api/v1/aliases", nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		resp, err := noRedirectClient.Do(req)
		if err != nil {
			t.Fatalf("do request: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("expected 204, got %d", resp.StatusCode)
		}
		if got := resp.Header.Get("Access-Control-Allow-Origin"); got != cfg.CORSAllowedOrigin {
			t.Errorf("Access-Control-Allow-Origin = %q, want %q", got, cfg.CORSAllowedOrigin)
		}
	})

	for _, path := range []string{"//api/v1/aliases", "/api/v1/aliases/", "///api//v1///aliases//"} {
		t.Run("POST "+path+" returns 201 without 301", func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(`{}`))
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
			req.Header.Set("Content-Type", "application/json")

			resp, err := noRedirectClient.Do(req)
			if err != nil {
				t.Fatalf("do request: %v", err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusCreated {
				t.Fatalf("expected 201 for %s, got %d", path, resp.StatusCode)
			}
			assertSecurityHeaders(t, resp.Header)
		})
	}

	t.Run("404 and 405 carry CORS headers", func(t *testing.T) {
		for _, tc := range []struct {
			method string
			path   string
			status int
		}{
			{method: http.MethodGet, path: "/unknown", status: http.StatusNotFound},
			{method: http.MethodGet, path: "/api/v1/aliases", status: http.StatusMethodNotAllowed},
		} {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != tc.status {
				t.Fatalf("%s %s: expected %d, got %d", tc.method, tc.path, tc.status, rec.Code)
			}
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != cfg.CORSAllowedOrigin {
				t.Errorf("%s %s: Access-Control-Allow-Origin = %q, want %q", tc.method, tc.path, got, cfg.CORSAllowedOrigin)
			}
		}
	})
}

func TestCreateAliasAuthAndAuditLog(t *testing.T) {
	cfg := testConfig()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	h := NewServer(cfg, &stubGenerator{}, &stubCreator{}, logger)

	cases := []struct {
		name   string
		header string
	}{
		{name: "missing", header: ""},
		{name: "wrong scheme", header: "Basic dXNlcjpwYXNz"},
		{name: "empty bearer", header: "Bearer   "},
		{name: "short wrong token", header: "Bearer x"},
		{name: "long wrong token", header: "Bearer wrong-secret-api-bearer-token-999999999"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logBuf.Reset()
			req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(`{}`))
			req.RemoteAddr = "203.0.113.10:54321"
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401, got %d", rec.Code)
			}
			assertSecurityHeaders(t, rec.Header())
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != cfg.CORSAllowedOrigin {
				t.Fatalf("expected CORS origin header %q, got %q", cfg.CORSAllowedOrigin, got)
			}
			if !strings.Contains(logBuf.String(), `"unauthorized request"`) || !strings.Contains(logBuf.String(), "203.0.113.10:54321") {
				t.Errorf("expected unauthorized audit log, got: %s", logBuf.String())
			}
		})
	}
}

func TestCreateAliasBodyAndFieldValidation(t *testing.T) {
	cfg := testConfig()
	h := NewServer(cfg, &stubGenerator{}, &stubCreator{}, nil)

	t.Run("invalid json", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(`{"domain":`))
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
		assertSecurityHeaders(t, rec.Header())
	})

	t.Run("trailing tokens", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(`{}{} `))
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
	})

	t.Run("body exceeds 16KB", func(t *testing.T) {
		huge := `{"description":"` + strings.Repeat("a", 17*1024) + `"}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(huge))
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413, got %d", rec.Code)
		}
	})

	t.Run("description exceeds 512 chars", func(t *testing.T) {
		body := `{"description":"` + strings.Repeat("x", 513) + `"}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
		var errResp errorResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
			t.Fatalf("unmarshal error: %v", err)
		}
		if errResp.Error != "description exceeds maximum length" {
			t.Errorf("error = %q, want %q", errResp.Error, "description exceeds maximum length")
		}
	})

	t.Run("description at 512 chars succeeds", func(t *testing.T) {
		body := `{"description":"` + strings.Repeat("x", 512) + `"}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusCreated {
			t.Fatalf("expected 201, got %d (%s)", rec.Code, rec.Body.String())
		}
	})

	t.Run("format custom without local_part returns 400", func(t *testing.T) {
		for _, body := range []string{`{"format":"custom"}`, `{"format":" CUSTOM ","local_part":"   "}`} {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("body %s: expected 400, got %d", body, rec.Code)
			}
			var errResp errorResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
				t.Fatalf("unmarshal error: %v", err)
			}
			if errResp.Error != "local_part is required when format is custom" {
				t.Errorf("error = %q, want %q", errResp.Error, "local_part is required when format is custom")
			}
		}
	})
}

func TestCreateAliasDomainCheckAndAuditLog(t *testing.T) {
	cfg := testConfig()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	creator := &stubCreator{}
	h := NewServer(cfg, &stubGenerator{}, creator, logger)

	t.Run("disallowed domain logs warning and returns 403", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(`{"domain":"evil.com"}`))
		req.RemoteAddr = "198.51.100.7:12345"
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", rec.Code)
		}
		if len(creator.calls) != 0 {
			t.Fatalf("expected 0 creator calls, got %d", len(creator.calls))
		}
		if !strings.Contains(logBuf.String(), `"forbidden alias domain"`) || !strings.Contains(logBuf.String(), `"evil.com"`) {
			t.Errorf("expected forbidden domain audit log, got: %s", logBuf.String())
		}
	})

	t.Run("trimmed and lowercased allowed domain", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(`{"domain":"  ALT.Example.COM "}`))
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusCreated {
			t.Fatalf("expected 201, got %d (%s)", rec.Code, rec.Body.String())
		}
		if len(creator.calls) != 1 || creator.calls[0].domain != "alt.example.com" {
			t.Fatalf("unexpected creator calls: %+v", creator.calls)
		}
	})
}

func TestCreateAliasSuccessAddyPayload(t *testing.T) {
	cfg := testConfig()
	gen := &stubGenerator{
		fn: func(format, description string) (string, error) {
			if format != "uuid" || description != "https://github.com/login" {
				t.Fatalf("unexpected Generate args: format=%q description=%q", format, description)
			}
			return "550e8400-e29b-41d4-a716-446655440000", nil
		},
	}
	creator := &stubCreator{}
	h := NewServer(cfg, gen, creator, nil)

	body := `{"format":"uuid","description":"https://github.com/login"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", rec.Code, rec.Body.String())
	}
	assertSecurityHeaders(t, rec.Header())
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != cfg.CORSAllowedOrigin {
		t.Fatalf("expected CORS origin header %q, got %q", cfg.CORSAllowedOrigin, got)
	}
	if got := rec.Header().Get("Vary"); got != "Origin" {
		t.Fatalf("expected Vary: Origin, got %q", got)
	}

	var resp aliasResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	uuidRe := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if !uuidRe.MatchString(resp.Data.ID) {
		t.Errorf("expected UUIDv4 id, got %q", resp.Data.ID)
	}
	if resp.Data.LocalPart != "550e8400-e29b-41d4-a716-446655440000" {
		t.Errorf("unexpected local_part: %q", resp.Data.LocalPart)
	}
	if resp.Data.Domain != "example.com" {
		t.Errorf("unexpected domain: %q", resp.Data.Domain)
	}
	if resp.Data.Email != "550e8400-e29b-41d4-a716-446655440000@example.com" {
		t.Errorf("unexpected email: %q", resp.Data.Email)
	}
	if resp.Data.Description != "https://github.com/login" {
		t.Errorf("unexpected description: %q", resp.Data.Description)
	}
	if !resp.Data.Active {
		t.Errorf("expected active=true")
	}
	if _, err := time.Parse(time.RFC3339, resp.Data.CreatedAt); err != nil {
		t.Errorf("invalid created_at %q: %v", resp.Data.CreatedAt, err)
	}
	if _, err := time.Parse(time.RFC3339, resp.Data.UpdatedAt); err != nil {
		t.Errorf("invalid updated_at %q: %v", resp.Data.UpdatedAt, err)
	}
	if len(creator.calls) != 1 {
		t.Fatalf("expected 1 creator call, got %d", len(creator.calls))
	}
	if creator.calls[0].req.IsInternal {
		t.Errorf("expected IsInternal=false")
	}
	if len(creator.calls[0].req.Destinations) != 1 || creator.calls[0].req.Destinations[0] != "inbox@example.com" {
		t.Errorf("unexpected destinations: %v", creator.calls[0].req.Destinations)
	}
}

func TestCreateAliasExplicitLocalPart(t *testing.T) {
	cfg := testConfig()

	t.Run("sanitizes valid local_part and skips generator", func(t *testing.T) {
		gen := &stubGenerator{}
		creator := &stubCreator{}
		h := NewServer(cfg, gen, creator, nil)

		req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(`{"format":"custom","local_part":"  My.Alias_1  "}`))
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusCreated {
			t.Fatalf("expected 201, got %d (%s)", rec.Code, rec.Body.String())
		}
		if gen.calls != 0 {
			t.Errorf("expected 0 generator calls, got %d", gen.calls)
		}
		if len(creator.calls) != 1 || creator.calls[0].req.LocalPart != "my.alias_1" {
			t.Fatalf("unexpected creator calls: %+v", creator.calls)
		}
	})

	t.Run("invalid local_part returns 400", func(t *testing.T) {
		creator := &stubCreator{}
		h := NewServer(cfg, &stubGenerator{}, creator, nil)

		req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(`{"local_part":"..bad.."}`))
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
		if len(creator.calls) != 0 {
			t.Errorf("expected 0 creator calls, got %d", len(creator.calls))
		}
	})

	t.Run("conflict on explicit local_part does not retry", func(t *testing.T) {
		creator := &stubCreator{
			fn: func(ctx context.Context, domain string, req migadu.CreateAliasRequest) (*migadu.Alias, error) {
				return nil, migadu.ErrAliasConflict
			},
		}
		h := NewServer(cfg, &stubGenerator{}, creator, nil)

		req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(`{"local_part":"taken"}`))
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusConflict {
			t.Fatalf("expected 409, got %d", rec.Code)
		}
		if len(creator.calls) != 1 {
			t.Fatalf("expected exactly 1 creator call (no retry), got %d", len(creator.calls))
		}
	})
}

func TestCreateAliasGeneratedConflictRetriesAndCancellation(t *testing.T) {
	cfg := testConfig()

	t.Run("succeeds on 4th attempt after 3 conflicts", func(t *testing.T) {
		gen := &stubGenerator{}
		attempts := 0
		creator := &stubCreator{
			fn: func(ctx context.Context, domain string, req migadu.CreateAliasRequest) (*migadu.Alias, error) {
				attempts++
				if attempts <= 3 {
					return nil, migadu.ErrAliasConflict
				}
				return &migadu.Alias{LocalPart: req.LocalPart, DomainName: domain, Address: req.LocalPart + "@" + domain}, nil
			},
		}
		h := NewServer(cfg, gen, creator, nil)

		req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusCreated {
			t.Fatalf("expected 201, got %d (%s)", rec.Code, rec.Body.String())
		}
		if gen.calls != 4 || len(creator.calls) != 4 {
			t.Fatalf("expected 4 attempts (1 initial + 3 retries), got gen=%d creator=%d", gen.calls, len(creator.calls))
		}
	})

	t.Run("returns 409 after exhausting 3 retries", func(t *testing.T) {
		gen := &stubGenerator{}
		creator := &stubCreator{
			fn: func(ctx context.Context, domain string, req migadu.CreateAliasRequest) (*migadu.Alias, error) {
				return nil, migadu.ErrAliasConflict
			},
		}
		h := NewServer(cfg, gen, creator, nil)

		req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusConflict {
			t.Fatalf("expected 409, got %d", rec.Code)
		}
		if gen.calls != 4 || len(creator.calls) != 4 {
			t.Fatalf("expected 4 attempts, got gen=%d creator=%d", gen.calls, len(creator.calls))
		}
	})

	t.Run("context.Canceled error returns 499 without retries", func(t *testing.T) {
		gen := &stubGenerator{}
		creator := &stubCreator{
			fn: func(ctx context.Context, domain string, req migadu.CreateAliasRequest) (*migadu.Alias, error) {
				return nil, fmt.Errorf("request aborted: %w", context.Canceled)
			},
		}
		h := NewServer(cfg, gen, creator, nil)

		req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != 499 {
			t.Fatalf("expected 499, got %d", rec.Code)
		}
		if gen.calls != 1 || len(creator.calls) != 1 {
			t.Fatalf("expected 1 attempt without retries, got gen=%d creator=%d", gen.calls, len(creator.calls))
		}
	})

	t.Run("conflict with canceled request context returns 499 without extra conflict retries", func(t *testing.T) {
		gen := &stubGenerator{}
		ctx, cancel := context.WithCancel(context.Background())
		creator := &stubCreator{
			fn: func(ctx context.Context, domain string, req migadu.CreateAliasRequest) (*migadu.Alias, error) {
				cancel()
				return nil, migadu.ErrAliasConflict
			},
		}
		h := NewServer(cfg, gen, creator, nil)

		req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(`{}`)).WithContext(ctx)
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != 499 {
			t.Fatalf("expected 499, got %d (%s)", rec.Code, rec.Body.String())
		}
		if gen.calls != 1 || len(creator.calls) != 1 {
			t.Fatalf("expected 1 attempt without conflict retries, got gen=%d creator=%d", gen.calls, len(creator.calls))
		}
	})

	t.Run("generator failure returns 500", func(t *testing.T) {
		gen := &stubGenerator{
			fn: func(format, description string) (string, error) {
				return "", errors.New("entropy failure")
			},
		}
		creator := &stubCreator{}
		h := NewServer(cfg, gen, creator, nil)

		req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500, got %d", rec.Code)
		}
		if len(creator.calls) != 0 {
			t.Fatalf("expected 0 creator calls, got %d", len(creator.calls))
		}
	})
}

func TestCreateAliasUpstreamErrorsAndSecretRedaction(t *testing.T) {
	cfg := testConfig()

	t.Run("upstream auth failure", func(t *testing.T) {
		creator := &stubCreator{
			fn: func(ctx context.Context, domain string, req migadu.CreateAliasRequest) (*migadu.Alias, error) {
				return nil, migadu.ErrUpstreamAuth
			},
		}
		h := NewServer(cfg, &stubGenerator{}, creator, nil)

		req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502, got %d", rec.Code)
		}
	})

	t.Run("upstream deadline exceeded timeout", func(t *testing.T) {
		creator := &stubCreator{
			fn: func(ctx context.Context, domain string, req migadu.CreateAliasRequest) (*migadu.Alias, error) {
				return nil, context.DeadlineExceeded
			},
		}
		h := NewServer(cfg, &stubGenerator{}, creator, nil)

		req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusGatewayTimeout {
			t.Fatalf("expected 504, got %d", rec.Code)
		}
	})

	t.Run("upstream net.Error timeout", func(t *testing.T) {
		creator := &stubCreator{
			fn: func(ctx context.Context, domain string, req migadu.CreateAliasRequest) (*migadu.Alias, error) {
				return nil, fmt.Errorf("tls handshake: %w", stubTimeoutNetError{})
			},
		}
		h := NewServer(cfg, &stubGenerator{}, creator, nil)

		req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusGatewayTimeout {
			t.Fatalf("expected 504, got %d", rec.Code)
		}
	})

	t.Run("redacts Base64 Basic Auth, API token, Migadu token, and Migadu user", func(t *testing.T) {
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
		basicB64 := base64.StdEncoding.EncodeToString([]byte(cfg.MigaduUser + ":" + cfg.MigaduToken))

		creator := &stubCreator{
			fn: func(ctx context.Context, domain string, req migadu.CreateAliasRequest) (*migadu.Alias, error) {
				return nil, fmt.Errorf("upstream failed auth=%s user=%s mtoken=%s apitoken=%s",
					basicB64, cfg.MigaduUser, cfg.MigaduToken, cfg.APIToken)
			},
		}
		h := NewServer(cfg, &stubGenerator{}, creator, logger)

		req := httptest.NewRequest(http.MethodPost, "/api/v1/aliases", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502, got %d", rec.Code)
		}
		combined := logBuf.String() + rec.Body.String()
		for _, secret := range []string{basicB64, cfg.APIToken, cfg.MigaduToken, cfg.MigaduUser} {
			if strings.Contains(combined, secret) {
				t.Fatalf("secret %q leaked in logs or response: %s", secret, combined)
			}
		}
		if !strings.Contains(logBuf.String(), "[REDACTED]") {
			t.Fatalf("expected [REDACTED] in log output, got: %s", logBuf.String())
		}
	})
}

func TestIntegrationBitwardenRealGeneratorAndMigaduClient(t *testing.T) {
	cfg := testConfig()
	cfg.UseDescriptionPrefix = true

	var receivedLocalPart string
	migaduSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/domains/example.com/aliases" {
			t.Errorf("unexpected Migadu request: %s %s", r.Method, r.URL.Path)
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		user, pass, ok := r.BasicAuth()
		if !ok || user != cfg.MigaduUser || pass != cfg.MigaduToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var mreq migadu.CreateAliasRequest
		if err := json.NewDecoder(r.Body).Decode(&mreq); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		receivedLocalPart = mreq.LocalPart
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(migadu.Alias{
			LocalPart:    mreq.LocalPart,
			DomainName:   "example.com",
			Address:      mreq.LocalPart + "@example.com",
			Destinations: mreq.Destinations,
			IsInternal:   mreq.IsInternal,
		})
	}))
	defer migaduSrv.Close()

	cfg.MigaduBaseURL = migaduSrv.URL
	gen := &alias.RandomGenerator{
		Length:               cfg.AliasLength,
		UseDescriptionPrefix: cfg.UseDescriptionPrefix,
	}
	client := migadu.NewClient(cfg.MigaduBaseURL, cfg.MigaduUser, cfg.MigaduToken, 5*time.Second)
	h := NewServer(cfg, gen, client, nil)

	payload := `{"domain":"example.com","description":"Website: www.github.com. Generated by Bitwarden."}`
	req := httptest.NewRequest(http.MethodPost, "//api/v1/aliases", strings.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", rec.Code, rec.Body.String())
	}
	assertSecurityHeaders(t, rec.Header())

	var resp aliasResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	wantEmailRe := regexp.MustCompile(`^github-[a-z0-9]{6}@example\.com$`)
	if !wantEmailRe.MatchString(resp.Data.Email) {
		t.Fatalf("email = %q, want match %s", resp.Data.Email, wantEmailRe.String())
	}
	if resp.Data.LocalPart != receivedLocalPart {
		t.Fatalf("local_part = %q, migadu received %q", resp.Data.LocalPart, receivedLocalPart)
	}
}
