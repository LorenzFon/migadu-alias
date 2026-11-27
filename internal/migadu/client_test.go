package migadu

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewClientDefaultsAndTransport(t *testing.T) {
	client := NewClient("", "user@example.com", "secret", 0)
	if client.baseURL != defaultBaseURL {
		t.Errorf("baseURL = %q, want %q", client.baseURL, defaultBaseURL)
	}
	if client.httpClient.Timeout != defaultTimeout {
		t.Errorf("Timeout = %v, want %v", client.httpClient.Timeout, defaultTimeout)
	}
	tr, ok := client.httpClient.Transport.(*http.Transport)
	if !ok || tr == nil {
		t.Fatalf("Transport = %T, want *http.Transport", client.httpClient.Transport)
	}
	if tr.MaxIdleConns != 20 || tr.MaxIdleConnsPerHost != 10 || tr.IdleConnTimeout != 90*time.Second {
		t.Errorf("unexpected transport pool config: MaxIdleConns=%d MaxIdleConnsPerHost=%d IdleConnTimeout=%v",
			tr.MaxIdleConns, tr.MaxIdleConnsPerHost, tr.IdleConnTimeout)
	}
	if client.httpClient.CheckRedirect == nil {
		t.Fatal("CheckRedirect is nil, expected redirect blocker")
	}
	if err := client.httpClient.CheckRedirect(&http.Request{}, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Errorf("CheckRedirect() = %v, want http.ErrUseLastResponse", err)
	}
}

func TestCreateAliasSuccess(t *testing.T) {
	var gotMethod, gotPath, gotAuth, gotContentType string
	var gotPayload CreateAliasRequest

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.EscapedPath()
		gotAuth = r.Header.Get("Authorization")
		gotContentType = r.Header.Get("Content-Type")

		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if err := json.Unmarshal(body, &gotPayload); err != nil {
			t.Fatalf("unmarshal payload: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{
			"local_part": "github-a1b2c3",
			"domain_name": "example.com",
			"address": "github-a1b2c3@example.com",
			"destinations": ["inbox@example.com"],
			"is_internal": false
		}`))
	}))
	defer srv.Close()

	client := NewClient(srv.URL+"/", "admin@example.com", "secret-token", 5*time.Second)
	got, err := client.CreateAlias(context.Background(), "Example.com", CreateAliasRequest{
		LocalPart:    "github-a1b2c3",
		Destinations: []string{"inbox@example.com"},
		IsInternal:   false,
	})
	if err != nil {
		t.Fatalf("CreateAlias() error: %v", err)
	}

	if gotMethod != http.MethodPost {
		t.Errorf("Method = %q, want POST", gotMethod)
	}
	if gotPath != "/domains/example.com/aliases" {
		t.Errorf("Path = %q, want /domains/example.com/aliases", gotPath)
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("admin@example.com:secret-token"))
	if gotAuth != wantAuth {
		t.Errorf("Authorization = %q, want %q", gotAuth, wantAuth)
	}
	if gotContentType != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", gotContentType)
	}
	if gotPayload.LocalPart != "github-a1b2c3" || !reflect.DeepEqual(gotPayload.Destinations, []string{"inbox@example.com"}) || gotPayload.IsInternal {
		t.Errorf("unexpected payload: %+v", gotPayload)
	}
	if got.Address != "github-a1b2c3@example.com" || got.DomainName != "example.com" {
		t.Errorf("unexpected alias result: %+v", got)
	}
}

func TestCreateAliasEmptyBodyFallbackAndMalformedJSON(t *testing.T) {
	t.Run("empty 200 body populates defaults", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		client := NewClient(srv.URL, "u", "t", time.Second)
		got, err := client.CreateAlias(context.Background(), "example.com", CreateAliasRequest{
			LocalPart: "fallback",
		})
		if err != nil {
			t.Fatalf("CreateAlias() error: %v", err)
		}
		if got.Address != "fallback@example.com" || len(got.Destinations) != 0 {
			t.Errorf("unexpected fallback alias: %+v", got)
		}
	})

	t.Run("malformed 200 json returns decode error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{not-json`))
		}))
		defer srv.Close()

		client := NewClient(srv.URL, "u", "t", time.Second)
		if _, err := client.CreateAlias(context.Background(), "example.com", CreateAliasRequest{LocalPart: "abc"}); err == nil {
			t.Fatal("expected JSON decode error, got nil")
		}
	})
}

func TestCreateAliasDomainValidationAndPathEscaping(t *testing.T) {
	var nilClient *Client
	if _, err := nilClient.CreateAlias(context.Background(), "example.com", CreateAliasRequest{LocalPart: "abc"}); err == nil {
		t.Fatal("expected error on nil client")
	}

	var hits atomic.Int32
	var gotEscapedPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotEscapedPath = r.URL.EscapedPath()
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"local_part":"abc"}`))
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "u", "t", time.Second)

	invalidDomains := []string{
		"",
		"   ",
		".",
		"..",
		"bad/domain",
		`bad\domain`,
		"bad?domain",
		"bad#domain",
		"bad%2fdomain",
	}
	for _, d := range invalidDomains {
		if _, err := client.CreateAlias(context.Background(), d, CreateAliasRequest{LocalPart: "abc"}); err == nil {
			t.Errorf("CreateAlias(domain=%q) expected error, got nil", d)
		}
	}
	if _, err := client.CreateAlias(context.Background(), "example.com", CreateAliasRequest{LocalPart: "   "}); err == nil {
		t.Error("CreateAlias(empty local_part) expected error, got nil")
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 upstream hits for invalid inputs, got %d", hits.Load())
	}

	alias, err := client.CreateAlias(context.Background(), "münchen.de", CreateAliasRequest{
		LocalPart:    "abc",
		Destinations: []string{"dest@example.com"},
	})
	if err != nil {
		t.Fatalf("CreateAlias() error: %v", err)
	}
	if gotEscapedPath != "/domains/m%C3%BCnchen.de/aliases" {
		t.Errorf("EscapedPath = %q, want /domains/m%%C3%%BCnchen.de/aliases", gotEscapedPath)
	}
	if alias.Address != "abc@münchen.de" {
		t.Errorf("Address = %q, want abc@münchen.de", alias.Address)
	}
}

func TestCreateAliasRedirectRejected(t *testing.T) {
	var redirectFollowed atomic.Bool
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectFollowed.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/steal-auth", http.StatusFound)
	}))
	defer redirectSrv.Close()

	client := NewClient(redirectSrv.URL, "admin@example.com", "secret-token", time.Second)
	_, err := client.CreateAlias(context.Background(), "example.com", CreateAliasRequest{
		LocalPart:    "test",
		Destinations: []string{"dest@example.com"},
	})
	if err == nil {
		t.Fatal("expected error on 302 redirect, got nil")
	}
	if redirectFollowed.Load() {
		t.Fatal("client followed 302 redirect and risked leaking Basic Auth")
	}
	if !strings.Contains(err.Error(), "status 302") {
		t.Errorf("expected status 302 in error, got: %v", err)
	}
}

func TestCreateAliasAuthErrors(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"error":"invalid credentials"}`))
		}))

		client := NewClient(srv.URL, "user@example.com", "super-secret-token", time.Second)
		_, err := client.CreateAlias(context.Background(), "example.com", CreateAliasRequest{
			LocalPart:    "test",
			Destinations: []string{"dest@example.com"},
		})
		srv.Close()

		if !errors.Is(err, ErrUpstreamAuth) {
			t.Errorf("status %d: err = %v, want ErrUpstreamAuth", code, err)
		}
		if strings.Contains(err.Error(), "super-secret-token") {
			t.Errorf("error leaked token: %v", err)
		}
	}
}

func TestCreateAliasConflictErrors(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "409 conflict", status: http.StatusConflict, body: `{"error":"conflict"}`},
		{name: "422 already exists", status: http.StatusUnprocessableEntity, body: `{"error":"Local part already exists"}`},
		{name: "400 taken", status: http.StatusBadRequest, body: `{"message":"alias has already been taken"}`},
		{name: "400 dual error and message", status: http.StatusBadRequest, body: `{"error":"bad_request","message":"Address already exists"}`},
		{name: "422 dual error and message", status: http.StatusUnprocessableEntity, body: `{"error":"validation_failed","message":"Alias already exists on domain"}`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			client := NewClient(srv.URL, "u", "t", time.Second)
			_, err := client.CreateAlias(context.Background(), "example.com", CreateAliasRequest{
				LocalPart:    "dup",
				Destinations: []string{"dest@example.com"},
			})
			if !errors.Is(err, ErrAliasConflict) {
				t.Errorf("err = %v, want ErrAliasConflict", err)
			}
		})
	}
}

func TestCreateAliasUpstreamStatusErrorsAndRedaction(t *testing.T) {
	user := "admin@example.com"
	token := "super-secret-token"
	b64 := base64.StdEncoding.EncodeToString([]byte(user + ":" + token))

	tests := []struct {
		name        string
		status      int
		body        string
		wantContain string
	}{
		{
			name:        "400 non-conflict with raw and base64 credentials",
			status:      http.StatusBadRequest,
			body:        `{"error":"bad_request","message":"rejected user ` + user + ` token ` + token + ` header Basic ` + b64 + `"}`,
			wantContain: "status 400",
		},
		{
			name:        "429 rate limited",
			status:      http.StatusTooManyRequests,
			body:        `{"error":"rate_limited","message":"Too many requests"}`,
			wantContain: "rate_limited: Too many requests",
		},
		{
			name:        "500 empty body",
			status:      http.StatusInternalServerError,
			body:        "",
			wantContain: "empty response",
		},
		{
			name:        "500 long plain text body truncated",
			status:      http.StatusInternalServerError,
			body:        strings.Repeat("x", 400),
			wantContain: "...",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			client := NewClient(srv.URL, user, token, time.Second)
			_, err := client.CreateAlias(context.Background(), "example.com", CreateAliasRequest{
				LocalPart:    "test",
				Destinations: []string{"dest@example.com"},
			})
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if errors.Is(err, ErrAliasConflict) {
				t.Fatalf("unexpected ErrAliasConflict: %v", err)
			}
			for _, secret := range []string{user, token, b64} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error leaked secret %q: %v", secret, err)
				}
			}
			if !strings.Contains(err.Error(), tc.wantContain) {
				t.Errorf("err = %q, want substring %q", err.Error(), tc.wantContain)
			}
		})
	}
}

func TestCreateAliasOversizedResponseBody(t *testing.T) {
	oversized := bytes.Repeat([]byte("a"), maxResponseBodySize+1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(oversized)
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "u", "t", 5*time.Second)
	_, err := client.CreateAlias(context.Background(), "example.com", CreateAliasRequest{
		LocalPart:    "big",
		Destinations: []string{"dest@example.com"},
	})
	if err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("expected oversized response error, got: %v", err)
	}
}

func TestCreateAliasTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "u", "t", 30*time.Millisecond)
	_, err := client.CreateAlias(context.Background(), "example.com", CreateAliasRequest{
		LocalPart:    "slow",
		Destinations: []string{"dest@example.com"},
	})
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
}
