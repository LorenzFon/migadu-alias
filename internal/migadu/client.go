package migadu

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var (
	// ErrAliasConflict indicates the requested alias local-part already exists on the domain.
	ErrAliasConflict = errors.New("alias already exists")
	// ErrUpstreamAuth indicates Migadu rejected the configured credentials.
	ErrUpstreamAuth = errors.New("migadu authentication failed")
)

const (
	defaultBaseURL      = "https://api.migadu.com/v1"
	defaultTimeout      = 10 * time.Second
	maxResponseBodySize = 1 << 20 // 1 MiB
	maxErrorDetailLen   = 256
)

// CreateAliasRequest represents the payload sent to Migadu's create alias endpoint.
type CreateAliasRequest struct {
	LocalPart    string   `json:"local_part"`
	Destinations []string `json:"destinations"`
	IsInternal   bool     `json:"is_internal"`
}

// Alias represents an email alias returned by Migadu's API.
type Alias struct {
	LocalPart    string   `json:"local_part"`
	DomainName   string   `json:"domain_name"`
	Address      string   `json:"address"`
	Destinations []string `json:"destinations"`
	IsInternal   bool     `json:"is_internal"`
}

// Client communicates with the Migadu REST API.
type Client struct {
	baseURL    string
	user       string
	token      string
	httpClient *http.Client
}

// NewClient constructs a Migadu API client with Basic Auth credentials and timeout.
func NewClient(baseURL, user, token string, timeout time.Duration) *Client {
	trimmedBase := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmedBase == "" {
		trimmedBase = defaultBaseURL
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	var transport *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt != nil {
		transport = dt.Clone()
	} else {
		transport = &http.Transport{}
	}
	transport.MaxIdleConns = 20
	transport.MaxIdleConnsPerHost = 10
	transport.IdleConnTimeout = 90 * time.Second

	return &Client{
		baseURL: trimmedBase,
		user:    user,
		token:   token,
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// CreateAlias creates an email alias under the given domain via POST /domains/{domain}/aliases.
func (c *Client) CreateAlias(ctx context.Context, domain string, req CreateAliasRequest) (*Alias, error) {
	if c == nil {
		return nil, errors.New("migadu client is nil")
	}
	cleanDomain := strings.ToLower(strings.TrimSpace(domain))
	if cleanDomain == "" || cleanDomain == "." || cleanDomain == ".." || strings.ContainsAny(cleanDomain, "/\\?#%") {
		return nil, errors.New("invalid domain")
	}
	if strings.TrimSpace(req.LocalPart) == "" {
		return nil, errors.New("local_part is required")
	}

	destinations := req.Destinations
	if destinations == nil {
		destinations = []string{}
	}

	payload := CreateAliasRequest{
		LocalPart:    req.LocalPart,
		Destinations: destinations,
		IsInternal:   req.IsInternal,
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal create alias request: %w", err)
	}

	endpoint := fmt.Sprintf("%s/domains/%s/aliases", c.baseURL, url.PathEscape(cleanDomain))
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("build migadu request: %w", err)
	}
	httpReq.SetBasicAuth(c.user, c.token)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("migadu request failed: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
	}()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodySize+1))
	if err != nil {
		return nil, fmt.Errorf("read migadu response (status %d): %w", resp.StatusCode, err)
	}
	if len(respBody) > maxResponseBodySize {
		return nil, fmt.Errorf("migadu response exceeds maximum size of %d bytes (status %d)", maxResponseBodySize, resp.StatusCode)
	}

	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, ErrUpstreamAuth
	case http.StatusConflict:
		return nil, ErrAliasConflict
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		if isConflictMessage(respBody) {
			return nil, ErrAliasConflict
		}
		return nil, fmt.Errorf("migadu API error (status %d): %s", resp.StatusCode, c.sanitizeErrorDetail(respBody))
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("migadu API error (status %d): %s", resp.StatusCode, c.sanitizeErrorDetail(respBody))
	}

	var alias Alias
	if len(bytes.TrimSpace(respBody)) > 0 {
		if err := json.Unmarshal(respBody, &alias); err != nil {
			return nil, fmt.Errorf("decode migadu alias response: %w", err)
		}
	}
	if alias.LocalPart == "" {
		alias.LocalPart = req.LocalPart
	}
	if alias.DomainName == "" {
		alias.DomainName = cleanDomain
	}
	if alias.Address == "" {
		alias.Address = alias.LocalPart + "@" + alias.DomainName
	}
	if alias.Destinations == nil {
		alias.Destinations = append([]string(nil), destinations...)
	}

	return &alias, nil
}

func isConflictMessage(body []byte) bool {
	msg := strings.ToLower(extractErrorText(body))
	if msg == "" {
		return false
	}
	for _, needle := range []string{
		"already exists",
		"alias exists",
		"already taken",
		"has already been taken",
		"is taken",
		"conflict",
		"duplicate",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

func extractErrorText(body []byte) string {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return ""
	}
	var obj struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &obj) == nil {
		switch {
		case obj.Error != "" && obj.Message != "":
			return obj.Error + ": " + obj.Message
		case obj.Error != "":
			return obj.Error
		case obj.Message != "":
			return obj.Message
		}
	}
	return trimmed
}

func (c *Client) sanitizeErrorDetail(body []byte) string {
	detail := extractErrorText(body)
	if detail == "" {
		return "empty response"
	}
	if c.user != "" || c.token != "" {
		b64 := base64.StdEncoding.EncodeToString([]byte(c.user + ":" + c.token))
		if b64 != "" {
			detail = strings.ReplaceAll(detail, b64, "[REDACTED]")
		}
	}
	if c.token != "" {
		detail = strings.ReplaceAll(detail, c.token, "[REDACTED]")
	}
	if c.user != "" {
		detail = strings.ReplaceAll(detail, c.user, "[REDACTED]")
	}
	detail = strings.Join(strings.Fields(detail), " ")
	if len(detail) > maxErrorDetailLen {
		detail = detail[:maxErrorDetailLen] + "..."
	}
	return detail
}
