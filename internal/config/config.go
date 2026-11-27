package config

import (
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	defaultListenAddr        = ":8080"
	defaultMigaduBaseURL     = "https://api.migadu.com/v1"
	defaultAliasLength       = 10
	minAliasLength           = 6
	maxAliasLength           = 32
	minAPITokenLength        = 16
	placeholderAPIToken      = "change-me-to-a-long-random-bearer-token"
	defaultCORSAllowedOrigin = "*"
	defaultTimeoutSeconds    = 10
	minTimeoutSeconds        = 1
	maxTimeoutSeconds        = 60
)

// Config holds runtime configuration loaded from environment variables.
type Config struct {
	ListenAddr           string
	APIToken             string
	MigaduUser           string
	MigaduToken          string
	MigaduDomain         string
	AllowedDomains       map[string]struct{}
	Destinations         []string
	MigaduBaseURL        string
	AliasLength          int
	UseDescriptionPrefix bool
	CORSAllowedOrigin    string
	RequestTimeout       time.Duration
}

// LoadFromEnv loads configuration from process environment variables.
func LoadFromEnv() (*Config, error) {
	return Load(os.Getenv)
}

// Load loads and validates configuration using the provided environment lookup function.
func Load(getenv func(string) string) (*Config, error) {
	if getenv == nil {
		return nil, errors.New("getenv function is required")
	}

	listenAddr := strings.TrimSpace(getenv("LISTEN_ADDR"))
	if listenAddr == "" {
		listenAddr = defaultListenAddr
	}

	apiToken := strings.TrimSpace(getenv("API_TOKEN"))
	if apiToken == "" {
		return nil, errors.New("API_TOKEN is required")
	}
	if len(apiToken) < minAPITokenLength || apiToken == placeholderAPIToken {
		return nil, fmt.Errorf("API_TOKEN must be at least %d characters and not the example placeholder", minAPITokenLength)
	}

	migaduUser := strings.TrimSpace(getenv("MIGADU_USER"))
	if migaduUser == "" {
		return nil, errors.New("MIGADU_USER is required")
	}

	migaduToken := strings.TrimSpace(getenv("MIGADU_TOKEN"))
	if migaduToken == "" {
		return nil, errors.New("MIGADU_TOKEN is required")
	}

	migaduDomain := strings.ToLower(strings.TrimSpace(getenv("MIGADU_DOMAIN")))
	if migaduDomain == "" {
		return nil, errors.New("MIGADU_DOMAIN is required")
	}
	if !isValidDomain(migaduDomain) {
		return nil, fmt.Errorf("MIGADU_DOMAIN %q is invalid", migaduDomain)
	}

	allowedDomains := map[string]struct{}{
		migaduDomain: {},
	}
	if rawAllowed := strings.TrimSpace(getenv("MIGADU_ALLOWED_DOMAINS")); rawAllowed != "" {
		for _, part := range strings.Split(rawAllowed, ",") {
			domain := strings.ToLower(strings.TrimSpace(part))
			if domain == "" {
				continue
			}
			if !isValidDomain(domain) {
				return nil, fmt.Errorf("MIGADU_ALLOWED_DOMAINS contains invalid domain %q", domain)
			}
			allowedDomains[domain] = struct{}{}
		}
	}

	destinations, err := parseDestinations(getenv("MIGADU_DESTINATIONS"))
	if err != nil {
		return nil, err
	}

	migaduBaseURL := strings.TrimRight(strings.TrimSpace(getenv("MIGADU_BASE_URL")), "/")
	if migaduBaseURL == "" {
		migaduBaseURL = defaultMigaduBaseURL
	}
	if err := validateBaseURL(migaduBaseURL); err != nil {
		return nil, fmt.Errorf("MIGADU_BASE_URL is invalid: %w", err)
	}

	aliasLength := defaultAliasLength
	if rawLen := strings.TrimSpace(getenv("ALIAS_LENGTH")); rawLen != "" {
		parsed, err := strconv.Atoi(rawLen)
		if err != nil {
			return nil, fmt.Errorf("ALIAS_LENGTH must be an integer: %w", err)
		}
		if parsed < minAliasLength || parsed > maxAliasLength {
			return nil, fmt.Errorf("ALIAS_LENGTH must be between %d and %d", minAliasLength, maxAliasLength)
		}
		aliasLength = parsed
	}

	usePrefix := false
	if rawPrefix := strings.TrimSpace(getenv("ALIAS_USE_DESCRIPTION_PREFIX")); rawPrefix != "" {
		parsed, err := strconv.ParseBool(rawPrefix)
		if err != nil {
			return nil, fmt.Errorf("ALIAS_USE_DESCRIPTION_PREFIX must be a boolean: %w", err)
		}
		usePrefix = parsed
	}

	corsOrigin := strings.TrimSpace(getenv("CORS_ALLOWED_ORIGIN"))
	switch {
	case corsOrigin == "":
		corsOrigin = defaultCORSAllowedOrigin
	case strings.EqualFold(corsOrigin, "none"):
		corsOrigin = ""
	case corsOrigin != "*":
		if err := validateCORSOrigin(corsOrigin); err != nil {
			return nil, fmt.Errorf("CORS_ALLOWED_ORIGIN is invalid: %w", err)
		}
	}

	timeoutSecs := defaultTimeoutSeconds
	if rawTimeout := strings.TrimSpace(getenv("MIGADU_TIMEOUT_SECONDS")); rawTimeout != "" {
		parsed, err := strconv.Atoi(rawTimeout)
		if err != nil {
			return nil, fmt.Errorf("MIGADU_TIMEOUT_SECONDS must be an integer: %w", err)
		}
		if parsed < minTimeoutSeconds || parsed > maxTimeoutSeconds {
			return nil, fmt.Errorf("MIGADU_TIMEOUT_SECONDS must be between %d and %d", minTimeoutSeconds, maxTimeoutSeconds)
		}
		timeoutSecs = parsed
	}

	return &Config{
		ListenAddr:           listenAddr,
		APIToken:             apiToken,
		MigaduUser:           migaduUser,
		MigaduToken:          migaduToken,
		MigaduDomain:         migaduDomain,
		AllowedDomains:       allowedDomains,
		Destinations:         destinations,
		MigaduBaseURL:        migaduBaseURL,
		AliasLength:          aliasLength,
		UseDescriptionPrefix: usePrefix,
		CORSAllowedOrigin:    corsOrigin,
		RequestTimeout:       time.Duration(timeoutSecs) * time.Second,
	}, nil
}

func parseDestinations(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("MIGADU_DESTINATIONS is required")
	}

	var dests []string
	seen := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		if strings.ContainsAny(item, " \t\r\n") {
			return nil, fmt.Errorf("MIGADU_DESTINATIONS contains invalid email %q", item)
		}
		addr, err := mail.ParseAddress(item)
		if err != nil || addr.Address != item || !strings.Contains(addr.Address, "@") {
			return nil, fmt.Errorf("MIGADU_DESTINATIONS contains invalid email %q", item)
		}
		normalized := strings.ToLower(addr.Address)
		localPart, domainPart, hasAt := strings.Cut(normalized, "@")
		if !hasAt || localPart == "" || strings.Contains(domainPart, "@") || !isValidDomain(domainPart) {
			return nil, fmt.Errorf("MIGADU_DESTINATIONS contains invalid email %q", item)
		}
		if _, exists := seen[normalized]; exists {
			continue
		}
		seen[normalized] = struct{}{}
		dests = append(dests, normalized)
	}

	if len(dests) == 0 {
		return nil, errors.New("MIGADU_DESTINATIONS must contain at least one email")
	}
	return dests, nil
}

func validateBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(raw, "?#") {
		return errors.New("credentials, query parameters, and fragments are not allowed")
	}
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("host is required")
	}
	host := strings.ToLower(u.Hostname())
	isLoopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback) {
		return errors.New("scheme must be https (http is only allowed for localhost, 127.0.0.1, or ::1)")
	}
	return nil
}

func validateCORSOrigin(origin string) error {
	u, err := url.Parse(origin)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("scheme must be http or https")
	}
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("host is required")
	}
	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return errors.New("origin must not contain userinfo, path, query, or fragment")
	}
	if u.Scheme+"://"+u.Host != origin {
		return errors.New("origin must match scheme://host")
	}
	return nil
}

func isValidDomain(d string) bool {
	if d == "" || len(d) > 253 {
		return false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}
