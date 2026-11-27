package alias

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
)

const (
	defaultLength      = 10
	prefixRandomLength = 6
	maxPrefixSlugLen   = 20
	maxLocalPartLen    = 64
	charset            = "abcdefghijklmnopqrstuvwxyz0123456789"
)

// RandomGenerator generates email local-parts with optional description prefixes.
type RandomGenerator struct {
	Length               int
	UseDescriptionPrefix bool
}

// Generate creates a new local-part based on format ("uuid" or random characters)
// and an optional description used as a prefix when UseDescriptionPrefix is true.
func (g *RandomGenerator) Generate(format, description string) (string, error) {
	if strings.EqualFold(strings.TrimSpace(format), "uuid") {
		return NewUUIDv4()
	}

	length := defaultLength
	if g != nil && g.Length > 0 {
		length = g.Length
	}
	if length > maxLocalPartLen {
		return "", fmt.Errorf("alias length %d exceeds maximum %d", length, maxLocalPartLen)
	}

	if g != nil && g.UseDescriptionPrefix {
		if slug := extractSlug(description); slug != "" {
			suffix, err := randomString(prefixRandomLength)
			if err != nil {
				return "", err
			}
			return slug + "-" + suffix, nil
		}
	}

	return randomString(length)
}

// SanitizeLocalPart validates and normalizes an explicit email local-part.
// Allowed characters are lowercase [a-z0-9._-], length 1..64, no leading/trailing
// '.' or '-', and no consecutive '..'.
func SanitizeLocalPart(s string) (string, error) {
	normalized := strings.ToLower(strings.TrimSpace(s))
	if len(normalized) == 0 || len(normalized) > maxLocalPartLen {
		return "", fmt.Errorf("local_part length must be between 1 and %d", maxLocalPartLen)
	}
	if normalized[0] == '.' || normalized[0] == '-' || normalized[len(normalized)-1] == '.' || normalized[len(normalized)-1] == '-' {
		return "", errors.New("local_part cannot start or end with '.' or '-'")
	}
	if strings.Contains(normalized, "..") {
		return "", errors.New("local_part cannot contain '..'")
	}
	for i := 0; i < len(normalized); i++ {
		c := normalized[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return "", fmt.Errorf("local_part contains invalid character %q", c)
		}
	}
	return normalized, nil
}

// NewUUIDv4 generates a random RFC 4122 version 4 UUID string using crypto/rand.
func NewUUIDv4() (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", fmt.Errorf("generate uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func randomString(n int) (string, error) {
	if n <= 0 {
		return "", errors.New("random string length must be positive")
	}
	const maxUnbiased = 256 - (256 % len(charset))
	out := make([]byte, n)
	buf := make([]byte, n*2)
	pos := 0
	for pos < n {
		if _, err := io.ReadFull(rand.Reader, buf); err != nil {
			return "", fmt.Errorf("read random bytes: %w", err)
		}
		for _, b := range buf {
			if int(b) >= maxUnbiased {
				continue
			}
			out[pos] = charset[int(b)%len(charset)]
			pos++
			if pos == n {
				break
			}
		}
	}
	return string(out), nil
}

func extractSlug(description string) string {
	desc := strings.TrimSpace(strings.TrimRight(strings.TrimSpace(description), ".!"))
	if desc == "" {
		return ""
	}

	if bwSite, ok := extractBitwardenWebsite(desc); ok {
		if bwSite == "" {
			return ""
		}
		if host := extractHost(bwSite); host != "" {
			return sanitizeSlug(stripCommonDomainLabels(host))
		}
		return sanitizeSlug(bwSite)
	}

	if host := extractHost(desc); host != "" {
		return sanitizeSlug(stripCommonDomainLabels(host))
	}

	if strings.Contains(strings.ToLower(desc), "bitwarden") {
		return ""
	}

	return sanitizeSlug(desc)
}

func extractBitwardenWebsite(desc string) (string, bool) {
	const prefix = "website:"
	if len(desc) < len(prefix) || !strings.EqualFold(desc[:len(prefix)], prefix) {
		return "", false
	}
	rest := strings.TrimSpace(desc[len(prefix):])
	if idx := strings.Index(rest, ". "); idx != -1 {
		rest = strings.TrimSpace(rest[:idx])
	}
	rest = strings.TrimSpace(strings.TrimRight(rest, ".!"))
	return rest, true
}

func extractHost(raw string) string {
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if !strings.ContainsAny(raw, " \t\r\n") && (strings.Contains(raw, ".") || strings.Contains(raw, "/")) {
		if u, err := url.Parse("https://" + raw); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	return ""
}

func stripCommonDomainLabels(host string) string {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	h = strings.TrimPrefix(h, "www.")
	parts := strings.Split(h, ".")
	if len(parts) >= 3 {
		last := parts[len(parts)-1]
		secondLast := parts[len(parts)-2]
		if len(last) == 2 && (secondLast == "co" || secondLast == "com" || secondLast == "org" || secondLast == "net") {
			parts = parts[:len(parts)-2]
			return strings.Join(parts, "-")
		}
	}
	if len(parts) >= 2 {
		parts = parts[:len(parts)-1]
	}
	return strings.Join(parts, "-")
}

func sanitizeSlug(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	b.Grow(len(s))
	lastHyphen := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			lastHyphen = false
		} else if !lastHyphen && b.Len() > 0 {
			b.WriteByte('-')
			lastHyphen = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if len(slug) > maxPrefixSlugLen {
		slug = strings.TrimRight(slug[:maxPrefixSlugLen], "-")
	}
	return slug
}
