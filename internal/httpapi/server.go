package httpapi

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"migadu-alias/internal/alias"
	"migadu-alias/internal/config"
	"migadu-alias/internal/migadu"
)

const (
	maxBodyBytes              = 16 << 10 // 16 KB
	maxDescriptionLen         = 512
	maxConflictRetries        = 3
	statusClientClosedRequest = 499
)

// AliasGenerator generates alias local-parts.
type AliasGenerator interface {
	Generate(format, description string) (string, error)
}

// AliasCreator creates aliases in the upstream Migadu service.
type AliasCreator interface {
	CreateAlias(ctx context.Context, domain string, req migadu.CreateAliasRequest) (*migadu.Alias, error)
}

type server struct {
	cfg     *config.Config
	gen     AliasGenerator
	creator AliasCreator
	logger  *slog.Logger
}

type createAliasRequest struct {
	Domain      string `json:"domain"`
	Format      string `json:"format"`
	Description string `json:"description"`
	LocalPart   string `json:"local_part"`
}

type aliasResponse struct {
	Data aliasData `json:"data"`
}

type aliasData struct {
	ID              string `json:"id"`
	Email           string `json:"email"`
	LocalPart       string `json:"local_part"`
	Domain          string `json:"domain"`
	Description     string `json:"description"`
	Active          bool   `json:"active"`
	EmailsForwarded int    `json:"emails_forwarded"`
	EmailsBlocked   int    `json:"emails_blocked"`
	EmailsReplied   int    `json:"emails_replied"`
	EmailsSent      int    `json:"emails_sent"`
	CreatedAt       string `json:"created_at"`
	UpdatedAt       string `json:"updated_at"`
}

type errorResponse struct {
	Error string `json:"error"`
}

// NewServer constructs an HTTP handler implementing the Addy.io-compatible alias API.
func NewServer(cfg *config.Config, gen AliasGenerator, creator AliasCreator, logger *slog.Logger) http.Handler {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}

	s := &server{
		cfg:     cfg,
		gen:     gen,
		creator: creator,
		logger:  logger,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("OPTIONS /api/v1/aliases", s.handleAliasesOptions)
	mux.HandleFunc("POST /api/v1/aliases", s.handleCreateAlias)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.setCORSOrigin(w)
		if r.URL != nil {
			if cleaned := normalizePath(r.URL.Path); cleaned != r.URL.Path {
				r2 := r.Clone(r.Context())
				r2.URL.Path = cleaned
				r2.URL.RawPath = ""
				r = r2
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func normalizePath(p string) string {
	if p == "" {
		return p
	}
	if strings.Contains(p, "//") {
		var b strings.Builder
		b.Grow(len(p))
		prevSlash := false
		for i := 0; i < len(p); i++ {
			if p[i] == '/' {
				if prevSlash {
					continue
				}
				prevSlash = true
			} else {
				prevSlash = false
			}
			b.WriteByte(p[i])
		}
		p = b.String()
	}
	if len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimRight(p, "/")
		if p == "" {
			return "/"
		}
	}
	return p
}

func (s *server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *server) handleAliasesOptions(w http.ResponseWriter, _ *http.Request) {
	s.setCORSOrigin(w)
	w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, X-Requested-With")
	w.Header().Set("Access-Control-Max-Age", "86400")
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handleCreateAlias(w http.ResponseWriter, r *http.Request) {
	s.setCORSOrigin(w)

	if s.cfg == nil || s.gen == nil || s.creator == nil {
		s.logger.Error("server misconfigured: missing required dependencies")
		s.writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	if !s.authorize(r.Header.Get("Authorization")) {
		s.logger.Warn("unauthorized request", "remote_addr", r.RemoteAddr, "method", r.Method, "path", r.URL.Path)
		s.writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	req, status, errMsg := s.decodeCreateRequest(w, r)
	if errMsg != "" {
		s.writeError(w, status, errMsg)
		return
	}

	domain := strings.ToLower(strings.TrimSpace(req.Domain))
	if domain == "" {
		domain = strings.ToLower(strings.TrimSpace(s.cfg.MigaduDomain))
	}
	if _, allowed := s.cfg.AllowedDomains[domain]; domain == "" || !allowed {
		s.logger.Warn("forbidden alias domain", "remote_addr", r.RemoteAddr, "domain", domain)
		s.writeError(w, http.StatusForbidden, "domain is not allowed")
		return
	}

	localPart, created, status, errMsg := s.createWithPolicy(r.Context(), domain, req)
	if errMsg != "" {
		s.writeError(w, status, errMsg)
		return
	}

	id, err := alias.NewUUIDv4()
	if err != nil {
		s.logger.Error("failed to generate response id", "error", s.redactError(err))
		s.writeError(w, http.StatusInternalServerError, "failed to generate alias id")
		return
	}

	finalLocal, finalDomain, finalEmail := resolveAliasFields(localPart, domain, created)
	now := time.Now().UTC().Format(time.RFC3339)

	s.logger.Info("alias created", "domain", finalDomain, "local_part", finalLocal)
	s.writeJSON(w, http.StatusCreated, aliasResponse{
		Data: aliasData{
			ID:              id,
			Email:           finalEmail,
			LocalPart:       finalLocal,
			Domain:          finalDomain,
			Description:     req.Description,
			Active:          true,
			EmailsForwarded: 0,
			EmailsBlocked:   0,
			EmailsReplied:   0,
			EmailsSent:      0,
			CreatedAt:       now,
			UpdatedAt:       now,
		},
	})
}

func (s *server) setCORSOrigin(w http.ResponseWriter) {
	if s.cfg != nil && s.cfg.CORSAllowedOrigin != "" {
		w.Header().Set("Access-Control-Allow-Origin", s.cfg.CORSAllowedOrigin)
		if s.cfg.CORSAllowedOrigin != "*" {
			w.Header().Set("Vary", "Origin")
		}
	}
}

func (s *server) authorize(authHeader string) bool {
	if s.cfg == nil || s.cfg.APIToken == "" {
		return false
	}
	scheme, token, ok := strings.Cut(strings.TrimSpace(authHeader), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return false
	}
	gotHash := sha256.Sum256([]byte(token))
	wantHash := sha256.Sum256([]byte(s.cfg.APIToken))
	return subtle.ConstantTimeCompare(gotHash[:], wantHash[:]) == 1
}

func (s *server) decodeCreateRequest(w http.ResponseWriter, r *http.Request) (createAliasRequest, int, string) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)

	var req createAliasRequest
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&req); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return req, http.StatusRequestEntityTooLarge, "request body too large"
		}
		return req, http.StatusBadRequest, "invalid JSON body"
	}

	if err := dec.Decode(&struct{}{}); err != io.EOF {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return req, http.StatusRequestEntityTooLarge, "request body too large"
		}
		return req, http.StatusBadRequest, "invalid JSON body"
	}

	if len(req.Description) > maxDescriptionLen {
		return req, http.StatusBadRequest, "description exceeds maximum length"
	}

	if strings.EqualFold(strings.TrimSpace(req.Format), "custom") && strings.TrimSpace(req.LocalPart) == "" {
		return req, http.StatusBadRequest, "local_part is required when format is custom"
	}

	return req, 0, ""
}

func (s *server) createWithPolicy(ctx context.Context, domain string, req createAliasRequest) (string, *migadu.Alias, int, string) {
	if strings.EqualFold(strings.TrimSpace(req.Format), "custom") && strings.TrimSpace(req.LocalPart) == "" {
		return "", nil, http.StatusBadRequest, "local_part is required when format is custom"
	}

	if req.LocalPart != "" {
		localPart, err := alias.SanitizeLocalPart(req.LocalPart)
		if err != nil {
			return "", nil, http.StatusBadRequest, err.Error()
		}
		created, err := s.creator.CreateAlias(ctx, domain, migadu.CreateAliasRequest{
			LocalPart:    localPart,
			Destinations: s.cfg.Destinations,
			IsInternal:   false,
		})
		if err != nil {
			status, msg := s.classifyCreateError(ctx, domain, err)
			return "", nil, status, msg
		}
		return localPart, created, 0, ""
	}

	for attempt := 0; attempt <= maxConflictRetries; attempt++ {
		localPart, err := s.gen.Generate(req.Format, req.Description)
		if err != nil {
			s.logger.Error("failed to generate alias local part", "error", s.redactError(err))
			return "", nil, http.StatusInternalServerError, "failed to generate alias"
		}

		created, err := s.creator.CreateAlias(ctx, domain, migadu.CreateAliasRequest{
			LocalPart:    localPart,
			Destinations: s.cfg.Destinations,
			IsInternal:   false,
		})
		if err == nil {
			return localPart, created, 0, ""
		}
		if errors.Is(err, migadu.ErrAliasConflict) && attempt < maxConflictRetries && ctx.Err() == nil {
			continue
		}
		status, msg := s.classifyCreateError(ctx, domain, err)
		return "", nil, status, msg
	}

	return "", nil, http.StatusConflict, "alias already exists"
}

func (s *server) classifyCreateError(ctx context.Context, domain string, err error) (int, string) {
	var netErr net.Error
	switch {
	case errors.Is(err, context.Canceled) || (ctx != nil && errors.Is(ctx.Err(), context.Canceled)):
		s.logger.Info("client canceled request", "domain", domain)
		return statusClientClosedRequest, "request canceled"
	case errors.Is(err, migadu.ErrAliasConflict):
		s.logger.Warn("alias conflict", "domain", domain)
		return http.StatusConflict, "alias already exists"
	case errors.Is(err, migadu.ErrUpstreamAuth):
		s.logger.Error("upstream migadu authentication failed", "domain", domain)
		return http.StatusBadGateway, "upstream authentication failed"
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		s.logger.Error("upstream migadu request timed out", "domain", domain)
		return http.StatusGatewayTimeout, "upstream request timed out"
	default:
		s.logger.Error("upstream migadu request failed", "domain", domain, "error", s.redactError(err))
		return http.StatusBadGateway, "failed to create alias"
	}
}

func (s *server) redactError(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if s.cfg != nil {
		if s.cfg.MigaduUser != "" || s.cfg.MigaduToken != "" {
			basic := base64.StdEncoding.EncodeToString([]byte(s.cfg.MigaduUser + ":" + s.cfg.MigaduToken))
			msg = strings.ReplaceAll(msg, basic, "[REDACTED]")
		}
		if s.cfg.APIToken != "" {
			msg = strings.ReplaceAll(msg, s.cfg.APIToken, "[REDACTED]")
		}
		if s.cfg.MigaduToken != "" {
			msg = strings.ReplaceAll(msg, s.cfg.MigaduToken, "[REDACTED]")
		}
		if s.cfg.MigaduUser != "" {
			msg = strings.ReplaceAll(msg, s.cfg.MigaduUser, "[REDACTED]")
		}
	}
	return msg
}

func (s *server) writeError(w http.ResponseWriter, status int, msg string) {
	s.writeJSON(w, status, errorResponse{Error: msg})
}

func (s *server) writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		s.logger.Error("failed to encode json response", "error", s.redactError(err))
	}
}

func resolveAliasFields(localPart, domain string, created *migadu.Alias) (string, string, string) {
	finalLocal := localPart
	finalDomain := domain
	if created != nil {
		if created.LocalPart != "" {
			finalLocal = created.LocalPart
		}
		if created.DomainName != "" {
			finalDomain = created.DomainName
		}
	}
	finalEmail := finalLocal + "@" + finalDomain
	if created != nil && created.Address != "" {
		finalEmail = created.Address
	}
	return finalLocal, finalDomain, finalEmail
}
