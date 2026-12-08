package api

import (
	"io/fs"
	"net/http"
	"path"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"gitlab.com/nullfieldloop/pingwatch/internal/audit"
	"gitlab.com/nullfieldloop/pingwatch/internal/auth"
	"gitlab.com/nullfieldloop/pingwatch/internal/config"
	"gitlab.com/nullfieldloop/pingwatch/internal/crypto"
	"gitlab.com/nullfieldloop/pingwatch/internal/db"
	"gitlab.com/nullfieldloop/pingwatch/internal/pinger"
)

type Server struct {
	cfg          *config.Config
	db           *db.DB
	box          *crypto.Box
	auditor      *audit.Logger
	authSvc      *auth.Service
	engine       *pinger.Engine
	sessions     *pinger.Manager
	spaFS        fs.FS
	loginLimiter *loginRateLimiter
}

func NewServer(cfg *config.Config, database *db.DB, box *crypto.Box, auditor *audit.Logger, authSvc *auth.Service, engine *pinger.Engine, sessions *pinger.Manager, spaFS fs.FS) *Server {
	return &Server{
		cfg:          cfg,
		db:           database,
		box:          box,
		auditor:      auditor,
		authSvc:      authSvc,
		engine:       engine,
		sessions:     sessions,
		spaFS:        spaFS,
		loginLimiter: newLoginRateLimiter(),
	}
}

func (s *Server) isHTTPS(r *http.Request) bool {
	return r.TLS != nil || (s.cfg.TrustProxyHeaders && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"))
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'")
		if s.isHTTPS(r) {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) Router() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(s.securityHeaders)
	r.Use(auth.CSRFCheck)

	healthHandler := func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
	r.Get("/healthz", healthHandler)
	r.Head("/healthz", healthHandler)

	r.Post("/api/auth/login", s.handleLogin)

	r.Group(func(pr chi.Router) {
		pr.Use(auth.RequireAuth(s.authSvc))
		pr.Post("/api/auth/logout", s.handleLogout)
		pr.Get("/api/auth/me", s.handleMe)
		pr.Post("/api/auth/change-password", s.handleChangePassword)

		pr.Group(func(ar chi.Router) {
			ar.Use(auth.RequirePasswordChanged)
			ar.Get("/api/ws/session", s.handleWSSession)

			ar.Get("/api/presets", s.handleListPresets)
			ar.Post("/api/presets", s.handleCreatePreset)
			ar.Put("/api/presets/{id}", s.handleUpdatePreset)
			ar.Delete("/api/presets/{id}", s.handleDeletePreset)

			ar.Route("/api/admin", func(adm chi.Router) {
				adm.Use(auth.RequireAdmin)
				adm.Get("/users", s.handleListUsers)
				adm.Post("/users", s.handleCreateUser)
				adm.Patch("/users/{id}", s.handleUpdateUser)
				adm.Delete("/users/{id}", s.handleDeleteUser)
				adm.Get("/settings", s.handleGetSettings)
				adm.Put("/settings", s.handleUpdateSettings)
				adm.Post("/ldap/test", s.handleTestLDAP)
				adm.Get("/audit", s.handleAuditLogs)
				adm.Get("/audit/export", s.handleAuditExport)
				adm.Get("/sessions", s.handleListSessions)
				adm.Delete("/sessions/{id}", s.handleRevokeSession)
				adm.Get("/metrics", s.handleMetrics)
			})
		})
	})

	// Serve embedded React SPA
	if s.spaFS != nil {
		fileServer := http.FileServer(http.FS(s.spaFS))
		r.NotFound(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeError(w, http.StatusNotFound, "not found")
				return
			}
			clean := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
			if clean == "" || clean == "." {
				clean = "index.html"
			}
			if _, err := fs.Stat(s.spaFS, clean); err == nil {
				fileServer.ServeHTTP(w, r)
				return
			}
			// SPA fallback to index.html
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/"
			fileServer.ServeHTTP(w, r2)
		})
	}

	return r
}
