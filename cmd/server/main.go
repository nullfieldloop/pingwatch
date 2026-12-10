package main

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	webembed "gitlab.com/nullfieldloop/pingwatch"
	"gitlab.com/nullfieldloop/pingwatch/internal/api"
	"gitlab.com/nullfieldloop/pingwatch/internal/audit"
	"gitlab.com/nullfieldloop/pingwatch/internal/auth"
	"gitlab.com/nullfieldloop/pingwatch/internal/config"
	"gitlab.com/nullfieldloop/pingwatch/internal/crypto"
	"gitlab.com/nullfieldloop/pingwatch/internal/db"
	"gitlab.com/nullfieldloop/pingwatch/internal/pinger"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(runHealthcheck())
	}

	var handler slog.Handler
	if strings.EqualFold(os.Getenv("LOG_FORMAT"), "text") {
		handler = slog.NewTextHandler(os.Stdout, nil)
	} else {
		handler = slog.NewJSONHandler(os.Stdout, nil)
	}
	slog.SetDefault(slog.New(handler))

	cfg, err := config.Load()
	if err != nil {
		slog.Error("config load failed", "err", err)
		os.Exit(1)
	}
	if cfg.ListenAddr == "" && !cfg.TLSEnabled {
		slog.Error("invalid config: LISTEN_ADDR is disabled and TLS_ENABLED is false")
		os.Exit(1)
	}

	box := crypto.NewBox(cfg.AppSecretKey)
	database, err := db.Open(cfg.DataDir)
	if err != nil {
		slog.Error("db open failed", "err", err)
		os.Exit(1)
	}
	defer database.Close()

	if err := database.MigrateAndSeed(cfg, box); err != nil {
		slog.Error("db migrate failed", "err", err)
		os.Exit(1)
	}

	auditor := audit.NewLogger(database)
	authSvc := auth.NewService(database, box)
	authSvc.PurgeExpiredSessions()
	if days := database.GetGuardrails().AuditRetentionDays; days > 0 {
		if n, err := auditor.PurgeOlderThan(days); err == nil && n > 0 {
			slog.Info("purged expired audit logs", "deleted", n, "retention_days", days)
		}
	}

	engine := pinger.NewEngine()
	defer engine.Close()

	sessions := pinger.NewManager(engine, database, auditor)
	defer sessions.CloseAll()

	spaFS, err := webembed.DistFS()
	if err != nil {
		slog.Error("embedded spa error", "err", err)
		os.Exit(1)
	}

	srv := api.NewServer(cfg, database, box, auditor, authSvc, engine, sessions, spaFS)
	router := srv.Router()

	purgeCtx, purgeCancel := context.WithCancel(context.Background())
	defer purgeCancel()
	go func() {
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-purgeCtx.Done():
				return
			case <-ticker.C:
				authSvc.PurgeExpiredSessions()
				srv.SweepLoginLimiter()
				if days := database.GetGuardrails().AuditRetentionDays; days > 0 {
					_, _ = auditor.PurgeOlderThan(days)
				}
			}
		}
	}()

	var servers []*http.Server
	var certReloader *config.CertReloader

	if cfg.TLSEnabled {
		certFile, keyFile, selfSigned, err := config.EnsureTLSCert(cfg)
		if err != nil {
			slog.Error("tls setup failed", "err", err)
			os.Exit(1)
		}
		reloader, err := config.NewCertReloader(certFile, keyFile)
		if err != nil {
			slog.Error("tls certificate load failed", "err", err)
			os.Exit(1)
		}
		certReloader = reloader
		certReloader.Watch(purgeCtx, 30*time.Second)

		httpsSrv := &http.Server{
			Addr:              cfg.TLSListenAddr,
			Handler:           router,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
			TLSConfig: &tls.Config{
				MinVersion:     tls.VersionTLS12,
				NextProtos:     []string{"h2", "http/1.1"},
				GetCertificate: certReloader.GetCertificate,
			},
		}
		servers = append(servers, httpsSrv)
		go func() {
			slog.Info("PingWatch HTTPS listening", "addr", cfg.TLSListenAddr, "self_signed", selfSigned, "cert", certFile, "icmp_mode", engine.ICMPMode(), "data_dir", cfg.DataDir)
			if err := httpsSrv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
				slog.Error("https listen failed", "err", err)
				os.Exit(1)
			}
		}()
	}

	if cfg.ListenAddr != "" {
		httpHandler := router
		if cfg.TLSEnabled && cfg.TLSRedirectHTTP {
			httpHandler = httpsRedirectHandler(cfg.TLSListenAddr, cfg.TLSPublicPort, router)
		}
		httpSrv := &http.Server{
			Addr:              cfg.ListenAddr,
			Handler:           httpHandler,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		servers = append(servers, httpSrv)
		go func() {
			slog.Info("PingWatch HTTP listening", "addr", cfg.ListenAddr, "redirect_to_https", cfg.TLSEnabled && cfg.TLSRedirectHTTP, "icmp_mode", engine.ICMPMode(), "data_dir", cfg.DataDir)
			if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				slog.Error("http listen failed", "err", err)
				os.Exit(1)
			}
		}()
	}

	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)
	go func() {
		for {
			select {
			case <-purgeCtx.Done():
				return
			case <-hupCh:
				if certReloader != nil {
					if _, err := certReloader.Reload(); err != nil {
						slog.Error("SIGHUP tls reload failed; keeping active certificate", "err", err)
					} else {
						slog.Info("tls certificate reloaded via SIGHUP")
					}
				}
			}
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	signal.Stop(hupCh)
	slog.Info("shutting down PingWatch")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(ctx)
	}
}

// httpsRedirectHandler redirects plain HTTP requests to HTTPS while still serving /healthz
// directly so Docker HEALTHCHECK and local probes continue to succeed.
func httpsRedirectHandler(tlsListenAddr, publicPort string, healthFallback http.Handler) http.Handler {
	tlsPort := strings.TrimSpace(publicPort)
	if tlsPort == "" {
		_, tlsPort, _ = net.SplitHostPort(tlsListenAddr)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			healthFallback.ServeHTTP(w, r)
			return
		}
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		targetHost := host
		if tlsPort != "" && tlsPort != "443" {
			targetHost = net.JoinHostPort(host, tlsPort)
		}
		target := "https://" + targetHost + r.URL.RequestURI()
		http.Redirect(w, r, target, http.StatusPermanentRedirect)
	})
}
