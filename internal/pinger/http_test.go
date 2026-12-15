package pinger

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func parseTestServerAddr(t *testing.T, rawURL string) (string, int) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}
	return u.Hostname(), port
}

func TestProbeHTTP_StatusCodes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		case "/redirect":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/notfound":
			w.WriteHeader(http.StatusNotFound)
		case "/error":
			w.WriteHeader(http.StatusInternalServerError)
		case "/slow":
			time.Sleep(400 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	ip, port := parseTestServerAddr(t, srv.URL)

	t.Run("200 OK succeeds", func(t *testing.T) {
		res := probeHTTP(context.Background(), srv.URL+"/ok", ip, port, 2*time.Second, false)
		if !res.Succeeded || res.Status != "HTTP 200 OK" || res.PingMs == nil {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("302 redirect succeeds without following", func(t *testing.T) {
		res := probeHTTP(context.Background(), srv.URL+"/redirect", ip, port, 2*time.Second, false)
		if !res.Succeeded || res.Status != "HTTP 302 Found" {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("404 Not Found fails", func(t *testing.T) {
		res := probeHTTP(context.Background(), srv.URL+"/notfound", ip, port, 2*time.Second, false)
		if res.Succeeded || res.Status != "HTTP 404 Not Found" {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("500 Internal Server Error fails", func(t *testing.T) {
		res := probeHTTP(context.Background(), srv.URL+"/error", ip, port, 2*time.Second, false)
		if res.Succeeded || res.Status != "HTTP 500 Internal Server Error" {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("timeout fails cleanly", func(t *testing.T) {
		res := probeHTTP(context.Background(), srv.URL+"/slow", ip, port, 100*time.Millisecond, false)
		if res.Succeeded || res.Status != "Timed out" {
			t.Fatalf("expected Timed out, got: %+v", res)
		}
	})
}

func TestProbeHTTPS_TLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ip, port := parseTestServerAddr(t, srv.URL)

	t.Run("self-signed cert fails when skipTLSVerify is false", func(t *testing.T) {
		res := probeHTTP(context.Background(), srv.URL, ip, port, 2*time.Second, false)
		if res.Succeeded || res.Status != "TLS error" {
			t.Fatalf("expected TLS error, got: %+v", res)
		}
	})

	t.Run("self-signed cert succeeds when skipTLSVerify is true", func(t *testing.T) {
		res := probeHTTP(context.Background(), srv.URL, ip, port, 2*time.Second, true)
		if !res.Succeeded || res.Status != "HTTP 200 OK" {
			t.Fatalf("expected HTTP 200 OK, got: %+v", res)
		}
	})
}

func TestEngineProbeWithURL_PolicyAndHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ip, port := parseTestServerAddr(t, srv.URL)
	eng := NewEngine()
	defer eng.Close()

	opts := DefaultPingOptions()
	res := eng.ProbeWithURL(context.Background(), ip, "http", port, srv.URL, opts)
	if !res.Succeeded || !strings.HasPrefix(res.Status, "HTTP 200") {
		t.Fatalf("expected HTTP 200 success, got: %+v", res)
	}

	blocked := eng.ProbeWithURL(context.Background(), ip, "http", port, srv.URL, opts, IPPolicy{
		BlockedCIDRs: []string{"127.0.0.0/8"},
	})
	if blocked.Succeeded || blocked.Status != "Blocked by policy" {
		t.Fatalf("expected Blocked by policy, got: %+v", blocked)
	}
}

func TestEngineProbeWithURL_SkipTLSVerifyOption(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ip, port := parseTestServerAddr(t, srv.URL)
	eng := NewEngine()
	defer eng.Close()

	opts := DefaultPingOptions()
	if res := eng.ProbeWithURL(context.Background(), ip, "https", port, srv.URL, opts); res.Succeeded || res.Status != "TLS error" {
		t.Fatalf("expected TLS error with verification on (default), got: %+v", res)
	}

	opts.HTTPSkipTLSVerify = true
	if res := eng.ProbeWithURL(context.Background(), ip, "https", port, srv.URL, opts); !res.Succeeded || res.Status != "HTTP 200 OK" {
		t.Fatalf("expected HTTP 200 OK with http_skip_tls_verify, got: %+v", res)
	}
}
