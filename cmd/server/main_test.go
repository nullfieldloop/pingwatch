package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTPSRedirectHandler(t *testing.T) {
	health := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	h := httpsRedirectHandler(":8443", "", health)

	// /healthz must stay 200 on HTTP for container healthchecks
	recH := httptest.NewRecorder()
	h.ServeHTTP(recH, httptest.NewRequest("GET", "http://127.0.0.1:8080/healthz", nil))
	if recH.Code != http.StatusOK {
		t.Fatalf("expected /healthz 200, got %d", recH.Code)
	}

	// Regular paths redirect 308 -> https://host:8443/path?query
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://ping.lan:8080/hosts?tab=1", nil)
	req.Host = "ping.lan:8080"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusPermanentRedirect {
		t.Fatalf("expected 308 redirect, got %d", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "https://ping.lan:8443/hosts?tab=1" {
		t.Fatalf("unexpected redirect Location: %q", got)
	}

	// Internal :8443 mapped to public port 443 via TLS_PUBLIC_PORT omits explicit port in URL
	hPub443 := httpsRedirectHandler(":8443", "443", health)
	recPub := httptest.NewRecorder()
	reqPub := httptest.NewRequest("GET", "http://ping.lan/hosts", nil)
	reqPub.Host = "ping.lan"
	hPub443.ServeHTTP(recPub, reqPub)
	if got := recPub.Header().Get("Location"); got != "https://ping.lan/hosts" {
		t.Fatalf("unexpected public-443 redirect Location: %q", got)
	}

	// Direct :443 also omits explicit port
	h443 := httpsRedirectHandler(":443", "", health)
	rec443 := httptest.NewRecorder()
	req443 := httptest.NewRequest("GET", "http://ping.lan:80/login", nil)
	req443.Host = "ping.lan:80"
	h443.ServeHTTP(rec443, req443)
	if got := rec443.Header().Get("Location"); got != "https://ping.lan/login" {
		t.Fatalf("unexpected 443 redirect Location: %q", got)
	}
}
