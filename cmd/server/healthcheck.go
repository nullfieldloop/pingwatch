package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"gitlab.com/nullfieldloop/pingwatch/internal/config"
)

// runHealthcheck implements `pingwatch healthcheck`, used by the container HEALTHCHECK.
// It probes /healthz on the plain HTTP listener, or on the HTTPS listener when HTTP is
// disabled (LISTEN_ADDR=off), and returns the process exit code.
func runHealthcheck() int {
	l, err := config.LoadListeners()
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck: config:", err)
		return 1
	}
	url, err := healthcheckURL(l)
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck:", err)
		return 1
	}
	client := &http.Client{
		Timeout: 2 * time.Second,
		// The probe only talks to this container's own listener, which commonly uses the
		// auto-generated self-signed certificate.
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // loopback probe
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Get(url)
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck:", err)
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "healthcheck: %s returned %d\n", url, resp.StatusCode)
		return 1
	}
	return 0
}

func healthcheckURL(l config.Listeners) (string, error) {
	scheme, addr := "http", l.ListenAddr
	if addr == "" {
		if !l.TLSEnabled {
			return "", fmt.Errorf("no listener configured (LISTEN_ADDR=off and TLS_ENABLED=false)")
		}
		scheme, addr = "https", l.TLSListenAddr
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return scheme + "://" + net.JoinHostPort(host, port) + "/healthz", nil
}
