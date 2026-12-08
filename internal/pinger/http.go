package pinger

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func probeHTTP(ctx context.Context, targetURL, resolvedIP string, port int, timeout time.Duration, skipTLSVerify bool) ProbeResult {
	addr := net.JoinHostPort(resolvedIP, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: timeout}

	var replyIP string
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			conn, err := dialer.DialContext(dctx, "tcp", addr)
			if err == nil {
				if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok && ta.IP != nil {
					replyIP = ta.IP.String()
				}
			}
			return conn, err
		},
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: skipTLSVerify,
			MinVersion:         tls.VersionTLS12,
		},
		TLSHandshakeTimeout: timeout,
		DisableKeepAlives:   true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return ProbeResult{
			ResolvedIP: resolvedIP,
			Status:     "Invalid URL",
			Succeeded:  false,
		}
	}
	req.Header.Set("User-Agent", "PingWatch/1.0")

	start := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		return ProbeResult{
			ResolvedIP: resolvedIP,
			ReplyIP:    replyIP,
			Status:     classifyHTTPError(err),
			Succeeded:  false,
		}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if replyIP == "" {
		replyIP = resolvedIP
	}
	ms := roundMs(elapsed)
	statusText := http.StatusText(resp.StatusCode)
	status := fmt.Sprintf("HTTP %d", resp.StatusCode)
	if statusText != "" {
		status = fmt.Sprintf("HTTP %d %s", resp.StatusCode, statusText)
	}
	succeeded := resp.StatusCode >= 200 && resp.StatusCode < 400
	return ProbeResult{
		ResolvedIP: resolvedIP,
		ReplyIP:    replyIP,
		PingMs:     &ms,
		TTL:        nil,
		Status:     status,
		Succeeded:  succeeded,
	}
}

func classifyHTTPError(err error) string {
	if errors.Is(err, context.Canceled) {
		return "Cancelled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "Timed out"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "Timed out"
	}
	low := strings.ToLower(err.Error())
	if errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(low, "connection refused") {
		return "Connection refused"
	}
	if strings.Contains(low, "tls:") || strings.Contains(low, "x509:") || strings.Contains(low, "certificate") {
		return "TLS error"
	}
	if errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
		return "No route to host"
	}
	return "HTTP Failed"
}
