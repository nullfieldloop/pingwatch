package pinger

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func probeTCP(ctx context.Context, ip string, port int, timeout time.Duration) ProbeResult {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	d := net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", addr)
	elapsed := time.Since(start)
	if err != nil {
		return ProbeResult{
			ResolvedIP: ip,
			Status:     classifyTCPError(err),
			Succeeded:  false,
		}
	}
	replyIP := ip
	if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok && ta.IP != nil {
		replyIP = ta.IP.String()
	}
	_ = conn.Close()
	ms := roundMs(elapsed)
	return ProbeResult{
		ResolvedIP: ip,
		ReplyIP:    replyIP,
		PingMs:     &ms,
		TTL:        nil,
		Status:     "Succeeded",
		Succeeded:  true,
	}
}

func classifyTCPError(err error) string {
	if errors.Is(err, context.Canceled) {
		return "Cancelled"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "Timed out"
	}
	if errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(strings.ToLower(err.Error()), "connection refused") {
		return "Connection refused"
	}
	if errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
		return "No route to host"
	}
	return "TCP Failed"
}
