package pinger

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	reFromIP = regexp.MustCompile(`from\s+([0-9a-fA-F:.]+)`)
	reTTL    = regexp.MustCompile(`ttl=(\d+)`)
	reTime   = regexp.MustCompile(`time=([0-9.]+)\s*ms`)
)

func execPingFallback(ctx context.Context, ip string, timeout time.Duration, payloadSize int) ProbeResult {
	sec := int(timeout.Seconds())
	if sec < 1 {
		sec = 1
	}
	payloadSize = ClampPayloadSize(payloadSize)
	tctx, cancel := context.WithTimeout(ctx, timeout+500*time.Millisecond)
	defer cancel()

	args := []string{"-c", "1", "-W", strconv.Itoa(sec), "-s", strconv.Itoa(payloadSize), "-n", ip}
	cmd := exec.CommandContext(tctx, "ping", args...)
	out, err := cmd.CombinedOutput()
	text := string(out)

	if err != nil {
		status := "Timed out"
		if strings.Contains(strings.ToLower(text), "unreachable") {
			status = "Destination Host Unreachable"
		} else if tctx.Err() == context.Canceled {
			status = "Cancelled"
		}
		return ProbeResult{ResolvedIP: ip, Status: status, Succeeded: false}
	}

	replyIP := ip
	if m := reFromIP.FindStringSubmatch(text); len(m) > 1 {
		replyIP = strings.TrimSuffix(m[1], ":")
	}
	var ttlPtr *int
	if m := reTTL.FindStringSubmatch(text); len(m) > 1 {
		if v, e := strconv.Atoi(m[1]); e == nil {
			ttlPtr = &v
		}
	}
	var msPtr *float64
	if m := reTime.FindStringSubmatch(text); len(m) > 1 {
		if v, e := strconv.ParseFloat(m[1], 64); e == nil {
			r := float64(int(v*100+0.5)) / 100.0
			msPtr = &r
		}
	}
	if msPtr == nil {
		z := 0.0
		msPtr = &z
	}
	return ProbeResult{
		ResolvedIP: ip,
		ReplyIP:    replyIP,
		PingMs:     msPtr,
		TTL:        ttlPtr,
		Status:     fmt.Sprintf("Succeeded"),
		Succeeded:  true,
	}
}
