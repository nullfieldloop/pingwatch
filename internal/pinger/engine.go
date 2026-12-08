package pinger

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type IPPolicy struct {
	AllowedCIDRs []string
	BlockedCIDRs []string
}

func CheckIPAllowed(ip net.IP, allowed, blocked []string) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()

	for _, raw := range blocked {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if p, err := netip.ParsePrefix(raw); err == nil && p.Contains(addr) {
			return false
		}
	}

	hasAllow := false
	for _, raw := range allowed {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		hasAllow = true
		if p, err := netip.ParsePrefix(raw); err == nil && p.Contains(addr) {
			return true
		}
	}
	return !hasAllow
}

const (
	ptrPositiveTTL = 5 * time.Minute
	ptrNegativeTTL = 1 * time.Minute
	ptrCacheMax    = 4096
)

type ptrCacheEntry struct {
	name      string
	expiresAt time.Time
}

type Engine struct {
	icmp       *ICMPMux
	lookupAddr func(context.Context, string) ([]string, error)
	ptrMu      sync.Mutex
	ptrCache   map[string]ptrCacheEntry
}

func NewEngine() *Engine {
	return &Engine{
		icmp:     NewICMPMux(),
		ptrCache: make(map[string]ptrCacheEntry),
	}
}

func (e *Engine) ICMPMode() string {
	return e.icmp.Mode()
}

func (e *Engine) Close() {
	e.icmp.Close()
}

func (e *Engine) ResolveHost(ctx context.Context, host, ipVersion string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return ip, nil
	}
	network := "ip"
	switch ipVersion {
	case "ipv4":
		network = "ip4"
	case "ipv6":
		network = "ip6"
	}
	r := net.DefaultResolver
	addrs, err := r.LookupIP(ctx, network, host)
	if err != nil || len(addrs) == 0 {
		return nil, err
	}
	if ipVersion == "auto" {
		for _, a := range addrs {
			if a.To4() != nil {
				return a, nil
			}
		}
	}
	return addrs[0], nil
}

func (e *Engine) ReverseLookup(ctx context.Context, ip string) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ""
	}
	now := time.Now()
	e.ptrMu.Lock()
	if e.ptrCache != nil {
		if entry, ok := e.ptrCache[ip]; ok && now.Before(entry.expiresAt) {
			e.ptrMu.Unlock()
			return entry.name
		}
	}
	lookup := e.lookupAddr
	e.ptrMu.Unlock()

	if lookup == nil {
		lookup = net.DefaultResolver.LookupAddr
	}
	rctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	names, err := lookup(rctx, ip)

	var resolved string
	if err == nil && len(names) > 0 {
		name := strings.TrimSpace(strings.TrimSuffix(names[0], "."))
		if name != "" && name != ip {
			resolved = name
		}
	}

	// Don't cache cancellations caused by parent context aborting
	if ctx.Err() == nil {
		ttl := ptrNegativeTTL
		if resolved != "" {
			ttl = ptrPositiveTTL
		}
		e.ptrMu.Lock()
		if e.ptrCache == nil {
			e.ptrCache = make(map[string]ptrCacheEntry)
		}
		if len(e.ptrCache) >= ptrCacheMax {
			for k, v := range e.ptrCache {
				if !now.Before(v.expiresAt) {
					delete(e.ptrCache, k)
				}
			}
			if len(e.ptrCache) >= ptrCacheMax {
				e.ptrCache = make(map[string]ptrCacheEntry)
			}
		}
		e.ptrCache[ip] = ptrCacheEntry{name: resolved, expiresAt: now.Add(ttl)}
		e.ptrMu.Unlock()
	}

	return resolved
}

func (e *Engine) Probe(ctx context.Context, host, protocol string, port int, opts PingOptions, policy ...IPPolicy) ProbeResult {
	return e.ProbeWithURL(ctx, host, protocol, port, "", opts, policy...)
}

func (e *Engine) ProbeWithURL(ctx context.Context, host, protocol string, port int, targetURL string, opts PingOptions, policy ...IPPolicy) ProbeResult {
	timeout := time.Duration(opts.TimeoutMs) * time.Millisecond
	if timeout < 200*time.Millisecond {
		timeout = 200 * time.Millisecond
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ip, err := e.ResolveHost(rctx, host, opts.IPVersion)
	if err != nil || ip == nil {
		return ProbeResult{
			Status:    "DNS resolution failed",
			Succeeded: false,
		}
	}

	if len(policy) > 0 && !CheckIPAllowed(ip, policy[0].AllowedCIDRs, policy[0].BlockedCIDRs) {
		return ProbeResult{
			ResolvedIP: ip.String(),
			Status:     "Blocked by policy",
			Succeeded:  false,
		}
	}

	if protocol == "tcp" {
		return probeTCP(ctx, ip.String(), port, timeout)
	}
	if protocol == "http" || protocol == "https" {
		u := targetURL
		if u == "" {
			u = protocol + "://" + host
		}
		return probeHTTP(ctx, u, ip.String(), port, timeout, opts.HTTPSkipTLSVerify)
	}
	return e.icmp.PingWithPayload(ctx, ip, timeout, opts.PayloadSize)
}
