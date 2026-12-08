package parser

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

type Target struct {
	HostName    string
	Protocol    string // "icmp", "tcp", "http", or "https"
	Port        int
	URL         string
	Group       string
	Description string
	FromSubnet  bool
}

type ParseResult struct {
	Targets []Target
	Groups  int
	Summary string
}

func ParseHostList(raw string, maxHosts int, autoGroupCIDR bool) (ParseResult, error) {
	if maxHosts <= 0 {
		maxHosts = 512
	}

	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	currentGroup := ""
	seen := make(map[string]struct{})
	groupSet := make(map[string]struct{})
	targets := make([]Target, 0)

	addTarget := func(t Target) error {
		key := fmt.Sprintf("%s|%s|%d|%s", t.Protocol, strings.ToLower(t.HostName), t.Port, t.URL)
		if _, ok := seen[key]; ok {
			return nil
		}
		if len(targets)+1 > maxHosts {
			return fmt.Errorf("host limit exceeded: maximum %d hosts allowed per session", maxHosts)
		}
		seen[key] = struct{}{}
		if t.Group != "" {
			groupSet[t.Group] = struct{}{}
		}
		targets = append(targets, t)
		return nil
	}

	for lineNo, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "#") {
			currentGroup = strings.TrimSpace(strings.TrimPrefix(line, "#"))
			continue
		}

		// Strip inline comments (// or ;), preserving http:// and https:// URL schemes
		line = stripInlineComment(line)
		if line == "" {
			continue
		}

		// Split target token and optional description (whitespace or comma)
		token, desc := splitTokenAndDesc(line)
		if token == "" {
			continue
		}

		// Check HTTP / HTTPS URL target
		if target, isHTTP, err := parseHTTPTarget(token, currentGroup, desc); err != nil {
			return ParseResult{}, fmt.Errorf("line %d: %w", lineNo+1, err)
		} else if isHTTP {
			if err := addTarget(target); err != nil {
				return ParseResult{}, err
			}
			continue
		}

		// Check CIDR subnet
		if strings.Contains(token, "/") {
			prefix, err := netip.ParsePrefix(token)
			if err != nil {
				return ParseResult{}, fmt.Errorf("line %d: invalid CIDR %q: %w", lineNo+1, token, err)
			}
			prefix = prefix.Masked()
			if !prefix.Addr().Is4() {
				if prefix.Bits() < 120 {
					return ParseResult{}, fmt.Errorf("line %d: IPv6 CIDR %q exceeds maximum %d hosts", lineNo+1, token, maxHosts)
				}
			}
			ips, err := expandPrefix(prefix, maxHosts-len(targets))
			if err != nil {
				return ParseResult{}, fmt.Errorf("line %d: %w", lineNo+1, err)
			}
			grp := currentGroup
			if grp == "" && autoGroupCIDR {
				grp = prefix.String()
			}
			for _, ip := range ips {
				if err := addTarget(Target{
					HostName:    ip.String(),
					Protocol:    "icmp",
					Group:       grp,
					Description: desc,
					FromSubnet:  true,
				}); err != nil {
					return ParseResult{}, err
				}
			}
			continue
		}

		// Check IPv4 range: 192.168.1.10-50 or 192.168.1.10-192.168.1.50
		if ips, matched, err := tryExpandIPv4Range(token, maxHosts-len(targets)); matched {
			if err != nil {
				return ParseResult{}, fmt.Errorf("line %d: %w", lineNo+1, err)
			}
			grp := currentGroup
			if grp == "" && autoGroupCIDR {
				grp = token
			}
			for _, ip := range ips {
				if err := addTarget(Target{
					HostName:    ip.String(),
					Protocol:    "icmp",
					Group:       grp,
					Description: desc,
					FromSubnet:  true,
				}); err != nil {
					return ParseResult{}, err
				}
			}
			continue
		}

		// Check TCP host:port or [ipv6]:port
		if host, port, isTCP, err := parseHostPort(token); err != nil {
			return ParseResult{}, fmt.Errorf("line %d: %w", lineNo+1, err)
		} else if isTCP {
			if err := addTarget(Target{
				HostName:    host,
				Protocol:    "tcp",
				Port:        port,
				Group:       currentGroup,
				Description: desc,
			}); err != nil {
				return ParseResult{}, err
			}
			continue
		}

		// Plain ICMP host/IP
		host := strings.TrimPrefix(strings.TrimSuffix(token, "]"), "[")
		if err := addTarget(Target{
			HostName:    host,
			Protocol:    "icmp",
			Group:       currentGroup,
			Description: desc,
		}); err != nil {
			return ParseResult{}, err
		}
	}

	summary := fmt.Sprintf("%d host(s)", len(targets))
	if len(groupSet) > 0 {
		summary = fmt.Sprintf("%d host(s) across %d group(s)", len(targets), len(groupSet))
	}
	return ParseResult{
		Targets: targets,
		Groups:  len(groupSet),
		Summary: summary,
	}, nil
}

func stripInlineComment(line string) string {
	// Find '//' that is NOT part of 'http://' or 'https://'
	searchStart := 0
	for {
		idx := strings.Index(line[searchStart:], "//")
		if idx == -1 {
			break
		}
		pos := searchStart + idx
		prefix := strings.ToLower(line[:pos])
		if strings.HasSuffix(prefix, "http:") || strings.HasSuffix(prefix, "https:") {
			searchStart = pos + 2
			continue
		}
		line = strings.TrimSpace(line[:pos])
		break
	}
	if idx := strings.IndexByte(line, ';'); idx != -1 {
		line = strings.TrimSpace(line[:idx])
	}
	return line
}

func parseHTTPTarget(token, group, desc string) (Target, bool, error) {
	low := strings.ToLower(token)
	if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") {
		return Target{}, false, nil
	}
	u, err := url.Parse(token)
	if err != nil || u.Hostname() == "" {
		return Target{}, true, fmt.Errorf("invalid HTTP(S) URL %q", token)
	}
	scheme := strings.ToLower(u.Scheme)
	port := 80
	if scheme == "https" {
		port = 443
	}
	if portStr := u.Port(); portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return Target{}, true, fmt.Errorf("invalid port %q in URL %q", portStr, token)
		}
		port = p
	}
	return Target{
		HostName:    u.Hostname(),
		Protocol:    scheme,
		Port:        port,
		URL:         u.String(),
		Group:       group,
		Description: desc,
	}, true, nil
}

func splitTokenAndDesc(line string) (string, string) {
	// Support comma syntax: host,description
	if idx := strings.IndexAny(line, " \t,"); idx != -1 {
		tok := strings.TrimSpace(line[:idx])
		rest := strings.TrimSpace(strings.TrimLeft(line[idx:], ", \t"))
		return tok, rest
	}
	return strings.TrimSpace(line), ""
}

func expandPrefix(prefix netip.Prefix, remaining int) ([]netip.Addr, error) {
	addr := prefix.Addr()
	bits := prefix.Bits()
	if addr.Is4() {
		hostBits := 32 - bits
		if hostBits >= 31 {
			return nil, fmt.Errorf("CIDR %s exceeds host limit", prefix.String())
		}
		total := uint64(1) << hostBits
		usable := total
		skipEnds := bits <= 30
		if skipEnds && total >= 2 {
			usable = total - 2
		}
		if int(usable) > remaining {
			return nil, fmt.Errorf("CIDR %s (%d hosts) exceeds remaining host limit (%d)", prefix.String(), usable, remaining)
		}
		a4 := addr.As4()
		base := binary.BigEndian.Uint32(a4[:])
		start := uint64(0)
		end := total
		if skipEnds {
			start = 1
			end = total - 1
		}
		out := make([]netip.Addr, 0, usable)
		for i := start; i < end; i++ {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], base+uint32(i))
			out = append(out, netip.AddrFrom4(b))
		}
		return out, nil
	}

	// IPv6 small subnets (/120../128)
	hostBits := 128 - bits
	total := uint64(1) << hostBits
	if int(total) > remaining {
		return nil, fmt.Errorf("IPv6 CIDR %s (%d hosts) exceeds remaining host limit (%d)", prefix.String(), total, remaining)
	}
	out := make([]netip.Addr, 0, total)
	cur := addr
	for i := uint64(0); i < total; i++ {
		out = append(out, cur)
		cur = cur.Next()
	}
	return out, nil
}

func tryExpandIPv4Range(token string, remaining int) ([]netip.Addr, bool, error) {
	dash := strings.IndexByte(token, '-')
	if dash <= 0 || dash >= len(token)-1 {
		return nil, false, nil
	}
	left := token[:dash]
	right := token[dash+1:]
	startIP, err := netip.ParseAddr(left)
	if err != nil || !startIP.Is4() {
		return nil, false, nil
	}
	var endIP netip.Addr
	if octet, err := strconv.Atoi(right); err == nil && octet >= 0 && octet <= 255 {
		a4 := startIP.As4()
		a4[3] = byte(octet)
		endIP = netip.AddrFrom4(a4)
	} else {
		e, err := netip.ParseAddr(right)
		if err != nil || !e.Is4() {
			return nil, false, nil
		}
		endIP = e
	}
	s4 := startIP.As4()
	e4 := endIP.As4()
	startU := binary.BigEndian.Uint32(s4[:])
	endU := binary.BigEndian.Uint32(e4[:])
	if endU < startU {
		return nil, true, fmt.Errorf("invalid IPv4 range %q: end precedes start", token)
	}
	count := uint64(endU-startU) + 1
	if int(count) > remaining {
		return nil, true, fmt.Errorf("IPv4 range %q (%d hosts) exceeds remaining host limit (%d)", token, count, remaining)
	}
	out := make([]netip.Addr, 0, count)
	for cur := startU; cur <= endU; cur++ {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], cur)
		out = append(out, netip.AddrFrom4(b))
		if cur == ^uint32(0) {
			break
		}
	}
	return out, true, nil
}

func parseHostPort(token string) (string, int, bool, error) {
	// Bare IPv6 address (no brackets) is ICMP, not host:port
	if ip, err := netip.ParseAddr(token); err == nil && ip.Is6() {
		return "", 0, false, nil
	}
	if !strings.Contains(token, ":") {
		return "", 0, false, nil
	}
	host, portStr, err := net.SplitHostPort(token)
	if err != nil {
		return "", 0, false, fmt.Errorf("invalid host:port %q", token)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false, fmt.Errorf("invalid TCP port %q in %q", portStr, token)
	}
	return host, port, true, nil
}
