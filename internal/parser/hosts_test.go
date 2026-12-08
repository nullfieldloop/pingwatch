package parser

import "testing"

func TestParseHostList(t *testing.T) {
	raw := `
// comment line
; another comment
#IoT
192.168.1.192 Smart Plug
192.168.1.192 Duplicate Ignored
192.168.1.203,Thermostat

#Servers
192.168.1.30:22 SSH Box
[2001:db8::1]:443 IPv6 HTTPS
2001:db8::2 IPv6 ICMP
10.0.0.0/30
192.168.5.10-12 RangeNode
`
	res, err := ParseHostList(raw, 100, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.Targets) != 10 {
		t.Fatalf("expected 10 targets, got %d: %+v", len(res.Targets), res.Targets)
	}
	if res.Targets[0].Group != "IoT" || res.Targets[0].Description != "Smart Plug" || res.Targets[0].FromSubnet {
		t.Fatalf("unexpected first target: %+v", res.Targets[0])
	}
	if res.Targets[2].Protocol != "tcp" || res.Targets[2].Port != 22 || res.Targets[2].FromSubnet {
		t.Fatalf("expected TCP:22, got %+v", res.Targets[2])
	}
	if res.Targets[3].Protocol != "tcp" || res.Targets[3].HostName != "2001:db8::1" || res.Targets[3].Port != 443 {
		t.Fatalf("expected IPv6 TCP:443, got %+v", res.Targets[3])
	}
	if res.Targets[4].Protocol != "icmp" || res.Targets[4].HostName != "2001:db8::2" || res.Targets[4].FromSubnet {
		t.Fatalf("expected IPv6 ICMP, got %+v", res.Targets[4])
	}
	if res.Targets[5].HostName != "10.0.0.1" || res.Targets[5].Group != "Servers" || !res.Targets[5].FromSubnet {
		t.Fatalf("expected CIDR host 10.0.0.1 to inherit explicit group Servers with FromSubnet=true, got %+v", res.Targets[5])
	}
	if res.Targets[7].HostName != "192.168.5.10" || !res.Targets[7].FromSubnet {
		t.Fatalf("expected IPv4 range host 192.168.5.10 with FromSubnet=true, got %+v", res.Targets[7])
	}
}

func TestParseHostListCIDRGroupPrecedence(t *testing.T) {
	// Issue #7 reproduction: explicit #GroupName must group the CIDR subnet even when autoGroupCIDR=true
	raw := `
#Virgin GW address
192.168.0.1
#Management Network
172.16.10.0/30

proxmox.local
`
	res, err := ParseHostList(raw, 512, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.Targets) != 4 {
		t.Fatalf("expected 4 targets, got %d: %+v", len(res.Targets), res.Targets)
	}
	if res.Targets[0].HostName != "192.168.0.1" || res.Targets[0].Group != "Virgin GW address" {
		t.Fatalf("unexpected first target: %+v", res.Targets[0])
	}
	for i := 1; i <= 3; i++ {
		if res.Targets[i].Group != "Management Network" {
			t.Fatalf("target %d (%s) expected group 'Management Network', got %q", i, res.Targets[i].HostName, res.Targets[i].Group)
		}
	}
	if !res.Targets[1].FromSubnet || !res.Targets[2].FromSubnet || res.Targets[3].FromSubnet {
		t.Fatalf("unexpected FromSubnet flags: %+v", res.Targets[1:])
	}

	// Ungrouped CIDR with autoGroupCIDR=true still auto-groups by CIDR prefix
	autoRes, err := ParseHostList("10.0.0.0/30", 10, true)
	if err != nil || len(autoRes.Targets) != 2 || autoRes.Targets[0].Group != "10.0.0.0/30" {
		t.Fatalf("expected ungrouped CIDR to auto-group under 10.0.0.0/30, got err=%v targets=%+v", err, autoRes.Targets)
	}

	// Ungrouped CIDR with autoGroupCIDR=false remains ungrouped
	noAutoRes, err := ParseHostList("10.0.0.0/30", 10, false)
	if err != nil || len(noAutoRes.Targets) != 2 || noAutoRes.Targets[0].Group != "" {
		t.Fatalf("expected ungrouped CIDR with autoGroupCIDR=false to stay ungrouped, got err=%v targets=%+v", err, noAutoRes.Targets)
	}
}

func TestParseHostListOversizedCIDR(t *testing.T) {
	if _, err := ParseHostList("10.0.0.0/8", 512, true); err == nil {
		t.Fatal("expected error for /8 exceeding limit")
	}
	if _, err := ParseHostList("2001:db8::/64", 512, true); err == nil {
		t.Fatal("expected error for IPv6 /64 exceeding limit")
	}
}

func TestParseHostListSlash31And32AndIPv6CIDR(t *testing.T) {
	res, err := ParseHostList("10.1.1.0/31\n10.1.1.9/32\n2001:db8::/126", 20, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// /31 = 2 + /32 = 1 + /126 = 4 -> 7
	if len(res.Targets) != 7 {
		t.Fatalf("expected 7 targets, got %d", len(res.Targets))
	}
}

func TestParseHostListInlineComments(t *testing.T) {
	res, err := ParseHostList("192.168.1.1 Main Router // rack 2\n192.168.1.2 Switch ; closet A", 10, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.Targets) != 2 {
		t.Fatalf("expected 2 targets, got %d", len(res.Targets))
	}
	if res.Targets[0].Description != "Main Router" {
		t.Fatalf("expected 'Main Router', got %q", res.Targets[0].Description)
	}
	if res.Targets[1].Description != "Switch" {
		t.Fatalf("expected 'Switch', got %q", res.Targets[1].Description)
	}
}

func TestParseHostListRangesAndErrors(t *testing.T) {
	// Full IPv4 range syntax
	res, err := ParseHostList("#Branch\n192.168.2.10-192.168.2.12", 10, false)
	if err != nil || len(res.Targets) != 3 || res.Targets[0].Group != "Branch" {
		t.Fatalf("expected 3 hosts in group Branch, got len=%d err=%v", len(res.Targets), err)
	}

	// Reversed IPv4 range
	if _, err := ParseHostList("192.168.2.50-10", 10, false); err == nil {
		t.Fatal("expected error for reversed IPv4 range")
	}

	// Invalid CIDR
	if _, err := ParseHostList("192.168.1.0/33", 10, false); err == nil {
		t.Fatal("expected error for /33 CIDR")
	}

	// Invalid TCP ports
	for _, bad := range []string{"host:0", "host:65536", "host:abc"} {
		if _, err := ParseHostList(bad, 10, false); err == nil {
			t.Fatalf("expected error for invalid TCP target %q", bad)
		}
	}
}

func TestParseHostListHTTPAndHTTPS(t *testing.T) {
	input := `
#Web Checks
http://example.com/health Health API // inline comment
https://example.com:8443/status Secure Status ; trailing note
https://example.com/a Endpoint A
https://example.com/b Endpoint B
`
	res, err := ParseHostList(input, 20, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.Targets) != 4 {
		t.Fatalf("expected 4 targets, got %d: %+v", len(res.Targets), res.Targets)
	}

	if res.Targets[0].Protocol != "http" || res.Targets[0].Port != 80 || res.Targets[0].HostName != "example.com" || res.Targets[0].URL != "http://example.com/health" || res.Targets[0].Description != "Health API" {
		t.Fatalf("unexpected target[0]: %+v", res.Targets[0])
	}
	if res.Targets[1].Protocol != "https" || res.Targets[1].Port != 8443 || res.Targets[1].URL != "https://example.com:8443/status" || res.Targets[1].Description != "Secure Status" {
		t.Fatalf("unexpected target[1]: %+v", res.Targets[1])
	}
	// Different paths on same host should not be deduplicated
	if res.Targets[2].URL == res.Targets[3].URL {
		t.Fatalf("expected distinct URLs for target[2] and target[3]")
	}

	// Invalid HTTP URL port
	if _, err := ParseHostList("http://example.com:99999/health", 10, false); err == nil {
		t.Fatal("expected error for invalid HTTP port")
	}
}
