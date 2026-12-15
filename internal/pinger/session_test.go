package pinger

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"gitlab.com/nullfieldloop/pingwatch/internal/audit"
	"gitlab.com/nullfieldloop/pingwatch/internal/config"
	"gitlab.com/nullfieldloop/pingwatch/internal/crypto"
	"gitlab.com/nullfieldloop/pingwatch/internal/db"
)

func TestTCPProbeSuccessAndRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	res := probeTCP(context.Background(), "127.0.0.1", port, time.Second)
	if !res.Succeeded || res.PingMs == nil {
		t.Fatalf("expected TCP probe success, got %+v", res)
	}

	_ = ln.Close()
	res2 := probeTCP(context.Background(), "127.0.0.1", port, time.Second)
	if res2.Succeeded {
		t.Fatalf("expected TCP probe failure after close, got %+v", res2)
	}
}

func TestSessionStatsMathAndRingBuffer(t *testing.T) {
	eng := &Engine{icmp: &ICMPMux{mode: "exec"}}
	sess := NewPingSession("s1", "u1", "alice", "user", "127.0.0.1", eng, db.DefaultGuardrails)
	opts := DefaultPingOptions()
	opts.HistoryBuffer = 10
	sess.SetOptions(opts)

	if _, err := sess.SetHosts("127.0.0.1 Localhost\n127.0.0.2 Second", nil); err != nil {
		t.Fatalf("SetHosts failed: %v", err)
	}
	id := sess.hosts[0].item.ID
	ms1, ms2 := 10.0, 20.0
	ttl := 64
	sess.recordProbe(id, "2026-11-22T00:00:01Z", ProbeResult{ResolvedIP: "127.0.0.1", ReplyIP: "127.0.0.1", PingMs: &ms1, TTL: &ttl, Status: "Succeeded", Succeeded: true})
	sess.recordProbe(id, "2026-11-22T00:00:02Z", ProbeResult{ResolvedIP: "127.0.0.1", Status: "Timed out", Succeeded: false})
	sess.recordProbe(id, "2026-11-22T00:00:03Z", ProbeResult{ResolvedIP: "127.0.0.1", Status: "Timed out", Succeeded: false})
	sess.recordProbe(id, "2026-11-22T00:00:04Z", ProbeResult{ResolvedIP: "127.0.0.1", ReplyIP: "127.0.0.1", PingMs: &ms2, TTL: &ttl, Status: "Succeeded", Succeeded: true})

	h := sess.hosts[0].item
	if h.SucceedCount != 2 || h.FailedCount != 2 || h.FailedPercent != 50 {
		t.Fatalf("unexpected counts: %+v", h)
	}
	if h.ConsecutiveFailed != 0 || h.MaxConsecutiveFailed != 2 {
		t.Fatalf("unexpected consecutive fails: %+v", h)
	}
	if h.AvgPingMs == nil || *h.AvgPingMs != 15.0 || *h.MinPingMs != 10.0 || *h.MaxPingMs != 20.0 {
		t.Fatalf("unexpected latency stats: %+v", h)
	}

	// Ring buffer eviction at HistoryBuffer = 10
	for i := 0; i < 15; i++ {
		sess.recordProbe(id, "2026-11-22T00:01:00Z", ProbeResult{ResolvedIP: "127.0.0.1", ReplyIP: "127.0.0.1", PingMs: &ms1, TTL: &ttl, Status: "Succeeded", Succeeded: true})
	}
	if len(sess.hosts[0].history) != 10 {
		t.Fatalf("expected history ring buffer capped at 10, got %d", len(sess.hosts[0].history))
	}

	// Stale listGen probe must be ignored after SetHosts (while preserving existing stats for unchanged host)
	oldGen := sess.listGen
	prevSucc := sess.hosts[0].item.SucceedCount
	if _, err := sess.SetHosts("127.0.0.1 Localhost", nil); err != nil {
		t.Fatalf("SetHosts failed: %v", err)
	}
	newID := sess.hosts[0].item.ID
	if sess.hosts[0].item.SucceedCount != prevSucc {
		t.Fatalf("expected SetHosts to preserve SucceedCount=%d, got %d", prevSucc, sess.hosts[0].item.SucceedCount)
	}
	sess.recordProbeForGen(oldGen, newID, "2026-11-22T00:02:00Z", ProbeResult{ResolvedIP: "127.0.0.1", PingMs: &ms1, Status: "Succeeded", Succeeded: true})
	if sess.hosts[0].item.SucceedCount != prevSucc {
		t.Fatalf("expected stale listGen probe to be ignored (keep %d), got SucceedCount=%d", prevSucc, sess.hosts[0].item.SucceedCount)
	}

	// ResetStats and ClearHistory
	sess.recordProbe(newID, "2026-11-22T00:02:01Z", ProbeResult{ResolvedIP: "127.0.0.1", PingMs: &ms1, Status: "Succeeded", Succeeded: true})
	sess.ResetStats()
	if sess.hosts[0].item.SucceedCount != 0 || sess.hosts[0].item.AvgPingMs != nil {
		t.Fatalf("expected ResetStats to zero counters, got %+v", sess.hosts[0].item)
	}
	sess.ClearHistory(newID)
	if len(sess.hosts[0].history) != 0 {
		t.Fatalf("expected ClearHistory to empty history, got %d", len(sess.hosts[0].history))
	}
}

func TestStaleClientDetachAndManagerEviction(t *testing.T) {
	tmp := t.TempDir()
	database, err := db.Open(tmp)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer database.Close()
	cfg := &config.Config{DataDir: tmp, BootstrapAdminUsr: "admin", BootstrapAdminPwd: "pass"}
	_ = database.MigrateAndSeed(cfg, crypto.NewBox("secret"))

	g := db.DefaultGuardrails()
	g.MaxSessionsPerUser = 2
	_ = database.SaveGuardrails(g, "admin")

	eng := &Engine{icmp: &ICMPMux{mode: "exec"}}
	mgr := NewManager(eng, database, audit.NewLogger(database))

	s1, err := mgr.GetOrCreate("u1", "alice", "user", "127.0.0.1", "tab1", "auth-tab1")
	if err != nil {
		t.Fatalf("GetOrCreate tab1 failed: %v", err)
	}
	var mu sync.Mutex
	closed1 := false
	cid1, _ := s1.AttachClient(func(OutboundMsg) {}, func() {
		mu.Lock()
		closed1 = true
		mu.Unlock()
	})

	// Second connection attaches to same session before first detaches
	cid2, _ := s1.AttachClient(func(OutboundMsg) {}, func() {})
	mu.Lock()
	wasClosed1 := closed1
	mu.Unlock()
	if !wasClosed1 || cid2 <= cid1 {
		t.Fatalf("expected old client to be closed and new clientID > old (%d vs %d)", cid2, cid1)
	}

	// Stale detach with cid1 must NOT detach cid2
	s1.DetachClient(cid1, nil)
	if !s1.IsAttached() {
		t.Fatal("stale DetachClient(cid1) should not have detached cid2")
	}

	// Open 2nd tab -> reaches MaxSessionsPerUser (2)
	s2, err := mgr.GetOrCreate("u1", "alice", "user", "127.0.0.1", "tab2", "auth-tab2")
	if err != nil {
		t.Fatalf("GetOrCreate tab2 failed: %v", err)
	}
	cidTab2, _ := s2.AttachClient(func(OutboundMsg) {}, func() {})

	// 3rd simultaneous attached tab must be rejected
	if _, err := mgr.GetOrCreate("u1", "alice", "user", "127.0.0.1", "tab3", "auth-tab3"); err == nil {
		t.Fatal("expected 3rd attached session to be rejected")
	}

	// Detach tab2 (now in grace period) -> tab3 must succeed by evicting detached tab2
	s2.DetachClient(cidTab2, nil)
	if _, err := mgr.GetOrCreate("u1", "alice", "user", "127.0.0.1", "tab3", "auth-tab3"); err != nil {
		t.Fatalf("expected tab3 to succeed when tab2 is detached, got: %v", err)
	}

	mgr.CloseUserSessions("u1", "test_cleanup")
}

func TestCheckIPAllowedPolicy(t *testing.T) {
	// Default blocks 169.254.0.0/16 metadata range
	if CheckIPAllowed(net.ParseIP("169.254.169.254"), nil, []string{"169.254.0.0/16"}) {
		t.Fatal("expected 169.254.169.254 to be blocked")
	}
	if !CheckIPAllowed(net.ParseIP("10.1.2.3"), nil, []string{"169.254.0.0/16"}) {
		t.Fatal("expected 10.1.2.3 to be allowed when allowlist empty")
	}

	// Explicit allowlist + blocklist (blocklist wins)
	allowed := []string{"10.0.0.0/8", "192.168.0.0/16"}
	blocked := []string{"10.99.0.0/16"}
	if !CheckIPAllowed(net.ParseIP("10.1.1.1"), allowed, blocked) {
		t.Fatal("expected 10.1.1.1 to be allowed")
	}
	if CheckIPAllowed(net.ParseIP("10.99.1.1"), allowed, blocked) {
		t.Fatal("expected 10.99.1.1 to be blocked despite allowlist")
	}
	if CheckIPAllowed(net.ParseIP("8.8.8.8"), allowed, blocked) {
		t.Fatal("expected 8.8.8.8 to be denied outside allowlist")
	}
}

func TestSubnetReverseDNSAndCache(t *testing.T) {
	var callMu sync.Mutex
	calls := map[string]int{}
	slowGate := make(chan struct{})

	eng := &Engine{
		icmp:     &ICMPMux{mode: "exec"},
		ptrCache: make(map[string]ptrCacheEntry),
		lookupAddr: func(ctx context.Context, ip string) ([]string, error) {
			callMu.Lock()
			calls[ip]++
			callMu.Unlock()
			switch ip {
			case "10.20.30.1":
				return []string{"gw.lab.local."}, nil
			case "10.20.30.2":
				return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
			case "10.99.0.1":
				select {
				case <-slowGate:
					return []string{"stale.lab.local."}, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			default:
				return nil, nil
			}
		},
	}

	sess := NewPingSession("ptr-s1", "u1", "alice", "user", "127.0.0.1", eng, db.DefaultGuardrails)
	defer sess.ForceClose()

	var msgMu sync.Mutex
	batches := make([]OutboundMsg, 0)
	sess.AttachClient(func(m OutboundMsg) {
		if m.Type == "batch_update" {
			msgMu.Lock()
			batches = append(batches, m)
			msgMu.Unlock()
		}
	}, func() {})

	// Adding a subnet with a label + blocked metadata IP should resolve PTR automatically without Start()
	// and preserve the user's description while skipping blocked CIDRs.
	if _, err := sess.SetHosts("10.20.30.0/30 Lab LAN\n169.254.169.254/32 Metadata", nil); err != nil {
		t.Fatalf("SetHosts failed: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sess.mu.Lock()
		resolved := sess.hosts[0].item.ResolvedHost
		sess.mu.Unlock()
		if resolved == "gw.lab.local" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	sess.mu.Lock()
	h0, h1, h2 := sess.hosts[0].item, sess.hosts[1].item, sess.hosts[2].item
	sess.mu.Unlock()

	if h0.ResolvedHost != "gw.lab.local" || h0.IPAddress != "10.20.30.1" || h0.Description != "Lab LAN" {
		t.Fatalf("unexpected resolved subnet host: %+v", h0)
	}
	if h1.ResolvedHost != "" || h1.IPAddress != "10.20.30.2" || h1.Description != "Lab LAN" {
		t.Fatalf("expected unresolved IP to stay without hostname: %+v", h1)
	}
	if h2.ResolvedHost != "" || h2.IPAddress != "169.254.169.254" {
		t.Fatalf("expected blocked IP to stay unresolved: %+v", h2)
	}

	callMu.Lock()
	blockedCalls := calls["169.254.169.254"]
	firstCalls := calls["10.20.30.1"]
	callMu.Unlock()
	if blockedCalls != 0 {
		t.Fatalf("expected 0 PTR lookups for blocked IP, got %d", blockedCalls)
	}
	if firstCalls != 1 {
		t.Fatalf("expected 1 PTR lookup for 10.20.30.1, got %d", firstCalls)
	}

	// Re-applying the same subnet must hit the PTR cache (no duplicate DNS lookup).
	if _, err := sess.SetHosts("10.20.30.0/30 Lab LAN", nil); err != nil {
		t.Fatalf("second SetHosts failed: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sess.mu.Lock()
		resolved := sess.hosts[0].item.ResolvedHost
		sess.mu.Unlock()
		if resolved == "gw.lab.local" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	callMu.Lock()
	cachedCalls := calls["10.20.30.1"]
	callMu.Unlock()
	if cachedCalls != 1 {
		t.Fatalf("expected cached PTR lookup (still 1 call), got %d", cachedCalls)
	}

	// Slow in-flight PTR must be cancelled/ignored when SetHosts replaces the list.
	if _, err := sess.SetHosts("10.99.0.1/32", nil); err != nil {
		t.Fatalf("SetHosts slow failed: %v", err)
	}
	time.Sleep(25 * time.Millisecond)
	if _, err := sess.SetHosts("10.20.30.2/32", nil); err != nil {
		t.Fatalf("SetHosts replace failed: %v", err)
	}
	close(slowGate)
	time.Sleep(50 * time.Millisecond)
	sess.mu.Lock()
	replaced := sess.hosts[0].item
	sess.mu.Unlock()
	if replaced.HostName != "10.20.30.2" || replaced.ResolvedHost != "" {
		t.Fatalf("expected stale slow PTR to be ignored, got %+v", replaced)
	}

	// Verify UI batch_update was flushed even without Start()
	msgMu.Lock()
	batchCount := len(batches)
	msgMu.Unlock()
	if batchCount == 0 {
		t.Fatal("expected at least one batch_update flushing resolved hostnames")
	}
}

func TestCloseAuthSessionOnlyClosesThatLogin(t *testing.T) {
	database, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer database.Close()
	if err := database.MigrateAndSeed(&config.Config{AppSecretKey: "0123456789abcdef0123456789abcdef", BootstrapAdminUsr: "admin", BootstrapAdminPwd: "adminpw-test", AuthMode: "local"}, crypto.NewBox("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatalf("MigrateAndSeed failed: %v", err)
	}
	mgr := NewManager(&Engine{icmp: &ICMPMux{mode: "exec"}}, database, audit.NewLogger(database))

	revoked, _ := mgr.GetOrCreate("u1", "alice", "user", "127.0.0.1", "laptop", "login-a")
	other, _ := mgr.GetOrCreate("u1", "alice", "user", "127.0.0.1", "phone", "login-b")
	closed := make(chan struct{})
	revoked.AttachClient(func(OutboundMsg) {}, func() { close(closed) })
	other.AttachClient(func(OutboundMsg) {}, func() { t.Error("other login's ping session should stay open") })

	mgr.CloseAuthSession("login-a", "admin_revoke")
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("revoked login's WebSocket was not closed")
	}
	if s, _ := mgr.GetOrCreate("u1", "alice", "user", "127.0.0.1", "phone", "login-b"); s != other {
		t.Fatal("other login's ping session should be kept")
	}
	if s, _ := mgr.GetOrCreate("u1", "alice", "user", "127.0.0.1", "laptop", "login-c"); s == revoked {
		t.Fatal("revoked ping session should have been removed")
	}
	mgr.CloseAll()
}

func TestSetOptionsKeepsSkipTLSVerify(t *testing.T) {
	eng := &Engine{icmp: &ICMPMux{mode: "exec"}}
	sess := NewPingSession("s1", "u1", "alice", "user", "127.0.0.1", eng, db.DefaultGuardrails)
	if sess.options.HTTPSkipTLSVerify {
		t.Fatal("expected http_skip_tls_verify off by default")
	}

	opts := DefaultPingOptions()
	opts.HTTPSkipTLSVerify = true
	sess.SetOptions(opts)
	sess.mu.Lock()
	snap := sess.snapshotLocked()
	sess.mu.Unlock()
	if snap.Options == nil || !snap.Options.HTTPSkipTLSVerify {
		t.Fatalf("expected snapshot to report http_skip_tls_verify=true, got %+v", snap.Options)
	}

	opts.HTTPSkipTLSVerify = false
	sess.SetOptions(opts)
	if sess.options.HTTPSkipTLSVerify {
		t.Fatal("expected http_skip_tls_verify cleared")
	}
}
