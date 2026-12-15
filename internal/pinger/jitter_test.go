package pinger

import (
	"sync"
	"testing"

	"gitlab.com/nullfieldloop/pingwatch/internal/db"
)

func TestClampPayloadSizeAndBuildPayload(t *testing.T) {
	if got := ClampPayloadSize(0); got != DefaultICMPPayloadSize {
		t.Fatalf("ClampPayloadSize(0) = %d, want %d", got, DefaultICMPPayloadSize)
	}
	if got := ClampPayloadSize(2); got != MinICMPPayloadSize {
		t.Fatalf("ClampPayloadSize(2) = %d, want %d", got, MinICMPPayloadSize)
	}
	if got := ClampPayloadSize(9999); got != MaxICMPPayloadSize {
		t.Fatalf("ClampPayloadSize(9999) = %d, want %d", got, MaxICMPPayloadSize)
	}
	if got := ClampPayloadSize(64); got != 64 {
		t.Fatalf("ClampPayloadSize(64) = %d, want 64", got)
	}
	if payload := buildICMPPayload(128); len(payload) != 128 {
		t.Fatalf("len(buildICMPPayload(128)) = %d, want 128", len(payload))
	}
}

func TestSessionJitterResetAndRemoveHost(t *testing.T) {
	eng := NewEngine()
	defer eng.Close()

	sess := NewPingSession("sess-jitter", "u1", "admin", "admin", "127.0.0.1", eng, func() db.Guardrails {
		return db.DefaultGuardrails()
	})
	defer sess.Stop()

	if _, err := sess.SetHosts("127.0.0.1 Local\n8.8.8.8 Google", nil); err != nil {
		t.Fatalf("SetHosts: %v", err)
	}
	hostID := sess.hosts[0].item.ID

	// Record 3 successful pings: 10ms, 14ms (delta 4), 12ms (delta 2) -> jitter = 3.0ms
	for _, rtt := range []float64{10, 14, 12} {
		v := rtt
		sess.recordProbe(hostID, "2026-11-24T00:00:00Z", ProbeResult{
			ResolvedIP: "127.0.0.1",
			ReplyIP:    "127.0.0.1",
			PingMs:     &v,
			Status:     "Succeeded",
			Succeeded:  true,
		})
	}

	sess.mu.Lock()
	jit := sess.hostIndex[hostID].item.JitterMs
	sess.mu.Unlock()
	if jit == nil || *jit != 3.0 {
		t.Fatalf("expected jitter 3.0, got %v", jit)
	}

	// Reset single host stats
	sess.ResetHostStats(hostID)
	sess.mu.Lock()
	hs := sess.hostIndex[hostID]
	if hs.item.SucceedCount != 0 || hs.item.JitterMs != nil || len(hs.history) != 0 {
		sess.mu.Unlock()
		t.Fatalf("expected reset host state, got %+v", hs.item)
	}
	sess.mu.Unlock()

	// Remove host
	if !sess.RemoveHost(hostID) {
		t.Fatal("expected RemoveHost to return true")
	}
	if sess.HostCount() != 1 {
		t.Fatalf("expected 1 remaining host, got %d", sess.HostCount())
	}
}

func TestSessionBatchResetAndRemoveSendOneSnapshot(t *testing.T) {
	eng := NewEngine()
	defer eng.Close()
	sess := NewPingSession("sess-batch", "u1", "admin", "admin", "127.0.0.1", eng, db.DefaultGuardrails)
	defer sess.Stop()

	if _, err := sess.SetHosts("127.0.0.1 A\n127.0.0.2 B\n127.0.0.3 C\n127.0.0.4 D", nil); err != nil {
		t.Fatalf("SetHosts: %v", err)
	}
	ids := make([]string, 0, 4)
	for _, hs := range sess.hosts {
		ids = append(ids, hs.item.ID)
	}
	ms := 5.0
	for _, id := range ids {
		sess.recordProbe(id, "2026-12-15T00:00:00Z", ProbeResult{ResolvedIP: "127.0.0.1", ReplyIP: "127.0.0.1", PingMs: &ms, Status: "Succeeded", Succeeded: true})
	}

	var mu sync.Mutex
	sent := 0
	_, _ = sess.AttachClient(func(OutboundMsg) { mu.Lock(); sent++; mu.Unlock() }, func() {})
	snapshots := func() int { mu.Lock(); defer mu.Unlock(); n := sent; sent = 0; return n }
	snapshots()

	if n := sess.ResetHostsStats([]string{ids[0], ids[1], "missing"}); n != 2 {
		t.Fatalf("expected 2 hosts reset, got %d", n)
	}
	if got := snapshots(); got != 1 {
		t.Fatalf("expected one snapshot for a batch reset, got %d", got)
	}
	sess.mu.Lock()
	if sess.hostIndex[ids[0]].item.SucceedCount != 0 || sess.hostIndex[ids[2]].item.SucceedCount != 1 {
		sess.mu.Unlock()
		t.Fatal("expected only the listed hosts to be reset")
	}
	sess.selectedHostID = ids[1]
	sess.mu.Unlock()

	if n := sess.RemoveHosts([]string{ids[0], ids[1], ids[1], "missing"}); n != 2 {
		t.Fatalf("expected 2 hosts removed, got %d", n)
	}
	if got := snapshots(); got != 1 {
		t.Fatalf("expected one snapshot for a batch remove, got %d", got)
	}
	if sess.HostCount() != 2 {
		t.Fatalf("expected 2 remaining hosts, got %d", sess.HostCount())
	}
	sess.mu.Lock()
	selected := sess.selectedHostID
	sess.mu.Unlock()
	if selected != ids[2] {
		t.Fatalf("expected selection to move to the first remaining host, got %q", selected)
	}

	if n := sess.RemoveHosts([]string{"missing"}); n != 0 || snapshots() != 0 {
		t.Fatal("expected no removal and no snapshot for unknown IDs")
	}
}
