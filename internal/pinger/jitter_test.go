package pinger

import (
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
