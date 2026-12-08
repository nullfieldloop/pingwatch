package pinger

import (
	"testing"

	"gitlab.com/nullfieldloop/pingwatch/internal/db"
)

func TestSetHosts_PreservesStatsForUnchangedTargets(t *testing.T) {
	eng := NewEngine()
	defer eng.Close()

	sess := NewPingSession("sess-preserve", "u1", "admin", "admin", "127.0.0.1", eng, func() db.Guardrails {
		return db.DefaultGuardrails()
	})
	defer sess.Stop()

	if _, err := sess.SetHosts("127.0.0.1 Loopback\n8.8.8.8 Google DNS", nil); err != nil {
		t.Fatalf("initial SetHosts: %v", err)
	}
	loopID := sess.hosts[0].item.ID
	ms := 4.5
	sess.recordProbe(loopID, "2026-11-24T00:00:00Z", ProbeResult{
		ResolvedIP: "127.0.0.1",
		ReplyIP:    "127.0.0.1",
		PingMs:     &ms,
		Status:     "Succeeded",
		Succeeded:  true,
	})

	// Edit host list: update description on 127.0.0.1, remove 8.8.8.8, add 1.1.1.1
	if _, err := sess.SetHosts("#Core\n127.0.0.1 Updated Loopback\n1.1.1.1 Cloudflare", nil); err != nil {
		t.Fatalf("updated SetHosts: %v", err)
	}

	if sess.HostCount() != 2 {
		t.Fatalf("expected 2 hosts, got %d", sess.HostCount())
	}

	sess.mu.Lock()
	hs := sess.hosts[0]
	gotID := hs.item.ID
	gotSucc := hs.item.SucceedCount
	gotDesc := hs.item.Description
	gotGroup := hs.item.Group
	gotHistLen := len(hs.history)
	newHost := sess.hosts[1].item
	sess.mu.Unlock()

	if gotID != loopID {
		t.Fatalf("expected preserved host ID %q, got %q", loopID, gotID)
	}
	if gotSucc != 1 || gotHistLen != 1 {
		t.Fatalf("expected preserved stats (succeed=1, hist=1), got succeed=%d hist=%d", gotSucc, gotHistLen)
	}
	if gotDesc != "Updated Loopback" || gotGroup != "Core" {
		t.Fatalf("expected updated metadata (desc='Updated Loopback', group='Core'), got desc=%q group=%q", gotDesc, gotGroup)
	}
	if newHost.SucceedCount != 0 || newHost.HostName != "1.1.1.1" {
		t.Fatalf("expected fresh state for new host 1.1.1.1, got %+v", newHost)
	}
}

func TestSession_SendFnCalledWithoutHoldingMutex(t *testing.T) {
	eng := NewEngine()
	defer eng.Close()

	sess := NewPingSession("sess-lockfree", "u1", "admin", "admin", "127.0.0.1", eng, func() db.Guardrails {
		return db.DefaultGuardrails()
	})
	defer sess.Stop()

	// If PingSession holds s.mu while calling sendFn, calling sess.HostCount()
	// inside sendFn will deadlock immediately.
	calls := 0
	sess.AttachClient(func(msg OutboundMsg) {
		calls++
		_ = sess.HostCount()
	}, func() {})

	if _, err := sess.SetHosts("127.0.0.1 Local", nil); err != nil {
		t.Fatalf("SetHosts: %v", err)
	}
	sess.SetOptions(DefaultPingOptions())
	sess.ResetStats()
	sess.ClearHistory("")
	sess.SelectHost(sess.hosts[0].item.ID)
	sess.ResetHostStats(sess.hosts[0].item.ID)
	sess.RemoveHost(sess.hosts[0].item.ID)

	if calls < 7 {
		t.Fatalf("expected at least 7 lock-free sendFn callbacks, got %d", calls)
	}
}
