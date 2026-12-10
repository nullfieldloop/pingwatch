package pinger

import (
	"net"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

func newTestMux(t *testing.T, seq int, dst string) (*ICMPMux, chan icmpReply) {
	t.Helper()
	m := &ICMPMux{mode: "raw", echoID: 0x1234, pending: map[uint32]*pendingEcho{}}
	ch := make(chan icmpReply, 1)
	m.pending[(uint32(m.echoID)<<16)|uint32(seq)] = &pendingEcho{sentAt: time.Now(), dst: net.ParseIP(dst), ch: ch}
	return m, ch
}

func received(ch chan icmpReply) (icmpReply, bool) {
	select {
	case r := <-ch:
		return r, true
	default:
		return icmpReply{}, false
	}
}

func TestEchoReplyMustComeFromTarget(t *testing.T) {
	m, ch := newTestMux(t, 5, "192.0.2.10")

	m.dispatch(m.echoID, 5, net.ParseIP("198.51.100.7"), net.ParseIP("198.51.100.7"), nil, "Succeeded", true)
	if _, ok := received(ch); ok {
		t.Fatal("reply from a different host must not complete the probe")
	}

	m.dispatch(m.echoID, 5, net.ParseIP("192.0.2.10"), net.ParseIP("192.0.2.10"), nil, "Succeeded", true)
	r, ok := received(ch)
	if !ok || !r.ok || r.replyIP != "192.0.2.10" {
		t.Fatalf("expected the target's reply to be delivered, got %+v ok=%v", r, ok)
	}
}

func TestICMPErrorMatchesQuotedDestination(t *testing.T) {
	quoted := func(dst string) []byte {
		echo, _ := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: 0x1234, Seq: 9, Data: []byte("pingwatch")}}).Marshal(nil)
		hdr := make([]byte, 20)
		hdr[0] = 0x45
		copy(hdr[16:20], net.ParseIP(dst).To4())
		return append(hdr, echo...)
	}
	router := net.ParseIP("203.0.113.1")

	m, ch := newTestMux(t, 9, "192.0.2.10")
	m.dispatchInnerV4(quoted("192.0.2.99"), router, nil, "TTL Expired")
	if _, ok := received(ch); ok {
		t.Fatal("an error quoting a different destination must not complete the probe")
	}

	m.dispatchInnerV4(quoted("192.0.2.10"), router, nil, "TTL Expired")
	r, ok := received(ch)
	if !ok || r.ok || r.status != "TTL Expired" || r.replyIP != "203.0.113.1" {
		t.Fatalf("expected the TTL-expired error to be delivered, got %+v ok=%v", r, ok)
	}
}
