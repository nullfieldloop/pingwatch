package pinger

import (
	"context"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type icmpReply struct {
	replyIP string
	ttl     *int
	status  string
	ok      bool
	rtt     time.Duration
}

type pendingEcho struct {
	sentAt time.Time
	ch     chan icmpReply
}

type ICMPMux struct {
	mode    string // "raw" | "udp" | "exec"
	conn4   *icmp.PacketConn
	conn6   *icmp.PacketConn
	echoID  int
	seq     atomic.Uint32
	mu      sync.RWMutex
	pending map[uint32]*pendingEcho
	closed  atomic.Bool
}

func NewICMPMux() *ICMPMux {
	m := &ICMPMux{
		mode:    "exec",
		echoID:  os.Getpid() & 0xffff,
		pending: make(map[uint32]*pendingEcho),
	}

	if c4, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0"); err == nil {
		m.conn4 = c4
		m.mode = "raw"
		_ = c4.IPv4PacketConn().SetControlMessage(ipv4.FlagTTL, true)
		go m.readLoop4()
		if c6, err6 := icmp.ListenPacket("ip6:ipv6-icmp", "::"); err6 == nil {
			m.conn6 = c6
			_ = c6.IPv6PacketConn().SetControlMessage(ipv6.FlagHopLimit, true)
			go m.readLoop6()
		}
		return m
	}

	if c4, err := icmp.ListenPacket("udp4", "0.0.0.0"); err == nil {
		m.conn4 = c4
		m.mode = "udp"
		_ = c4.IPv4PacketConn().SetControlMessage(ipv4.FlagTTL, true)
		go m.readLoop4()
		if c6, err6 := icmp.ListenPacket("udp6", "::"); err6 == nil {
			m.conn6 = c6
			_ = c6.IPv6PacketConn().SetControlMessage(ipv6.FlagHopLimit, true)
			go m.readLoop6()
		}
		return m
	}

	return m
}

func (m *ICMPMux) Mode() string {
	return m.mode
}

func (m *ICMPMux) Close() {
	if m.closed.Swap(true) {
		return
	}
	if m.conn4 != nil {
		_ = m.conn4.Close()
	}
	if m.conn6 != nil {
		_ = m.conn6.Close()
	}
}

const (
	MinICMPPayloadSize     = 8
	MaxICMPPayloadSize     = 1472
	DefaultICMPPayloadSize = 32
)

func ClampPayloadSize(n int) int {
	if n <= 0 {
		return DefaultICMPPayloadSize
	}
	if n < MinICMPPayloadSize {
		return MinICMPPayloadSize
	}
	if n > MaxICMPPayloadSize {
		return MaxICMPPayloadSize
	}
	return n
}

func buildICMPPayload(size int) []byte {
	size = ClampPayloadSize(size)
	pattern := []byte("PINGWATCH")
	out := make([]byte, size)
	for i := 0; i < size; i++ {
		out[i] = pattern[i%len(pattern)]
	}
	return out
}

func (m *ICMPMux) Ping(ctx context.Context, ip net.IP, timeout time.Duration) ProbeResult {
	return m.PingWithPayload(ctx, ip, timeout, DefaultICMPPayloadSize)
}

func (m *ICMPMux) PingWithPayload(ctx context.Context, ip net.IP, timeout time.Duration, payloadSize int) ProbeResult {
	payloadSize = ClampPayloadSize(payloadSize)
	isV4 := ip.To4() != nil
	if m.mode == "exec" || (isV4 && m.conn4 == nil) || (!isV4 && m.conn6 == nil) {
		return execPingFallback(ctx, ip.String(), timeout, payloadSize)
	}

	seq := int(m.seq.Add(1) & 0xffff)
	if seq == 0 {
		seq = 1
	}
	key := (uint32(m.echoID) << 16) | uint32(seq)

	ch := make(chan icmpReply, 1)
	sentAt := time.Now()
	m.mu.Lock()
	m.pending[key] = &pendingEcho{sentAt: sentAt, ch: ch}
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		delete(m.pending, key)
		m.mu.Unlock()
	}()

	payload := buildICMPPayload(payloadSize)
	var msg icmp.Message
	var dst net.Addr
	var conn *icmp.PacketConn
	if isV4 {
		msg = icmp.Message{
			Type: ipv4.ICMPTypeEcho,
			Code: 0,
			Body: &icmp.Echo{ID: m.echoID, Seq: seq, Data: payload},
		}
		if m.mode == "udp" {
			dst = &net.UDPAddr{IP: ip}
		} else {
			dst = &net.IPAddr{IP: ip}
		}
		conn = m.conn4
	} else {
		msg = icmp.Message{
			Type: ipv6.ICMPTypeEchoRequest,
			Code: 0,
			Body: &icmp.Echo{ID: m.echoID, Seq: seq, Data: payload},
		}
		if m.mode == "udp" {
			dst = &net.UDPAddr{IP: ip}
		} else {
			dst = &net.IPAddr{IP: ip}
		}
		conn = m.conn6
	}

	wb, err := msg.Marshal(nil)
	if err != nil {
		return ProbeResult{ResolvedIP: ip.String(), Status: "Marshal error", Succeeded: false}
	}
	if _, err := conn.WriteTo(wb, dst); err != nil {
		return ProbeResult{ResolvedIP: ip.String(), Status: fmt.Sprintf("Send failed: %v", err), Succeeded: false}
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ProbeResult{ResolvedIP: ip.String(), Status: "Cancelled", Succeeded: false}
	case <-timer.C:
		return ProbeResult{ResolvedIP: ip.String(), Status: "Timed out", Succeeded: false}
	case rep := <-ch:
		ms := roundMs(rep.rtt)
		return ProbeResult{
			ResolvedIP: ip.String(),
			ReplyIP:    rep.replyIP,
			PingMs:     &ms,
			TTL:        rep.ttl,
			Status:     rep.status,
			Succeeded:  rep.ok,
		}
	}
}

func (m *ICMPMux) readLoop4() {
	buf := make([]byte, 1500)
	pconn := m.conn4.IPv4PacketConn()
	for !m.closed.Load() {
		n, cm, peer, err := pconn.ReadFrom(buf)
		if err != nil {
			if m.closed.Load() {
				return
			}
			continue
		}
		rm, err := icmp.ParseMessage(1, buf[:n])
		if err != nil {
			continue
		}
		var ttlPtr *int
		if cm != nil && cm.TTL > 0 {
			v := cm.TTL
			ttlPtr = &v
		}
		replyIP := addrIPString(peer)
		switch rm.Type {
		case ipv4.ICMPTypeEchoReply:
			if echo, ok := rm.Body.(*icmp.Echo); ok {
				if m.mode == "raw" && echo.ID != m.echoID {
					continue
				}
				m.dispatch(echo.ID, echo.Seq, replyIP, ttlPtr, "Succeeded", true)
			}
		case ipv4.ICMPTypeDestinationUnreachable:
			status := "Destination Unreachable"
			if rm.Code == 0 {
				status = "Destination Net Unreachable"
			} else if rm.Code == 1 {
				status = "Destination Host Unreachable"
			}
			if du, ok := rm.Body.(*icmp.DstUnreach); ok {
				m.dispatchInnerV4(du.Data, replyIP, ttlPtr, status)
			}
		case ipv4.ICMPTypeTimeExceeded:
			if te, ok := rm.Body.(*icmp.TimeExceeded); ok {
				m.dispatchInnerV4(te.Data, replyIP, ttlPtr, "TTL Expired")
			}
		}
	}
}

func (m *ICMPMux) dispatchInnerV4(data []byte, replyIP string, ttlPtr *int, status string) {
	if len(data) < 28 {
		return
	}
	ihl := int(data[0]&0x0f) * 4
	if len(data) < ihl+8 {
		return
	}
	inner, err := icmp.ParseMessage(1, data[ihl:])
	if err != nil {
		return
	}
	if echo, ok := inner.Body.(*icmp.Echo); ok {
		m.dispatch(echo.ID, echo.Seq, replyIP, ttlPtr, status, false)
	}
}

func (m *ICMPMux) readLoop6() {
	buf := make([]byte, 1500)
	pconn := m.conn6.IPv6PacketConn()
	for !m.closed.Load() {
		n, cm, peer, err := pconn.ReadFrom(buf)
		if err != nil {
			if m.closed.Load() {
				return
			}
			continue
		}
		rm, err := icmp.ParseMessage(58, buf[:n])
		if err != nil {
			continue
		}
		var ttlPtr *int
		if cm != nil && cm.HopLimit > 0 {
			v := cm.HopLimit
			ttlPtr = &v
		}
		replyIP := addrIPString(peer)
		if rm.Type == ipv6.ICMPTypeEchoReply {
			if echo, ok := rm.Body.(*icmp.Echo); ok {
				if m.mode == "raw" && echo.ID != m.echoID {
					continue
				}
				m.dispatch(echo.ID, echo.Seq, replyIP, ttlPtr, "Succeeded", true)
			}
		}
	}
}

func (m *ICMPMux) dispatch(id, seq int, replyIP string, ttl *int, status string, ok bool) {
	// In udp mode the kernel may rewrite echo.ID, so fall back to matching seq if exact key misses
	key := (uint32(id) << 16) | uint32(seq)
	m.mu.RLock()
	p := m.pending[key]
	if p == nil && m.mode == "udp" {
		key2 := (uint32(m.echoID) << 16) | uint32(seq)
		p = m.pending[key2]
	}
	m.mu.RUnlock()
	if p == nil {
		return
	}
	select {
	case p.ch <- icmpReply{replyIP: replyIP, ttl: ttl, status: status, ok: ok, rtt: time.Since(p.sentAt)}:
	default:
	}
}

func addrIPString(a net.Addr) string {
	switch v := a.(type) {
	case *net.IPAddr:
		return v.IP.String()
	case *net.UDPAddr:
		return v.IP.String()
	default:
		if a == nil {
			return ""
		}
		return a.String()
	}
}

func roundMs(d time.Duration) float64 {
	ms := float64(d.Microseconds()) / 1000.0
	return float64(int(ms*100+0.5)) / 100.0
}
