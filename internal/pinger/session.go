package pinger

import (
	"context"
	"fmt"
	"math"
	"net"
	"strings"
	"sync"
	"time"

	"gitlab.com/nullfieldloop/pingwatch/internal/db"
	"gitlab.com/nullfieldloop/pingwatch/internal/parser"
)

type hostState struct {
	item        HostItem
	sumPingMs   float64
	prevPingMs  *float64
	sumJitterMs float64
	jitterCount int64
	history     []PingRecord
	inFlight    bool
	inFlightGen uint64
	fromSubnet  bool
	ptrChecked  bool
}

type OutboundMsg struct {
	Type            string                  `json:"type"`
	SessionID       string                  `json:"session_id,omitempty"`
	Running         *bool                   `json:"running,omitempty"`
	Options         *PingOptions            `json:"options,omitempty"`
	Hosts           []HostItem              `json:"hosts,omitempty"`
	SelectedHostID  string                  `json:"selected_host_id,omitempty"`
	SelectedHistory []PingRecord            `json:"selected_history,omitempty"`
	HistoryDeltas   map[string][]PingRecord `json:"history_deltas,omitempty"`
	HostID          string                  `json:"host_id,omitempty"`
	Records         []PingRecord            `json:"records,omitempty"`
	ICMPMode        string                  `json:"icmp_mode,omitempty"`
	ParseSummary    string                  `json:"parse_summary,omitempty"`
	Code            string                  `json:"code,omitempty"`
	Message         string                  `json:"message,omitempty"`
}

type PingSession struct {
	ID       string
	UserID   string
	Username string
	Role     string
	ClientIP string

	// authSession is the token hash of the login this session was last attached with.
	// Guarded by Manager.mu.
	authSession string

	engine     *Engine
	guardrails func() db.Guardrails

	mu              sync.Mutex
	running         bool
	options         PingOptions
	hosts           []*hostState
	hostIndex       map[string]*hostState
	selectedHostID  string
	parseSummary    string
	listGen         uint64
	nextHostSeq     uint64
	nextRecID       int64
	runCancel       context.CancelFunc
	ptrCancel       context.CancelFunc
	graceTimer      *time.Timer
	dirtyHosts      map[string]struct{}
	pendingDeltas   map[string][]PingRecord
	clientID        uint64
	detachedAt      time.Time
	sendFn          func(OutboundMsg)
	closeFn         func()
	onGraceExpired  func()
}

func NewPingSession(id, userID, username, role, clientIP string, engine *Engine, guardrails func() db.Guardrails) *PingSession {
	return &PingSession{
		ID:            id,
		UserID:        userID,
		Username:      username,
		Role:          role,
		ClientIP:      clientIP,
		engine:        engine,
		guardrails:    guardrails,
		options:       DefaultPingOptions(),
		hosts:         make([]*hostState, 0),
		hostIndex:     make(map[string]*hostState),
		dirtyHosts:    make(map[string]struct{}),
		pendingDeltas: make(map[string][]PingRecord),
	}
}

func (s *PingSession) AttachClient(sendFn func(OutboundMsg), closeFn func()) (uint64, OutboundMsg) {
	s.mu.Lock()
	if s.graceTimer != nil {
		s.graceTimer.Stop()
		s.graceTimer = nil
	}
	prevClose := s.closeFn
	s.clientID++
	myID := s.clientID
	s.detachedAt = time.Time{}
	s.sendFn = sendFn
	s.closeFn = closeFn
	snap := s.snapshotLocked()
	s.mu.Unlock()

	if prevClose != nil {
		prevClose()
	}
	return myID, snap
}

func (s *PingSession) DetachClient(clientID uint64, onExpire func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.clientID != clientID {
		return
	}
	s.sendFn = nil
	s.closeFn = nil
	s.detachedAt = time.Now()
	s.onGraceExpired = onExpire
	grace := s.guardrails().DisconnectGraceSeconds
	if grace < 1 {
		grace = 30
	}
	if s.graceTimer != nil {
		s.graceTimer.Stop()
	}
	s.graceTimer = time.AfterFunc(time.Duration(grace)*time.Second, func() {
		s.mu.Lock()
		stillDetached := s.clientID == clientID && s.sendFn == nil
		s.mu.Unlock()
		if !stillDetached {
			return
		}
		s.Stop()
		if onExpire != nil {
			onExpire()
		}
	})
}

func (s *PingSession) IsAttached() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sendFn != nil
}

func (s *PingSession) DetachedAt() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.detachedAt
}

func (s *PingSession) ForceClose() {
	s.mu.Lock()
	if s.graceTimer != nil {
		s.graceTimer.Stop()
		s.graceTimer = nil
	}
	if s.ptrCancel != nil {
		s.ptrCancel()
		s.ptrCancel = nil
	}
	s.clientID++
	closeFn := s.closeFn
	s.sendFn = nil
	s.closeFn = nil
	s.mu.Unlock()

	s.Stop()
	if closeFn != nil {
		closeFn()
	}
}

func hostTargetKey(protocol, hostName string, port int, targetURL string) string {
	return fmt.Sprintf("%s|%s|%d|%s", strings.ToLower(protocol), strings.ToLower(strings.TrimSpace(hostName)), port, targetURL)
}

func (s *PingSession) SetHosts(raw string, autoGroupCIDR *bool) (parser.ParseResult, error) {
	g := s.guardrails()
	s.mu.Lock()
	autoGrp := s.options.AutoGroupCIDR
	if autoGroupCIDR != nil {
		autoGrp = *autoGroupCIDR
		s.options.AutoGroupCIDR = autoGrp
	}
	s.mu.Unlock()

	parsed, err := parser.ParseHostList(raw, g.MaxHostsPerSession, autoGrp)
	if err != nil {
		return parser.ParseResult{}, err
	}

	s.mu.Lock()
	wasRunning := s.running
	if s.ptrCancel != nil {
		s.ptrCancel()
		s.ptrCancel = nil
	}
	s.listGen++

	existingByKey := make(map[string]*hostState, len(s.hosts))
	for _, prev := range s.hosts {
		k := hostTargetKey(prev.item.Protocol, prev.item.HostName, prev.item.Port, prev.item.URL)
		existingByKey[k] = prev
	}
	prevSelectedID := s.selectedHostID

	s.hosts = make([]*hostState, 0, len(parsed.Targets))
	s.hostIndex = make(map[string]*hostState, len(parsed.Targets))
	for _, t := range parsed.Targets {
		k := hostTargetKey(t.Protocol, t.HostName, t.Port, t.URL)
		if prev, ok := existingByKey[k]; ok {
			prev.item.Description = t.Description
			prev.item.Group = t.Group
			prev.item.URL = t.URL
			prev.fromSubnet = t.FromSubnet
			prev.inFlight = false
			s.hosts = append(s.hosts, prev)
			s.hostIndex[prev.item.ID] = prev
			continue
		}

		s.nextHostSeq++
		id := fmt.Sprintf("h-%d-%s-%s-%d", s.nextHostSeq, t.Protocol, t.HostName, t.Port)
		ipAddr := ""
		if net.ParseIP(t.HostName) != nil {
			ipAddr = t.HostName
		}
		hs := &hostState{
			item: HostItem{
				ID:          id,
				HostName:    t.HostName,
				IPAddress:   ipAddr,
				Description: t.Description,
				Group:       t.Group,
				Protocol:    t.Protocol,
				Port:        t.Port,
				URL:         t.URL,
				LastStatus:  "Ready",
			},
			fromSubnet: t.FromSubnet,
			history:    make([]PingRecord, 0, 64),
		}
		s.hosts = append(s.hosts, hs)
		s.hostIndex[id] = hs
	}
	s.parseSummary = parsed.Summary
	if prevSelectedID != "" {
		if _, ok := s.hostIndex[prevSelectedID]; ok {
			s.selectedHostID = prevSelectedID
		} else if len(s.hosts) > 0 {
			s.selectedHostID = s.hosts[0].item.ID
		} else {
			s.selectedHostID = ""
		}
	} else if len(s.hosts) > 0 {
		s.selectedHostID = s.hosts[0].item.ID
	} else {
		s.selectedHostID = ""
	}
	s.dirtyHosts = make(map[string]struct{})
	s.pendingDeltas = make(map[string][]PingRecord)
	send := s.sendFn
	var snap OutboundMsg
	if send != nil {
		snap = s.snapshotLocked()
	}
	s.mu.Unlock()

	if send != nil {
		send(snap)
	}
	if wasRunning {
		s.Stop()
		s.Start()
	}
	s.triggerReverseLookups()
	return parsed, nil
}

func (s *PingSession) SetOptions(opts PingOptions) {
	g := s.guardrails()
	if opts.IntervalMs < g.MinIntervalMs {
		opts.IntervalMs = g.MinIntervalMs
	}
	if opts.TimeoutMs < 200 {
		opts.TimeoutMs = 200
	}
	if opts.TimeoutMs > 30000 {
		opts.TimeoutMs = 30000
	}
	if opts.HistoryBuffer < 10 {
		opts.HistoryBuffer = 10
	}
	if opts.HistoryBuffer > g.MaxHistoryPerHost {
		opts.HistoryBuffer = g.MaxHistoryPerHost
	}
	if opts.IPVersion == "" {
		opts.IPVersion = "auto"
	}
	opts.PayloadSize = ClampPayloadSize(opts.PayloadSize)

	s.mu.Lock()
	wasRunning := s.running
	s.options = opts
	if !opts.ReverseDNS && s.ptrCancel != nil {
		s.ptrCancel()
		s.ptrCancel = nil
	}
	send := s.sendFn
	var snap OutboundMsg
	if send != nil {
		snap = s.snapshotLocked()
	}
	s.mu.Unlock()

	if send != nil {
		send(snap)
	}
	if wasRunning {
		s.Stop()
		s.Start()
	}
	if opts.ReverseDNS {
		s.triggerReverseLookups()
	}
}

func (s *PingSession) SelectHost(hostID string) {
	s.mu.Lock()
	s.selectedHostID = hostID
	var recs []PingRecord
	if hs, ok := s.hostIndex[hostID]; ok {
		recs = make([]PingRecord, len(hs.history))
		copy(recs, hs.history)
	} else {
		recs = []PingRecord{}
	}
	send := s.sendFn
	s.mu.Unlock()

	if send != nil {
		send(OutboundMsg{
			Type:    "host_history",
			HostID:  hostID,
			Records: recs,
		})
	}
}

func resetHostState(hs *hostState) {
	hs.item.SucceedCount = 0
	hs.item.FailedCount = 0
	hs.item.ConsecutiveFailed = 0
	hs.item.MaxConsecutiveFailed = 0
	hs.item.MaxConsecutiveFailedTime = nil
	hs.item.FailedPercent = 0
	hs.item.AvgPingMs = nil
	hs.item.MinPingMs = nil
	hs.item.MaxPingMs = nil
	hs.item.JitterMs = nil
	hs.item.LastPingMs = nil
	hs.item.LastTTL = nil
	hs.item.LastStatus = "Ready"
	hs.item.LastSucceeded = nil
	hs.item.LastSucceedOn = nil
	hs.item.LastFailedOn = nil
	hs.sumPingMs = 0
	hs.prevPingMs = nil
	hs.sumJitterMs = 0
	hs.jitterCount = 0
}

func (s *PingSession) ResetStats() {
	s.mu.Lock()
	for _, hs := range s.hosts {
		resetHostState(hs)
	}
	send := s.sendFn
	var snap OutboundMsg
	if send != nil {
		snap = s.snapshotLocked()
	}
	s.mu.Unlock()
	if send != nil {
		send(snap)
	}
}

func (s *PingSession) ResetHostStats(hostID string) {
	s.ResetHostsStats([]string{hostID})
}

// ResetHostsStats clears statistics and history for every listed host and sends a
// single snapshot, so batch actions don't flood the client's outbound queue.
// It returns how many hosts were found.
func (s *PingSession) ResetHostsStats(hostIDs []string) int {
	s.mu.Lock()
	n := 0
	for _, id := range hostIDs {
		hs, ok := s.hostIndex[id]
		if !ok {
			continue
		}
		resetHostState(hs)
		hs.history = hs.history[:0]
		n++
	}
	if n == 0 {
		s.mu.Unlock()
		return 0
	}
	send := s.sendFn
	var snap OutboundMsg
	if send != nil {
		snap = s.snapshotLocked()
	}
	s.mu.Unlock()
	if send != nil {
		send(snap)
	}
	return n
}

func (s *PingSession) RemoveHost(hostID string) bool {
	return s.RemoveHosts([]string{hostID}) == 1
}

// RemoveHosts removes every listed host and sends a single snapshot. It returns
// how many hosts were removed.
func (s *PingSession) RemoveHosts(hostIDs []string) int {
	s.mu.Lock()
	remove := make(map[string]struct{}, len(hostIDs))
	for _, id := range hostIDs {
		if _, ok := s.hostIndex[id]; !ok {
			continue
		}
		remove[id] = struct{}{}
		delete(s.hostIndex, id)
		delete(s.dirtyHosts, id)
		delete(s.pendingDeltas, id)
	}
	if len(remove) == 0 {
		s.mu.Unlock()
		return 0
	}
	filtered := make([]*hostState, 0, len(s.hosts)-len(remove))
	for _, hs := range s.hosts {
		if _, gone := remove[hs.item.ID]; !gone {
			filtered = append(filtered, hs)
		}
	}
	s.hosts = filtered
	if _, gone := remove[s.selectedHostID]; gone {
		if len(s.hosts) > 0 {
			s.selectedHostID = s.hosts[0].item.ID
		} else {
			s.selectedHostID = ""
		}
	}
	send := s.sendFn
	var snap OutboundMsg
	if send != nil {
		snap = s.snapshotLocked()
	}
	s.mu.Unlock()
	if send != nil {
		send(snap)
	}
	return len(remove)
}

func (s *PingSession) ClearHistory(hostID string) {
	s.mu.Lock()
	if hostID != "" {
		if hs, ok := s.hostIndex[hostID]; ok {
			hs.history = hs.history[:0]
		}
	} else {
		for _, hs := range s.hosts {
			hs.history = hs.history[:0]
		}
	}
	send := s.sendFn
	var snap OutboundMsg
	if send != nil {
		snap = s.snapshotLocked()
	}
	s.mu.Unlock()
	if send != nil {
		send(snap)
	}
}

func (s *PingSession) Start() bool {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return false
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.runCancel = cancel
	s.running = true
	interval := time.Duration(s.options.IntervalMs) * time.Millisecond
	if minMs := s.guardrails().MinIntervalMs; interval < time.Duration(minMs)*time.Millisecond {
		interval = time.Duration(minMs) * time.Millisecond
	}
	r := true
	send := s.sendFn
	summary := s.parseSummary
	s.mu.Unlock()

	if send != nil {
		send(OutboundMsg{Type: "status", Running: &r, ParseSummary: summary, ICMPMode: s.engine.ICMPMode()})
	}
	go s.runLoop(ctx, interval)
	go s.flushLoop(ctx)
	return true
}

func (s *PingSession) Stop() bool {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return false
	}
	s.running = false
	if s.runCancel != nil {
		s.runCancel()
		s.runCancel = nil
	}
	r := false
	send := s.sendFn
	summary := s.parseSummary
	s.mu.Unlock()

	if send != nil {
		send(OutboundMsg{Type: "status", Running: &r, ParseSummary: summary, ICMPMode: s.engine.ICMPMode()})
	}
	return true
}

func (s *PingSession) HostCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.hosts)
}

func (s *PingSession) HostSummaryList(limit int) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, min(len(s.hosts), limit))
	for i, h := range s.hosts {
		if i >= limit {
			break
		}
		if h.item.Protocol == "tcp" {
			out = append(out, fmt.Sprintf("%s:%d", h.item.HostName, h.item.Port))
		} else if (h.item.Protocol == "http" || h.item.Protocol == "https") && h.item.URL != "" {
			out = append(out, h.item.URL)
		} else {
			out = append(out, h.item.HostName)
		}
	}
	return out
}

func (s *PingSession) runLoop(ctx context.Context, interval time.Duration) {
	maxConc := s.guardrails().MaxConcurrentProbesPerSession
	if maxConc < 1 {
		maxConc = 64
	}
	sem := make(chan struct{}, maxConc)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	go s.probeAll(ctx, sem)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			go s.probeAll(ctx, sem)
		}
	}
}

func (s *PingSession) probeAll(ctx context.Context, sem chan struct{}) {
	type queued struct {
		item    HostItem
		gen     uint64
		listGen uint64
	}
	s.mu.Lock()
	curListGen := s.listGen
	toProbe := make([]queued, 0, len(s.hosts))
	for _, hs := range s.hosts {
		if hs.inFlight {
			continue
		}
		hs.inFlight = true
		hs.inFlightGen++
		toProbe = append(toProbe, queued{item: hs.item, gen: hs.inFlightGen, listGen: curListGen})
	}
	opts := s.options
	s.mu.Unlock()

	for _, q := range toProbe {
		if ctx.Err() != nil {
			s.clearInFlight(q.item.ID, q.gen, q.listGen)
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			s.clearInFlight(q.item.ID, q.gen, q.listGen)
			return
		}
		go func(target HostItem, gen, listGen uint64) {
			defer func() {
				<-sem
				s.clearInFlight(target.ID, gen, listGen)
			}()
			sentOn := time.Now().UTC().Format(time.RFC3339Nano)
			g := s.guardrails()
			res := s.engine.ProbeWithURL(ctx, target.HostName, target.Protocol, target.Port, target.URL, opts, IPPolicy{
				AllowedCIDRs: g.AllowedCIDRs,
				BlockedCIDRs: g.BlockedCIDRs,
			})
			if ctx.Err() != nil {
				return
			}
			s.recordProbeForGen(listGen, target.ID, sentOn, res)
		}(q.item, q.gen, q.listGen)
	}
}

type ptrJob struct {
	id string
	ip string
}

func (s *PingSession) triggerReverseLookups() {
	s.mu.Lock()
	if !s.options.ReverseDNS || len(s.hosts) == 0 {
		s.mu.Unlock()
		return
	}
	jobs := make([]ptrJob, 0, len(s.hosts))
	for _, hs := range s.hosts {
		if hs.ptrChecked {
			continue
		}
		if net.ParseIP(hs.item.HostName) == nil {
			continue
		}
		hs.ptrChecked = true
		jobs = append(jobs, ptrJob{id: hs.item.ID, ip: hs.item.HostName})
	}
	if len(jobs) == 0 {
		s.mu.Unlock()
		return
	}
	if s.ptrCancel != nil {
		s.ptrCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.ptrCancel = cancel
	listGen := s.listGen
	s.mu.Unlock()

	go s.runReverseLookups(ctx, listGen, jobs)
}

func (s *PingSession) runReverseLookups(ctx context.Context, listGen uint64, jobs []ptrJob) {
	g := s.guardrails()
	workers := len(jobs)
	if workers > 16 {
		workers = 16
	}
	jobCh := make(chan ptrJob, len(jobs))
	for _, j := range jobs {
		jobCh <- j
	}
	close(jobCh)

	notifyCh := make(chan struct{}, 1)
	doneCh := make(chan struct{})
	flushDone := make(chan struct{})

	go func() {
		defer close(flushDone)
		for {
			select {
			case <-ctx.Done():
				return
			case <-doneCh:
				s.flushPending()
				return
			case <-notifyCh:
				timer := time.NewTimer(120 * time.Millisecond)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-doneCh:
					timer.Stop()
					s.flushPending()
					return
				case <-timer.C:
					s.flushPending()
				}
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for j := range jobCh {
				if ctx.Err() != nil {
					return
				}
				ip := net.ParseIP(j.ip)
				if !CheckIPAllowed(ip, g.AllowedCIDRs, g.BlockedCIDRs) {
					continue
				}
				name := s.engine.ReverseLookup(ctx, j.ip)
				if name == "" || ctx.Err() != nil {
					continue
				}
				s.mu.Lock()
				updated := false
				if s.listGen == listGen {
					if hs, ok := s.hostIndex[j.id]; ok && hs.item.ResolvedHost != name {
						hs.item.ResolvedHost = name
						s.dirtyHosts[j.id] = struct{}{}
						updated = true
					}
				}
				s.mu.Unlock()
				if updated {
					select {
					case notifyCh <- struct{}{}:
					default:
					}
				}
			}
		}()
	}

	wg.Wait()
	close(doneCh)
	<-flushDone
}

func (s *PingSession) clearInFlight(hostID string, gen, listGen uint64) {
	s.mu.Lock()
	if s.listGen == listGen {
		if hs, ok := s.hostIndex[hostID]; ok && hs.inFlightGen == gen {
			hs.inFlight = false
		}
	}
	s.mu.Unlock()
}

func (s *PingSession) recordProbe(hostID, sentOn string, res ProbeResult) {
	s.mu.Lock()
	lg := s.listGen
	s.mu.Unlock()
	s.recordProbeForGen(lg, hostID, sentOn, res)
}

func (s *PingSession) recordProbeForGen(listGen uint64, hostID, sentOn string, res ProbeResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listGen != listGen {
		return
	}
	hs, ok := s.hostIndex[hostID]
	if !ok {
		return
	}

	if res.ResolvedIP != "" {
		hs.item.IPAddress = res.ResolvedIP
	}
	if res.ReplyIP != "" {
		hs.item.ReplyIP = res.ReplyIP
	}
	hs.item.LastStatus = res.Status
	succ := res.Succeeded
	hs.item.LastSucceeded = &succ
	hs.item.LastPingMs = res.PingMs
	hs.item.LastTTL = res.TTL

	if res.Succeeded {
		hs.item.SucceedCount++
		hs.item.ConsecutiveFailed = 0
		t := sentOn
		hs.item.LastSucceedOn = &t
		if res.PingMs != nil {
			ms := *res.PingMs
			hs.sumPingMs += ms
			avg := math.Round((hs.sumPingMs/float64(hs.item.SucceedCount))*100) / 100
			hs.item.AvgPingMs = &avg
			if hs.item.MinPingMs == nil || ms < *hs.item.MinPingMs {
				v := ms
				hs.item.MinPingMs = &v
			}
			if hs.item.MaxPingMs == nil || ms > *hs.item.MaxPingMs {
				v := ms
				hs.item.MaxPingMs = &v
			}
			if hs.prevPingMs != nil {
				diff := math.Abs(ms - *hs.prevPingMs)
				hs.sumJitterMs += diff
				hs.jitterCount++
				jit := math.Round((hs.sumJitterMs/float64(hs.jitterCount))*100) / 100
				hs.item.JitterMs = &jit
			}
			prev := ms
			hs.prevPingMs = &prev
		}
	} else {
		hs.item.FailedCount++
		hs.item.ConsecutiveFailed++
		t := sentOn
		hs.item.LastFailedOn = &t
		if hs.item.ConsecutiveFailed > hs.item.MaxConsecutiveFailed {
			hs.item.MaxConsecutiveFailed = hs.item.ConsecutiveFailed
			hs.item.MaxConsecutiveFailedTime = &t
		}
	}

	total := hs.item.SucceedCount + hs.item.FailedCount
	if total > 0 {
		hs.item.FailedPercent = math.Round((float64(hs.item.FailedCount)/float64(total))*10000) / 100
	}

	s.nextRecID++
	rec := PingRecord{
		ID:        s.nextRecID,
		HostID:    hostID,
		SentOn:    sentOn,
		ReplyIP:   res.ReplyIP,
		PingMs:    res.PingMs,
		TTL:       res.TTL,
		Status:    res.Status,
		Succeeded: res.Succeeded,
	}
	hs.history = append(hs.history, rec)
	maxHist := s.options.HistoryBuffer
	if maxHist < 10 {
		maxHist = 500
	}
	if len(hs.history) > maxHist {
		hs.history = hs.history[len(hs.history)-maxHist:]
	}

	s.dirtyHosts[hostID] = struct{}{}
	if hostID == s.selectedHostID {
		s.pendingDeltas[hostID] = append(s.pendingDeltas[hostID], rec)
	}
}

func (s *PingSession) flushLoop(ctx context.Context) {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.flushPending()
		}
	}
}

func (s *PingSession) flushPending() {
	s.mu.Lock()
	if s.sendFn == nil || (len(s.dirtyHosts) == 0 && len(s.pendingDeltas) == 0) {
		s.mu.Unlock()
		return
	}
	hosts := make([]HostItem, 0, len(s.dirtyHosts))
	for id := range s.dirtyHosts {
		if hs, ok := s.hostIndex[id]; ok {
			hosts = append(hosts, hs.item)
		}
	}
	deltas := s.pendingDeltas
	s.dirtyHosts = make(map[string]struct{})
	s.pendingDeltas = make(map[string][]PingRecord)
	r := s.running
	send := s.sendFn
	s.mu.Unlock()

	send(OutboundMsg{
		Type:          "batch_update",
		Running:       &r,
		Hosts:         hosts,
		HistoryDeltas: deltas,
	})
}

func (s *PingSession) snapshotLocked() OutboundMsg {
	items := make([]HostItem, len(s.hosts))
	for i, hs := range s.hosts {
		items[i] = hs.item
	}
	var selHist []PingRecord
	if hs, ok := s.hostIndex[s.selectedHostID]; ok {
		selHist = make([]PingRecord, len(hs.history))
		copy(selHist, hs.history)
	} else {
		selHist = []PingRecord{}
	}
	opts := s.options
	r := s.running
	return OutboundMsg{
		Type:            "state_snapshot",
		SessionID:       s.ID,
		Running:         &r,
		Options:         &opts,
		Hosts:           items,
		SelectedHostID:  s.selectedHostID,
		SelectedHistory: selHist,
		ICMPMode:        s.engine.ICMPMode(),
		ParseSummary:    s.parseSummary,
	}
}
