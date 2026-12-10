package pinger

import (
	"fmt"
	"sync"

	"gitlab.com/nullfieldloop/pingwatch/internal/audit"
	"gitlab.com/nullfieldloop/pingwatch/internal/db"
)

type Manager struct {
	engine   *Engine
	database *db.DB
	auditor  *audit.Logger

	mu       sync.Mutex
	sessions map[string]*PingSession // key: userID + ":" + sessionID
}

func NewManager(engine *Engine, database *db.DB, auditor *audit.Logger) *Manager {
	return &Manager{
		engine:   engine,
		database: database,
		auditor:  auditor,
		sessions: make(map[string]*PingSession),
	}
}

// GetOrCreate returns the user's ping session for sessionID, creating it if needed.
// authSession is the hash of the login session the client connected with; it lets
// CloseAuthSession stop the ping session when that login is revoked.
func (m *Manager) GetOrCreate(userID, username, role, clientIP, sessionID, authSession string) (*PingSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := userID + ":" + sessionID
	if existing, ok := m.sessions[key]; ok {
		existing.ClientIP = clientIP
		existing.authSession = authSession
		return existing, nil
	}

	g := m.database.GetGuardrails()
	attachedCount := 0
	var oldestDetachedKey string
	var oldestDetached *PingSession
	for k, s := range m.sessions {
		if s.UserID != userID {
			continue
		}
		if s.IsAttached() {
			attachedCount++
		} else if oldestDetached == nil || s.DetachedAt().Before(oldestDetached.DetachedAt()) {
			oldestDetached = s
			oldestDetachedKey = k
		}
	}
	if attachedCount >= g.MaxSessionsPerUser {
		return nil, fmt.Errorf("maximum concurrent sessions (%d) reached for user", g.MaxSessionsPerUser)
	}
	// If detached grace-period sessions exist and total would exceed limit, evict the oldest detached one.
	if oldestDetached != nil {
		totalForUser := 0
		for _, s := range m.sessions {
			if s.UserID == userID {
				totalForUser++
			}
		}
		if totalForUser >= g.MaxSessionsPerUser {
			delete(m.sessions, oldestDetachedKey)
			go oldestDetached.ForceClose()
		}
	}

	sess := NewPingSession(sessionID, userID, username, role, clientIP, m.engine, m.database.GetGuardrails)
	sess.authSession = authSession
	m.sessions[key] = sess
	return sess, nil
}

// CloseUserSessions force-closes every ping session that belongs to userID.
func (m *Manager) CloseUserSessions(userID, reason string) {
	m.closeMatching(func(s *PingSession) bool { return s.UserID == userID }, reason)
}

// CloseAuthSession force-closes the ping sessions opened with the given login session
// (identified by its token hash). Other logins of the same user are left running.
func (m *Manager) CloseAuthSession(authSession, reason string) {
	if authSession == "" {
		return
	}
	m.closeMatching(func(s *PingSession) bool { return s.authSession == authSession }, reason)
}

func (m *Manager) closeMatching(match func(*PingSession) bool, reason string) {
	m.mu.Lock()
	toClose := make([]*PingSession, 0)
	for k, s := range m.sessions {
		if match(s) {
			toClose = append(toClose, s)
			delete(m.sessions, k)
		}
	}
	m.mu.Unlock()

	for _, sess := range toClose {
		sess.ForceClose()
		m.auditor.Record(sess.UserID, sess.Username, sess.Role, sess.ClientIP, "ping_stop", sess.ID, "Ping session closed ("+reason+")", map[string]any{
			"reason":     reason,
			"host_count": sess.HostCount(),
		})
	}
}

func (m *Manager) Remove(userID, sessionID, reason string) {
	m.mu.Lock()
	key := userID + ":" + sessionID
	sess, ok := m.sessions[key]
	if ok {
		delete(m.sessions, key)
	}
	m.mu.Unlock()

	if ok {
		sess.Stop()
		m.auditor.Record(sess.UserID, sess.Username, sess.Role, sess.ClientIP, "ping_stop", sess.ID, "Ping session closed ("+reason+")", map[string]any{
			"reason":     reason,
			"host_count": sess.HostCount(),
		})
	}
}

func (m *Manager) CloseAll() {
	m.mu.Lock()
	all := make([]*PingSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		all = append(all, s)
	}
	m.sessions = make(map[string]*PingSession)
	m.mu.Unlock()
	for _, s := range all {
		s.Stop()
	}
}
