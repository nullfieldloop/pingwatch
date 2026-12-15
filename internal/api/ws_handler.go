package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"gitlab.com/nullfieldloop/pingwatch/internal/auth"
	"gitlab.com/nullfieldloop/pingwatch/internal/crypto"
	"gitlab.com/nullfieldloop/pingwatch/internal/pinger"
)

var wsUpgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 16384,
	CheckOrigin: func(r *http.Request) bool {
		return auth.SameOrigin(r.Header.Get("Origin"), r.Host)
	},
}

type wsInbound struct {
	Type          string              `json:"type"`
	RawHosts      string              `json:"raw_hosts"`
	AutoGroupCIDR *bool               `json:"auto_group_cidr"`
	Options       *pinger.PingOptions `json:"options"`
	HostID        string              `json:"host_id"`
	// HostIDs lets reset_host_stats and remove_host act on several hosts with one
	// message (and one snapshot back), e.g. from the table's multi-row context menu.
	HostIDs []string `json:"host_ids"`
}

// targetHostIDs returns the host IDs a per-host message applies to.
func (in wsInbound) targetHostIDs() []string {
	ids := make([]string, 0, len(in.HostIDs)+1)
	if in.HostID != "" {
		ids = append(ids, in.HostID)
	}
	for _, id := range in.HostIDs {
		if id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

func (s *Server) handleWSSession(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	clientIP := auth.ClientIP(r, s.cfg.TrustProxyHeaders)
	sessionID := strings.TrimSpace(r.URL.Query().Get("sessionId"))
	if sessionID == "" {
		sessionID = uuid.NewString()
	}

	var authCookieVal, authSession string
	if c, err := r.Cookie(auth.SessionCookieName); err == nil {
		authCookieVal = c.Value
		authSession = crypto.HashToken(c.Value)
	}

	sess, err := s.sessions.GetOrCreate(user.ID, user.Username, user.Role, clientIP, sessionID, authSession)
	if err != nil {
		writeError(w, http.StatusTooManyRequests, err.Error())
		return
	}

	conn, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	done := make(chan struct{})
	var closeOnce sync.Once
	closeConn := func() {
		closeOnce.Do(func() {
			close(done)
			_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
			_ = conn.Close()
		})
	}
	defer closeConn()

	// Bounded non-blocking outbound queue + dedicated writer goroutine so slow/stalled
	// clients never block PingSession mutexes or ping ticks.
	const wsOutboundBuffer = 64
	outCh := make(chan pinger.OutboundMsg, wsOutboundBuffer)
	sendMsg := func(msg pinger.OutboundMsg) {
		select {
		case <-done:
			return
		case outCh <- msg:
			return
		default:
			// Outbound queue saturated: disconnect slow/stalled client cleanly.
			closeConn()
		}
	}

	clientID, snapshot := sess.AttachClient(sendMsg, closeConn)
	sendMsg(snapshot)

	defer sess.DetachClient(clientID, func() {
		s.sessions.Remove(user.ID, sessionID, "disconnect_timeout")
	})

	// Keepalive ping/pong (prevents reverse-proxy idle timeouts) + periodic auth re-validation.
	const pongWait = 65 * time.Second
	const pingPeriod = 25 * time.Second
	const writeWait = 10 * time.Second
	_ = conn.SetReadDeadline(time.Now().Add(pongWait))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(pongWait))
		return nil
	})

	go func() {
		ticker := time.NewTicker(pingPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case msg := <-outCh:
				_ = conn.SetWriteDeadline(time.Now().Add(writeWait))
				if err := conn.WriteJSON(msg); err != nil {
					closeConn()
					return
				}
			case <-ticker.C:
				if authCookieVal != "" {
					if _, err := s.authSvc.ValidateSession(authCookieVal); err != nil {
						closeConn()
						return
					}
				}
				_ = conn.SetWriteDeadline(time.Now().Add(writeWait))
				if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
					closeConn()
					return
				}
			}
		}
	}()

	conn.SetReadLimit(512 * 1024)
	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(pongWait))
		var in wsInbound
		if err := json.Unmarshal(data, &in); err != nil {
			sendMsg(pinger.OutboundMsg{Type: "error", Code: "bad_json", Message: "Invalid WebSocket JSON payload"})
			continue
		}

		switch in.Type {
		case "set_hosts":
			parsed, err := sess.SetHosts(in.RawHosts, in.AutoGroupCIDR)
			if err != nil {
				sendMsg(pinger.OutboundMsg{Type: "error", Code: "parse_error", Message: err.Error()})
				continue
			}
			s.auditor.Record(user.ID, user.Username, user.Role, clientIP, "ping_hosts_set", sessionID, "Updated host list: "+parsed.Summary, map[string]any{
				"host_count": len(parsed.Targets),
				"sample":     sess.HostSummaryList(20),
			})
		case "start":
			if sess.Start() {
				s.auditor.Record(user.ID, user.Username, user.Role, clientIP, "ping_start", sessionID, "Started pinging", map[string]any{
					"host_count": sess.HostCount(),
					"sample":     sess.HostSummaryList(20),
				})
			}
		case "stop":
			if sess.Stop() {
				s.auditor.Record(user.ID, user.Username, user.Role, clientIP, "ping_stop", sessionID, "Stopped pinging (user action)", map[string]any{
					"host_count": sess.HostCount(),
				})
			}
		case "reset_stats":
			sess.ResetStats()
		case "reset_host_stats":
			if ids := in.targetHostIDs(); len(ids) > 0 {
				sess.ResetHostsStats(ids)
			}
		case "remove_host":
			if ids := in.targetHostIDs(); len(ids) > 0 {
				sess.RemoveHosts(ids)
			}
		case "clear_history":
			sess.ClearHistory(in.HostID)
		case "set_options":
			if in.Options != nil {
				sess.SetOptions(*in.Options)
			}
		case "select_host":
			sess.SelectHost(in.HostID)
		default:
			sendMsg(pinger.OutboundMsg{Type: "error", Code: "unknown_type", Message: "Unknown message type: " + in.Type})
		}
	}
}
