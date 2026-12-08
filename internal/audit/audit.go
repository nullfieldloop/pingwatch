package audit

import (
	"encoding/json"
	"strings"
	"time"

	"gitlab.com/nullfieldloop/pingwatch/internal/db"
)

type Entry struct {
	ID          int64  `json:"id"`
	Timestamp   string `json:"timestamp"`
	UserID      string `json:"user_id"`
	Username    string `json:"username"`
	Role        string `json:"role"`
	ClientIP    string `json:"client_ip"`
	Action      string `json:"action"`
	SessionID   string `json:"session_id"`
	Summary     string `json:"summary"`
	DetailsJSON string `json:"details_json"`
}

type QueryFilter struct {
	Query    string
	Username string
	Action   string
	From     string
	To       string
	Page     int
	Limit    int
}

type Logger struct {
	db *db.DB
}

func NewLogger(database *db.DB) *Logger {
	return &Logger{db: database}
}

func (l *Logger) Record(userID, username, role, clientIP, action, sessionID, summary string, details any) {
	detailsStr := "{}"
	if details != nil {
		if b, err := json.Marshal(details); err == nil {
			detailsStr = string(b)
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, _ = l.db.Exec(
		`INSERT INTO audit_logs (timestamp, user_id, username, role, client_ip, action, session_id, summary, details_json)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		now, userID, username, role, clientIP, action, sessionID, summary, detailsStr,
	)
}

func (l *Logger) Query(f QueryFilter) ([]Entry, int, error) {
	if f.Page < 1 {
		f.Page = 1
	}
	if f.Limit < 1 || f.Limit > 500 {
		f.Limit = 50
	}

	where := []string{"1=1"}
	args := []any{}
	if f.Username != "" {
		where = append(where, "username LIKE ?")
		args = append(args, "%"+f.Username+"%")
	}
	if f.Action != "" {
		where = append(where, "action = ?")
		args = append(args, f.Action)
	}
	if f.From != "" {
		where = append(where, "timestamp >= ?")
		args = append(args, f.From)
	}
	if f.To != "" {
		where = append(where, "timestamp <= ?")
		args = append(args, f.To)
	}
	if f.Query != "" {
		where = append(where, "(username LIKE ? OR summary LIKE ? OR details_json LIKE ? OR client_ip LIKE ?)")
		q := "%" + f.Query + "%"
		args = append(args, q, q, q, q)
	}
	whereSQL := strings.Join(where, " AND ")

	var total int
	if err := l.db.QueryRow("SELECT COUNT(*) FROM audit_logs WHERE "+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	offset := (f.Page - 1) * f.Limit
	rows, err := l.db.Query(
		"SELECT id, timestamp, user_id, username, role, client_ip, action, session_id, summary, details_json FROM audit_logs WHERE "+whereSQL+" ORDER BY id DESC LIMIT ? OFFSET ?",
		append(args, f.Limit, offset)...,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	items := make([]Entry, 0)
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.UserID, &e.Username, &e.Role, &e.ClientIP, &e.Action, &e.SessionID, &e.Summary, &e.DetailsJSON); err != nil {
			return nil, 0, err
		}
		items = append(items, e)
	}
	return items, total, nil
}

// SanitizeCSVCell neutralizes spreadsheet formula injection (CSV injection) by
// prefixing cells starting with '=', '+', '-', '@', tab, or CR with a single quote.
func SanitizeCSVCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func (l *Logger) PurgeOlderThan(days int) (int64, error) {
	if days <= 0 {
		return 0, nil
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -days).Format(time.RFC3339)
	res, err := l.db.Exec(`DELETE FROM audit_logs WHERE timestamp < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
