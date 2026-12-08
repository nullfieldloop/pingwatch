package pinger

type PingOptions struct {
	IntervalMs        int    `json:"interval_ms"`
	TimeoutMs         int    `json:"timeout_ms"`
	IPVersion         string `json:"ip_version"` // "auto" | "ipv4" | "ipv6"
	ReverseDNS        bool   `json:"reverse_dns"`
	HistoryBuffer     int    `json:"history_buffer"`
	AutoGroupCIDR     bool   `json:"auto_group_cidr"`
	PayloadSize       int    `json:"payload_size"`
	HTTPSkipTLSVerify bool   `json:"http_skip_tls_verify,omitempty"`
}

func DefaultPingOptions() PingOptions {
	return PingOptions{
		IntervalMs:    2000,
		TimeoutMs:     2000,
		IPVersion:     "auto",
		ReverseDNS:    true,
		HistoryBuffer: 500,
		AutoGroupCIDR: true,
		PayloadSize:   32,
	}
}

type HostItem struct {
	ID                       string   `json:"id"`
	HostName                 string   `json:"host_name"`
	ResolvedHost             string   `json:"resolved_hostname,omitempty"`
	IPAddress                string   `json:"ip_address"`
	ReplyIP                  string   `json:"reply_ip"`
	Description              string   `json:"description"`
	Group                    string   `json:"group"`
	Protocol                 string   `json:"protocol"`
	Port                     int      `json:"port"`
	URL                      string   `json:"url,omitempty"`
	SucceedCount             int64    `json:"succeed_count"`
	FailedCount              int64    `json:"failed_count"`
	ConsecutiveFailed        int64    `json:"consecutive_failed"`
	MaxConsecutiveFailed     int64    `json:"max_consecutive_failed"`
	MaxConsecutiveFailedTime *string  `json:"max_consecutive_failed_time"`
	FailedPercent            float64  `json:"failed_percent"`
	AvgPingMs                *float64 `json:"avg_ping_ms"`
	MinPingMs                *float64 `json:"min_ping_ms"`
	MaxPingMs                *float64 `json:"max_ping_ms"`
	JitterMs                 *float64 `json:"jitter_ms"`
	LastPingMs               *float64 `json:"last_ping_ms"`
	LastTTL                  *int     `json:"last_ttl"`
	LastStatus               string   `json:"last_status"`
	LastSucceeded            *bool    `json:"last_succeeded"`
	LastSucceedOn            *string  `json:"last_succeed_on"`
	LastFailedOn             *string  `json:"last_failed_on"`
}

type PingRecord struct {
	ID        int64    `json:"id"`
	HostID    string   `json:"host_id"`
	SentOn    string   `json:"sent_on"`
	ReplyIP   string   `json:"reply_ip"`
	PingMs    *float64 `json:"ping_ms"`
	TTL       *int     `json:"ttl"`
	Status    string   `json:"status"`
	Succeeded bool     `json:"succeeded"`
}

type ProbeResult struct {
	ResolvedIP string
	ReplyIP    string
	PingMs     *float64
	TTL        *int
	Status     string
	Succeeded  bool
}
