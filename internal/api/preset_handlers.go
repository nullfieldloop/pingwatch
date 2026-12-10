package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"gitlab.com/nullfieldloop/pingwatch/internal/auth"
)

type Preset struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	RawHosts    string `json:"raw_hosts"`
	OptionsJSON string `json:"options_json"`
	Scope       string `json:"scope"`
	OwnerUserID string `json:"owner_user_id"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

// Preset size limits. raw_hosts is the pasted host list, so it gets the most room; the
// request body limit (maxJSONBodyBytes) still applies on top of these.
const (
	maxPresetNameChars        = 100
	maxPresetDescriptionChars = 500
	maxPresetRawHostsBytes    = 256 * 1024
	maxPresetOptionsJSONBytes = 16 * 1024
	maxPersonalPresetsPerUser = 100
)

// validatePresetFields returns a user-facing message when a preset field is out of bounds.
func validatePresetFields(name, description, rawHosts, optionsJSON string) string {
	switch {
	case utf8.RuneCountInString(name) > maxPresetNameChars:
		return fmt.Sprintf("preset name must be at most %d characters", maxPresetNameChars)
	case utf8.RuneCountInString(description) > maxPresetDescriptionChars:
		return fmt.Sprintf("preset description must be at most %d characters", maxPresetDescriptionChars)
	case len(rawHosts) > maxPresetRawHostsBytes:
		return fmt.Sprintf("preset host list must be at most %d KB", maxPresetRawHostsBytes/1024)
	case len(optionsJSON) > maxPresetOptionsJSONBytes:
		return fmt.Sprintf("preset options must be at most %d KB", maxPresetOptionsJSONBytes/1024)
	case !json.Valid([]byte(optionsJSON)):
		return "preset options must be valid JSON"
	}
	return ""
}

func presetModifyError(user *auth.User, scope, ownerID, verb string) string {
	if scope == "shared" && user.Role != "admin" {
		return "only admins can " + verb + " shared presets"
	}
	if scope == "personal" && ownerID != user.ID && user.Role != "admin" {
		return "cannot " + verb + " another user's preset"
	}
	return ""
}

func (s *Server) handleListPresets(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	rows, err := s.db.Query(
		`SELECT id, name, description, raw_hosts, options_json, scope, owner_user_id, created_at, updated_at
		 FROM presets WHERE scope = 'shared' OR owner_user_id = ? ORDER BY scope DESC, name ASC`,
		user.ID,
	)
	if err != nil {
		writeInternalError(w, "failed to load presets", err)
		return
	}
	defer rows.Close()

	out := make([]Preset, 0)
	for rows.Next() {
		var p Preset
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.RawHosts, &p.OptionsJSON, &p.Scope, &p.OwnerUserID, &p.CreatedAt, &p.UpdatedAt); err != nil {
			writeInternalError(w, "failed to scan preset", err)
			return
		}
		out = append(out, p)
	}
	writeJSON(w, http.StatusOK, map[string]any{"presets": out})
}

func (s *Server) handleCreatePreset(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		RawHosts    string `json:"raw_hosts"`
		OptionsJSON string `json:"options_json"`
		Scope       string `json:"scope"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "preset name is required")
		return
	}
	scope := "personal"
	if req.Scope == "shared" {
		if user.Role != "admin" {
			writeError(w, http.StatusForbidden, "only admins can create shared presets")
			return
		}
		scope = "shared"
	}
	if req.OptionsJSON == "" {
		req.OptionsJSON = "{}"
	}
	if msg := validatePresetFields(req.Name, req.Description, req.RawHosts, req.OptionsJSON); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	if scope == "personal" {
		var count int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM presets WHERE scope = 'personal' AND owner_user_id = ?`, user.ID).Scan(&count); err != nil {
			writeInternalError(w, "failed to count presets", err)
			return
		}
		if count >= maxPersonalPresetsPerUser {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("you can have at most %d personal presets; delete one first", maxPersonalPresetsPerUser))
			return
		}
	}

	now := time.Now().UTC().Format(time.RFC3339)
	p := Preset{
		ID:          uuid.NewString(),
		Name:        req.Name,
		Description: req.Description,
		RawHosts:    req.RawHosts,
		OptionsJSON: req.OptionsJSON,
		Scope:       scope,
		OwnerUserID: user.ID,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	_, err := s.db.Exec(
		`INSERT INTO presets (id, name, description, raw_hosts, options_json, scope, owner_user_id, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.Name, p.Description, p.RawHosts, p.OptionsJSON, p.Scope, p.OwnerUserID, p.CreatedAt, p.UpdatedAt,
	)
	if err != nil {
		writeInternalError(w, "failed to create preset", err)
		return
	}

	clientIP := auth.ClientIP(r, s.cfg.TrustProxyHeaders)
	s.auditor.Record(user.ID, user.Username, user.Role, clientIP, "preset_save", "", "Created preset "+p.Name, map[string]any{"preset_id": p.ID, "scope": p.Scope})
	writeJSON(w, http.StatusCreated, map[string]any{"preset": p})
}

func (s *Server) handleUpdatePreset(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	id := chi.URLParam(r, "id")
	var existing Preset
	err := s.db.QueryRow(
		`SELECT id, name, description, raw_hosts, options_json, scope, owner_user_id, created_at, updated_at FROM presets WHERE id = ?`, id,
	).Scan(&existing.ID, &existing.Name, &existing.Description, &existing.RawHosts, &existing.OptionsJSON, &existing.Scope, &existing.OwnerUserID, &existing.CreatedAt, &existing.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "preset not found")
		return
	} else if err != nil {
		writeInternalError(w, "failed to load preset", err)
		return
	}
	if msg := presetModifyError(user, existing.Scope, existing.OwnerUserID, "edit"); msg != "" {
		writeError(w, http.StatusForbidden, msg)
		return
	}

	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		RawHosts    string `json:"raw_hosts"`
		OptionsJSON string `json:"options_json"`
		Scope       string `json:"scope"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if strings.TrimSpace(req.Name) != "" {
		existing.Name = strings.TrimSpace(req.Name)
	}
	existing.Description = req.Description
	existing.RawHosts = req.RawHosts
	if req.OptionsJSON != "" {
		existing.OptionsJSON = req.OptionsJSON
	}
	if req.Scope == "shared" && user.Role == "admin" {
		existing.Scope = "shared"
	} else if req.Scope == "personal" {
		existing.Scope = "personal"
	}
	if msg := validatePresetFields(existing.Name, existing.Description, existing.RawHosts, existing.OptionsJSON); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	existing.UpdatedAt = time.Now().UTC().Format(time.RFC3339)

	_, err = s.db.Exec(
		`UPDATE presets SET name=?, description=?, raw_hosts=?, options_json=?, scope=?, updated_at=? WHERE id=?`,
		existing.Name, existing.Description, existing.RawHosts, existing.OptionsJSON, existing.Scope, existing.UpdatedAt, existing.ID,
	)
	if err != nil {
		writeInternalError(w, "failed to update preset", err)
		return
	}

	clientIP := auth.ClientIP(r, s.cfg.TrustProxyHeaders)
	s.auditor.Record(user.ID, user.Username, user.Role, clientIP, "preset_save", "", "Updated preset "+existing.Name, map[string]any{"preset_id": existing.ID, "scope": existing.Scope})
	writeJSON(w, http.StatusOK, map[string]any{"preset": existing})
}

func (s *Server) handleDeletePreset(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	id := chi.URLParam(r, "id")
	var name, scope, ownerID string
	err := s.db.QueryRow(`SELECT name, scope, owner_user_id FROM presets WHERE id = ?`, id).Scan(&name, &scope, &ownerID)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "preset not found")
		return
	} else if err != nil {
		writeInternalError(w, "failed to load preset", err)
		return
	}
	if msg := presetModifyError(user, scope, ownerID, "delete"); msg != "" {
		writeError(w, http.StatusForbidden, msg)
		return
	}
	if _, err := s.db.Exec(`DELETE FROM presets WHERE id = ?`, id); err != nil {
		writeInternalError(w, "failed to delete preset", err)
		return
	}
	clientIP := auth.ClientIP(r, s.cfg.TrustProxyHeaders)
	s.auditor.Record(user.ID, user.Username, user.Role, clientIP, "preset_delete", "", "Deleted preset "+name, map[string]any{"preset_id": id, "scope": scope})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
