package service

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/mod/semver"

	"singplane/server/internal/db"
)

const AgentReleasesSchemaSQL = `CREATE TABLE IF NOT EXISTS agent_releases (
	version TEXT NOT NULL, arch TEXT NOT NULL, sha256 TEXT NOT NULL,
	signature_amd64 TEXT NOT NULL DEFAULT '', signature_arm64 TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL DEFAULT (unixepoch()), PRIMARY KEY(version,arch)
) STRICT;`

func EnsureAgentOTASchema(ctx context.Context, conn *sql.DB) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, AgentReleasesSchemaSQL); err != nil {
		return err
	}
	var hasColumn bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pragma_table_info('nodes') WHERE name='desired_agent_version')`).Scan(&hasColumn); err != nil {
		return err
	}
	if !hasColumn {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE nodes ADD COLUMN desired_agent_version TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO system_settings(key,value) VALUES
		('agent_target_version',''), ('agent_release_base','https://sub.example.com/downloads'),
		('agent_sha256_amd64',''), ('agent_sha256_arm64','')`); err != nil {
		return err
	}
	return tx.Commit()
}

type AgentUpdate struct {
	Version   string `json:"version"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature,omitempty"`
}

// The agent's semver crate represents the three core components as u64.
var agentSemver = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

func ValidAgentVersion(version string) bool {
	parts := agentSemver.FindStringSubmatch(version)
	if parts == nil {
		return false
	}
	for _, part := range parts[1:4] {
		if _, err := strconv.ParseUint(part, 10, 64); err != nil {
			return false
		}
	}
	for _, id := range strings.Split(parts[4], ".") {
		if len(id) > 1 && id[0] == '0' && strings.Trim(id, "0123456789") == "" {
			return false
		}
	}
	return true
}

// Enrolled agents hold the trusted public key. The control plane checks wire encoding.
func ValidAgentSignature(s string) bool {
	if len(s) == ed25519.SignatureSize*2 {
		_, err := hex.DecodeString(s)
		return err == nil
	}
	if strings.ContainsAny(s, "\r\n") {
		return false
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding.Strict(), base64.RawStdEncoding.Strict()} {
		if raw, err := enc.DecodeString(s); err == nil && len(raw) == ed25519.SignatureSize {
			return true
		}
	}
	return false
}

func ValidAgentReleaseBase(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.ContainsAny(s, "#\\ \t\r\n") {
		return false
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return false
		}
	}
	return u.Scheme == "https" || (u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"))
}

func OfferAgentUpdate(ctx context.Context, q db.Querier, arch, currentVersion, desiredVersion string) (*AgentUpdate, error) {
	if arch == "" {
		arch = "amd64"
	}
	if arch != "amd64" && arch != "arm64" {
		return nil, nil
	}
	var version, base string
	if err := q.QueryRowContext(ctx, `SELECT coalesce(nullif(?,''),(SELECT value FROM system_settings WHERE key='agent_target_version'),''),
		coalesce((SELECT value FROM system_settings WHERE key='agent_release_base'),'')`, desiredVersion).Scan(&version, &base); err != nil {
		return nil, err
	}
	version = strings.TrimPrefix(version, "v")
	if !ValidAgentVersion(version) || !ValidAgentReleaseBase(base) {
		return nil, nil
	}
	// Empty versions are also used to look up manifest coverage during enrollment.
	current := strings.TrimPrefix(currentVersion, "v")
	if current != "" && (!ValidAgentVersion(current) || semver.Compare("v"+version, "v"+current) <= 0) {
		return nil, nil
	}
	var digest, signature string
	err := q.QueryRowContext(ctx, `SELECT sha256, CASE arch WHEN 'amd64' THEN signature_amd64 WHEN 'arm64' THEN signature_arm64 END
		FROM agent_releases WHERE version=? AND arch=?`, version, arch).Scan(&digest, &signature)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !ValidSHA256(digest) || !ValidAgentSignature(signature) {
		return nil, nil
	}
	return &AgentUpdate{Version: version, URL: strings.TrimRight(base, "/") + "/singplane-agent-" + version + "-linux-" + arch, SHA256: strings.ToLower(digest), Signature: signature}, nil
}
