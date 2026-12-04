package service

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"net/url"
	"strings"
)

type CoreUpdate struct {
	Version   string `json:"version"`
	URL       string `json:"url"`
	Signature string `json:"signature,omitempty"`
	SHA256    string `json:"sha256"`
}

func ValidSHA256(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func coreUpdateFor(ctx context.Context, tx *sql.Tx, installed, override, arch string) (*CoreUpdate, error) {
	if arch == "" {
		arch = "amd64"
	}
	var target, base, digest, signature string
	err := tx.QueryRowContext(ctx, `SELECT
		coalesce(nullif(?,''), (SELECT value FROM system_settings WHERE key='singbox_target_version'), ''),
		coalesce(nullif(rtrim((SELECT value FROM system_settings WHERE key='singbox_release_base'), '/'), ''),
			rtrim((SELECT value FROM system_settings WHERE key='panel_base_url'), '/') || '/downloads')`, override).Scan(&target, &base)
	if err != nil {
		return nil, err
	}
	version := strings.TrimPrefix(target, "v")
	if version == "" || version == strings.TrimPrefix(installed, "v") {
		return nil, nil
	}
	err = tx.QueryRowContext(ctx, "SELECT sha256, CASE arch WHEN 'amd64' THEN signature_amd64 WHEN 'arm64' THEN signature_arm64 ELSE '' END FROM singbox_releases WHERE version=? AND arch=?", version, arch).Scan(&digest, &signature)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !ValidSHA256(digest) {
		return nil, nil
	}
	return &CoreUpdate{
		Version:   version,
		Signature: signature,
		URL:       base + "/sing-box-v" + url.PathEscape(version) + "-linux-" + arch,
		SHA256:    strings.ToLower(digest),
	}, nil
}
