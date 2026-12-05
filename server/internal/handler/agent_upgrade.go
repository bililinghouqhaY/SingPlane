package handler

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"singplane/server/internal/db"
	"singplane/server/internal/service"
)

type agentUpgradeRequest struct {
	Version        *string `json:"version"`
	SHA256AMD64    *string `json:"sha256_amd64"`
	SHA256ARM64    *string `json:"sha256_arm64"`
	SignatureAMD64 *string `json:"signature_amd64"`
	SignatureARM64 *string `json:"signature_arm64"`
	ReleaseBase    *string `json:"release_base"`
}

func (a *API) upgradeAgent(_ http.ResponseWriter, r *http.Request) (any, error) {
	var req agentUpgradeRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	id := chi.URLParam(r, "id")
	if req.Version == nil {
		return nil, bad("version is required")
	}
	version := strings.TrimPrefix(*req.Version, "v")
	// An empty canary override returns this node to the current fleet target.
	if !(id != "" && *req.Version == "") && !service.ValidAgentVersion(version) {
		return nil, bad("version must be a valid semantic version")
	}
	if req.ReleaseBase != nil && (id != "" || !service.ValidAgentReleaseBase(*req.ReleaseBase)) {
		return nil, bad("release_base requires a valid fleet release URL")
	}
	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if req.ReleaseBase != nil {
		if _, err := tx.ExecContext(ctx, upsertSetting, "agent_release_base", strings.TrimRight(*req.ReleaseBase, "/")); err != nil {
			return nil, err
		}
	}
	for _, manifest := range []struct {
		arch              string
		digest, signature *string
	}{{"amd64", req.SHA256AMD64, req.SignatureAMD64}, {"arm64", req.SHA256ARM64, req.SignatureARM64}} {
		if err := saveAgentRelease(ctx, tx, version, manifest.arch, manifest.digest, manifest.signature, id == ""); err != nil {
			return nil, err
		}
	}
	if err := checkAgentCoverage(ctx, tx, id, version); err != nil {
		return nil, err
	}
	response := db.Record{"ok": true}
	if id == "" {
		if _, err := tx.ExecContext(ctx, upsertSetting, "agent_target_version", version); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE system_settings SET value=coalesce((SELECT sha256 FROM agent_releases WHERE version=? AND 'agent_sha256_'||arch=system_settings.key),'') WHERE key IN ('agent_sha256_amd64','agent_sha256_arm64')`, version); err != nil {
			return nil, err
		}
		_, err = tx.ExecContext(ctx, `UPDATE nodes SET desired_agent_version=''`)
		response["version"] = version
	} else {
		var saved string
		err = tx.QueryRowContext(ctx, `UPDATE nodes SET desired_agent_version=? WHERE id=? RETURNING desired_agent_version`, version, id).Scan(&saved)
		response["desired_agent_version"] = saved
	}
	if err != nil {
		return nil, err
	}
	return response, tx.Commit()
}

func saveAgentRelease(ctx context.Context, tx *sql.Tx, version, arch string, digest, sig *string, fleet bool) error {
	if digest == nil && sig == nil {
		return nil
	}
	if version == "" {
		return bad("a release version is required for manifest data")
	}
	if digest != nil && !service.ValidSHA256(*digest) {
		return bad("invalid SHA-256 digest for " + arch)
	}
	if sig != nil && !service.ValidAgentSignature(*sig) {
		return bad("invalid Ed25519 signature for " + arch)
	}
	// arch comes from the two literal architectures in upgradeAgent.
	column := "signature_" + arch
	var sha, signature string
	err := tx.QueryRowContext(ctx, "SELECT sha256,"+column+" FROM agent_releases WHERE version=? AND arch=?", version, arch).Scan(&sha, &signature)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if digest != nil && !strings.EqualFold(sha, *digest) {
		if sha != "" && !fleet {
			return apiError{409, "this version already has a different agent release digest"}
		}
		sha = strings.ToLower(*digest)
		signature = "" // A signature for the old digest cannot be reused.
	}
	if sig != nil {
		if !fleet && signature != "" && signature != *sig {
			return apiError{409, "this version already has a different agent release signature"}
		}
		signature = *sig
	}
	if !service.ValidSHA256(sha) || !service.ValidAgentSignature(signature) {
		return bad("a digest and Ed25519 signature are required for " + arch)
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO agent_releases(version,arch,sha256,"+column+") VALUES(?,?,?,?) ON CONFLICT(version,arch) DO UPDATE SET sha256=excluded.sha256,"+column+"=excluded."+column, version, arch, sha, signature)
	return err
}

func checkAgentCoverage(ctx context.Context, tx *sql.Tx, id, version string) error {
	if version == "" {
		if err := tx.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key='agent_target_version'`).Scan(&version); err != nil {
			return err
		}
		if version == "" {
			return nil
		}
	}
	stmt := "SELECT DISTINCT coalesce(nullif(arch,''),'amd64') AS arch FROM nodes WHERE status='active'"
	var args []any
	if id != "" {
		stmt += " AND id=?"
		args = append(args, id)
	}
	arches, err := db.Rows(ctx, tx, stmt, args...)
	if err != nil {
		return err
	}
	for _, row := range arches {
		arch := row["arch"].(string)
		offer, err := service.OfferAgentUpdate(ctx, tx, arch, "", version)
		if err != nil {
			return err
		}
		if offer == nil {
			return bad("missing signed agent release for active node architecture: " + arch)
		}
	}
	return nil
}

func (a *API) listAgentReleases(_ http.ResponseWriter, r *http.Request) (any, error) {
	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := db.Rows(ctx, tx, `SELECT version,arch,sha256,signature_amd64,signature_arm64,created_at FROM agent_releases ORDER BY created_at DESC,version DESC,arch LIMIT 100`)
	if err != nil {
		return nil, err
	}
	var target, base string
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT value FROM system_settings WHERE key='agent_target_version'),(SELECT value FROM system_settings WHERE key='agent_release_base')`).Scan(&target, &base); err != nil {
		return nil, err
	}
	return db.Record{"items": rows, "target_version": target, "release_base": base}, tx.Commit()
}
