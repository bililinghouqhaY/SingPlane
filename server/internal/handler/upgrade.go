package handler

import (
	"context"
	"database/sql"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"singplane/server/internal/db"
	"singplane/server/internal/service"
)

func (a *API) upgrade(_ http.ResponseWriter, r *http.Request) (any, error) {
	var req struct {
		Version        *string `json:"version"`
		SHA256AMD64    *string `json:"sha256_amd64"`
		SHA256ARM64    *string `json:"sha256_arm64"`
		SignatureAMD64 *string `json:"signature_amd64"`
		SignatureARM64 *string `json:"signature_arm64"`
		ReleaseBase    *string `json:"release_base"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.Version == nil {
		return nil, bad("version is required")
	}
	version := strings.TrimSpace(*req.Version)
	id := chi.URLParam(r, "id")
	if id == "" && version == "" {
		return nil, bad("fleet version must be non-empty")
	}
	values := make(map[string]string)
	for k, digest := range map[string]*string{"singbox_sha256_amd64": req.SHA256AMD64, "singbox_sha256_arm64": req.SHA256ARM64} {
		if digest == nil {
			continue
		}
		if !service.ValidSHA256(*digest) {
			return nil, bad(k + " must be 64 hex characters")
		}
		values[k] = strings.ToLower(*digest)
	}
	for key, sig := range map[string]*string{"signature_amd64": req.SignatureAMD64, "signature_arm64": req.SignatureARM64} {
		if sig != nil {
			values[key] = *sig
		}
	}
	if req.ReleaseBase != nil {
		if id != "" {
			return nil, bad("release_base is a fleet setting")
		}
		if !validBaseURL(*req.ReleaseBase) {
			return nil, bad("invalid release base URL")
		}
		values["singbox_release_base"] = *req.ReleaseBase
	}
	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := saveManifest(ctx, tx, version, values, id == ""); err != nil {
		return nil, err
	}
	if err := checkRolloutCoverage(ctx, tx, version, id); err != nil {
		return nil, err
	}
	response := db.Record{"ok": true}
	if id == "" {
		values["singbox_target_version"] = version
		response["version"] = version
		_, err = tx.ExecContext(ctx, "UPDATE nodes SET desired_core_version=''")
	} else {
		var saved string
		err = tx.QueryRowContext(ctx, "UPDATE nodes SET desired_core_version=? WHERE id=? RETURNING desired_core_version", version, id).Scan(&saved)
		response["desired_core_version"] = saved
	}
	if err != nil {
		return nil, err
	}
	for k, v := range values {
		if strings.HasPrefix(k, "singbox_sha256_") || strings.HasPrefix(k, "signature_") {
			continue
		}
		if _, err := tx.ExecContext(ctx, upsertSetting, k, v); err != nil {
			return nil, err
		}
	}
	return response, tx.Commit()
}

// Clearing a canary selects the fleet version, which may itself be unset.
func checkRolloutCoverage(ctx context.Context, tx *sql.Tx, version, id string) error {
	if version == "" {
		if err := tx.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key='singbox_target_version'").Scan(&version); err != nil {
			return err
		}
		if version == "" {
			return nil
		}
	}
	stmt := `SELECT DISTINCT coalesce(nullif(n.arch,''),'amd64'),coalesce(r.sha256,'')
		FROM nodes n LEFT JOIN singbox_releases r ON r.arch=coalesce(nullif(n.arch,''),'amd64') AND r.version=?
		WHERE n.status='active'`
	args := []any{strings.TrimPrefix(version, "v")}
	if id != "" {
		stmt += " AND n.id=?"
		args = append(args, id)
	}
	rows, err := tx.QueryContext(ctx, stmt, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var arch, digest string
		if err := rows.Scan(&arch, &digest); err != nil {
			return err
		}
		if !service.ValidSHA256(digest) {
			return bad("missing SHA-256 digest for active node architecture: " + arch)
		}
	}
	return rows.Err()
}

// The versioned manifest is authoritative. Keep the legacy settings view in
// sync with the fleet target for existing admin clients.
func saveManifest(ctx context.Context, tx *sql.Tx, version string, values map[string]string, fleet bool) error {
	version = strings.TrimPrefix(version, "v")
	for _, arch := range []string{"amd64", "arm64"} {
		key := "singbox_sha256_" + arch
		digest, supplied := values[key]
		if supplied && digest != "" {
			if version == "" {
				return bad("a release version is required for a digest")
			}
			digest = strings.ToLower(digest)
			signatureColumn := "signature_" + arch
			stmt := `INSERT INTO singbox_releases(version,arch,sha256) VALUES(?,?,?)
				ON CONFLICT(version,arch) DO UPDATE SET sha256=excluded.sha256, ` + signatureColumn + "=CASE WHEN sha256=excluded.sha256 THEN " + signatureColumn + " ELSE '' END"
			if !fleet {
				stmt += " WHERE singbox_releases.sha256=excluded.sha256"
			}
			res, err := tx.ExecContext(ctx, stmt, version, arch, digest)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n == 0 {
				return apiError{409, "this version already has a different release digest"}
			}
		} else if supplied && version != "" {
			if _, err := tx.ExecContext(ctx, "DELETE FROM singbox_releases WHERE version=? AND arch=?", version, arch); err != nil {
				return err
			}
		}
		if signature, ok := values["signature_"+arch]; ok {
			res, err := tx.ExecContext(ctx, "UPDATE singbox_releases SET signature_"+arch+"=? WHERE version=? AND arch=?", signature, version, arch)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n == 0 {
				return bad("a release digest is required for a signature")
			}
		}
		if fleet {
			_, err := tx.ExecContext(ctx, `UPDATE system_settings SET value=coalesce((SELECT sha256 FROM singbox_releases WHERE version=? AND arch=?),'') WHERE key=?`, version, arch, key)
			if err != nil {
				return err
			}
		}
	}
	return nil
}
