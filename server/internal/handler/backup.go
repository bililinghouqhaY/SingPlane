package handler

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"singplane/server/internal/auth"
	"singplane/server/internal/db"
	"singplane/server/internal/service"
)

// Some consumers translate read failures to credential or decoding errors.
type limitedRequestBody struct {
	io.ReadCloser
	oversized *http.MaxBytesError
}

func (b *limitedRequestBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		errors.As(err, &b.oversized)
	}
	return n, err
}

func requestBodyLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := int64(4 << 20)
		if r.Method == http.MethodPost && (r.URL.Path == "/api/v1/admin/backups/inspect" || r.URL.Path == "/api/v1/admin/backups/import") {
			// The wire representation includes base64 padding and the JSON fields.
			limit = int64(base64.StdEncoding.EncodedLen(service.MaxBackupFile)) + 64<<10
		}
		r.Body = &limitedRequestBody{ReadCloser: http.MaxBytesReader(w, r.Body, limit)}
		next.ServeHTTP(w, r)
	})
}

func (a *API) backupRoutes(r chi.Router) {
	r.Get("/snapshots", wrap(a.listBackups))
	r.Post("/snapshots", wrap(a.createBackup))
	r.Delete("/snapshots/{id}", wrap(a.deleteBackup))
	r.Post("/snapshots/{id}/restore", wrap(a.restoreSnapshot))
	r.Post("/export", a.exportBackup)
	r.Post("/inspect", wrap(a.inspectBackup))
	r.Post("/import", wrap(a.importBackup))
}

func backupAdmin(r *http.Request) string { return r.Context().Value(adminKey{}).(*auth.Admin).Username }

func (a *API) listBackups(_ http.ResponseWriter, r *http.Request) (any, error) {
	items, err := service.ListBackupSnapshots(r.Context(), a.db)
	return db.Record{"items": items}, err
}

func (a *API) createBackup(_ http.ResponseWriter, r *http.Request) (any, error) {
	var body struct{ Label, Scope string }
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if len(body.Label) > 1024 {
		return nil, bad("snapshot label too long")
	}
	s, err := service.CreateBackupSnapshot(r.Context(), a.db, body.Label, body.Scope, backupAdmin(r))
	return db.Record{"snapshot": s}, err
}

func snapshotID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		return 0, bad("invalid snapshot ID")
	}
	return id, nil
}

func (a *API) deleteBackup(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := snapshotID(r)
	if err != nil {
		return nil, err
	}
	return a.change(r, "DELETE FROM config_snapshots WHERE id=?", id)
}

func (a *API) exportBackup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID         int64  `json:"snapshot_id"`
		Scope      string `json:"scope"`
		Passphrase string `json:"passphrase"`
	}
	if err := decode(r, &body); err != nil {
		writeAPIError(w, r, err)
		return
	}
	if body.ID < 0 {
		writeAPIError(w, r, bad("invalid snapshot ID"))
		return
	}
	data, scope, err := service.ExportBackup(r.Context(), a.db, body.ID, body.Scope)
	if err != nil {
		writeAPIError(w, r, err)
		return
	}
	ext, mime := "json.gz", "application/gzip"
	if body.Passphrase != "" {
		data, err = service.EncryptBackup(data, body.Passphrase)
		if err != nil {
			writeAPIError(w, r, err)
			return
		}
		ext, mime = "enc.json", "application/octet-stream"
	}
	if len(data) > service.MaxBackupFile {
		writeAPIError(w, r, bad("export exceeds the 10 MiB backup file limit"))
		return
	}
	w.Header().Set("Content-Type", mime)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="singplane-backup-%s-%s.%s"`, scope, time.Now().UTC().Format("2006-01-02"), ext))
	w.Write(data)
}

func (a *API) restoreSnapshot(_ http.ResponseWriter, r *http.Request) (any, error) {
	var body struct {
		Confirm bool
		Scope   string
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if !body.Confirm {
		return nil, bad("restore requires confirmation")
	}
	id, err := snapshotID(r)
	if err != nil {
		return nil, err
	}
	raw, _, err := service.ExportBackup(r.Context(), a.db, id, "")
	if err != nil {
		return nil, err
	}
	b, _, err := service.DecodeBackup(r.Context(), raw, "")
	if err != nil {
		return nil, err
	}
	return a.restoreBackup(r, b, body.Scope)
}

type backupFileRequest struct {
	Data       string `json:"data_base64"`
	Passphrase string `json:"passphrase"`
}

func (f backupFileRequest) read(r *http.Request) (*service.Backup, service.BackupInspection, error) {
	if len(f.Data) > base64.StdEncoding.EncodedLen(service.MaxBackupFile) {
		return nil, service.BackupInspection{}, &http.MaxBytesError{Limit: service.MaxBackupFile}
	}
	if len(f.Data) == 0 {
		return nil, service.BackupInspection{}, bad("expected a backup file of at most 10 MiB")
	}
	data, err := base64.StdEncoding.DecodeString(f.Data)
	if len(data) > service.MaxBackupFile {
		return nil, service.BackupInspection{}, &http.MaxBytesError{Limit: service.MaxBackupFile}
	}
	if err != nil {
		return nil, service.BackupInspection{}, bad("invalid or oversized base64 backup")
	}
	return service.DecodeBackup(r.Context(), data, f.Passphrase)
}

func (a *API) inspectBackup(_ http.ResponseWriter, r *http.Request) (any, error) {
	var file backupFileRequest
	if err := decode(r, &file); err != nil {
		return nil, err
	}
	_, info, err := file.read(r)
	return info, err
}

func (a *API) importBackup(_ http.ResponseWriter, r *http.Request) (any, error) {
	var body struct {
		backupFileRequest
		Confirm bool   `json:"confirm"`
		Scope   string `json:"scope"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if !body.Confirm {
		return nil, bad("import requires confirmation")
	}
	b, info, err := body.read(r)
	if err != nil {
		return nil, err
	}
	if info.NeedsPassphrase {
		return nil, bad("passphrase required")
	}
	return a.restoreBackup(r, b, body.Scope)
}

func (a *API) restoreBackup(r *http.Request, b *service.Backup, scope string) (service.RestoreResult, error) {
	a.settingsMu.Lock()
	defer a.settingsMu.Unlock()
	result, err := service.RestoreBackup(r.Context(), a.db, b, scope, backupAdmin(r))
	if err == nil && (scope == "full" || scope == "" && b.Scope == "full") {
		a.secGuard().InvalidateCache()
		_ = a.auth.ReloadMemberDescriptors()
	}
	return result, err
}
