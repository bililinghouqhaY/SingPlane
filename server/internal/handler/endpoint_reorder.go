package handler

import (
	"net/http"

	"singplane/server/internal/db"
)

func (a *API) reorderEndpoints(_ http.ResponseWriter, r *http.Request) (any, error) {
	var body struct {
		IDs []int64 `json:"ids"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if len(body.IDs) == 0 {
		return nil, bad("ids must contain at least one endpoint")
	}
	seen := make(map[int64]bool, len(body.IDs))
	for _, id := range body.IDs {
		if id <= 0 || seen[id] {
			return nil, bad("endpoint ids must be positive and distinct")
		}
		seen[id] = true
	}

	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	stale := apiError{http.StatusConflict, "endpoint list changed; reload before reordering"}
	update, err := tx.PrepareContext(ctx, "UPDATE endpoints SET sort_order=? WHERE id=?")
	if err != nil {
		return nil, err
	}
	defer update.Close()
	for idx, id := range body.IDs {
		result, err := update.ExecContext(ctx, (idx+1)*10, id)
		if err != nil {
			return nil, err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return nil, err
		}
		if n != 1 {
			return nil, stale
		}
	}
	var total int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM endpoints").Scan(&total); err != nil {
		return nil, err
	}
	if total != len(body.IDs) {
		return nil, stale
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return db.Record{"ok": true, "ids": body.IDs}, nil
}
