package handler

import (
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/go-chi/chi/v5"
	"singplane/server/internal/db"
	"singplane/server/internal/service"
)

func TestProbeHandlers(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "test.db"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := service.EnsureProbeSchema(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	a := API{db: d}
	r := chi.NewRouter()
	r.Get("/api/v1/admin/probes", wrap(a.listProbes))
	r.Post("/api/v1/admin/nodes/{id}/probe", wrap(a.triggerNodeProbe))
	r.Post("/api/v1/admin/probes/run-all", wrap(a.triggerAllProbes))
	call := func(method, path string, status int) map[string]any {
		t.Helper()
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, "/api/v1/admin/"+path, nil))
		if w.Code != status {
			t.Fatalf("%s %s = %d %s", method, path, w.Code, w.Body.String())
		}
		var m map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	empty := call("GET", "probes", 200)
	if len(empty["nodes"].([]any)) != 0 || len(empty["services"].([]any)) != 6 {
		t.Fatal(empty)
	}
	if _, err := d.Exec("INSERT INTO nodes(code,name,node_token,status) VALUES('one','One','a','active'),('two','Two','b','disabled')"); err != nil {
		t.Fatal(err)
	}
	call("POST", "nodes/unknown/probe", 400)
	call("POST", "nodes/0/probe", 400)
	call("POST", "nodes/999/probe", 404)
	if v := call("POST", "nodes/2/probe", 200); v["ok"] != true || v["accepted_at"].(float64) <= 0 {
		t.Fatal(v)
	}
	if v := call("POST", "probes/run-all", 200); v["requested"] != float64(1) {
		t.Fatal(v)
	}
	read := call("GET", "probes", 200)
	for _, v := range read["nodes"].([]any) {
		row := v.(map[string]any)
		if row["probe_requested_at"].(float64) <= 0 || row["probes"] == nil || row["node_token"] != nil {
			t.Fatal(row)
		}
	}
}
