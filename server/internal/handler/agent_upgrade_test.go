package handler

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"singplane/server/internal/db"
	"singplane/server/internal/service"
)

func TestUpgradeAgentRollout(t *testing.T) {
	ctx := t.Context()
	d, err := db.BackupValidationDB(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := service.EnsureAgentOTASchema(ctx, d); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO nodes(id,code,name,node_token,arch) VALUES(1,'a','a','token-a','amd64'),(2,'b','b','token-b','arm64')`); err != nil {
		t.Fatal(err)
	}
	a := &API{db: d}
	router := chi.NewRouter()
	router.Post("/nodes/{id}/upgrade-agent", wrap(a.upgradeAgent))
	router.Post("/nodes/upgrade-agent-all", wrap(a.upgradeAgent))
	router.Get("/releases", wrap(a.listAgentReleases))
	call := func(path string, body map[string]string, status int) map[string]any {
		t.Helper()
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		method := http.MethodPost
		if body == nil {
			method = http.MethodGet
		}
		router.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(string(b))))
		if w.Code != status {
			t.Fatalf("%s returned %d: %s", path, w.Code, w.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	value := func(stmt string) string {
		t.Helper()
		var s string
		if err := d.QueryRow(stmt).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	hash := strings.Repeat("AB", 32)
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sig := func(arch string) string {
		return base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte("singplane-agent-ota-v1\n"+arch+"\n1.2.0\n"+strings.ToLower(hash)+"\n")))
	}
	const canary = "/nodes/1/upgrade-agent"
	const fleet = "/nodes/upgrade-agent-all"
	const override = "SELECT desired_agent_version FROM nodes WHERE id=1"
	call(canary, map[string]string{"version": "v1.2.0", "sha256_amd64": hash, "signature_amd64": sig("amd64")}, 200)
	if value(override) != "1.2.0" || value("SELECT value FROM system_settings WHERE key='agent_target_version'") != "" {
		t.Fatal("wrong canary scope")
	}
	call(canary, map[string]string{"version": "1.2.0", "sha256_amd64": strings.Repeat("aa", 32), "signature_amd64": sig("amd64")}, 409)
	call(fleet, map[string]string{"version": "1.2.0", "release_base": "https://cdn.example/test"}, 400)
	if value(override) != "1.2.0" || value("SELECT value FROM system_settings WHERE key='agent_release_base'") != "https://sub.example.com/downloads" {
		t.Fatal("failed fleet rollout mutated settings")
	}
	call("/nodes/999/upgrade-agent", map[string]string{"version": "2.0.0", "sha256_amd64": hash, "signature_amd64": sig("amd64")}, 404)
	if value("SELECT count(*) FROM agent_releases") != "1" {
		t.Fatal("missing-node canary left a release")
	}
	for _, req := range []map[string]string{
		{"version": "v"}, {"version": "1.02.0"}, {"version": ""}, {"version": "1.2.0", "release_base": "http://example.org"},
		{"version": "1.2.0", "release_base": "https://user@example.org"}, {"version": "1.2.0", "release_base": "https://example.org?x"},
		{"version": "1.2.0", "sha256_arm64": "abc"}, {"version": "1.2.0", "signature_arm64": "bad"},
		{"version": "1.2.0", "sha256_arm64": hash}, {"version": "1.2.0", "signature_arm64": sig("arm64")},
	} {
		call(fleet, req, 400)
	}
	call(canary, map[string]string{"version": "1.2.0", "release_base": "https://example.org"}, 400)
	call(fleet, map[string]string{"version": "1.2.0", "sha256_arm64": hash, "signature_arm64": sig("arm64"), "release_base": "https://cdn.example/downloads/"}, 200)
	if value(override) != "" || value("SELECT value FROM system_settings WHERE key='agent_sha256_amd64'") != strings.ToLower(hash) {
		t.Fatal("incomplete fleet rollout")
	}
	out := call("/releases", nil, 200)
	if out["target_version"] != "1.2.0" || out["release_base"] != "https://cdn.example/downloads" || len(out["items"].([]any)) != 2 {
		t.Fatalf("unexpected release list: %+v", out)
	}
	call(canary, map[string]string{"version": ""}, 200)
}
