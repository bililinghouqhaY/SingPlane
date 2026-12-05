package handler_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"singplane/server/internal/db"
	"singplane/server/internal/service"
)

func syncAgent(t *testing.T, app http.Handler, nodeToken, body string, wantStatus int) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "http://localhost:3002/api/v1/agent/sync", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+nodeToken)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	app.ServeHTTP(w, r)
	if w.Code != wantStatus {
		t.Fatalf("POST /api/v1/agent/sync -> %d want %d: %s", w.Code, wantStatus, w.Body.String())
	}
	return w
}

func TestNodeTwoPhaseRetirement(t *testing.T) {
	c, d, token := setup(t)
	login(c, token)

	// Create a user so active endpoints produce non-empty inbounds.
	c.call("POST", "/api/v1/admin/users", `{"username":"retire-user","tier":"gold"}`, 200)

	// 1. Offline/never-seen node (last_seen_at == 0) deletes immediately.
	neverSeen := jsonObject(t, c.call("POST", "/api/v1/admin/nodes", `{"code":"n-offline","name":"Offline Node"}`, 200))
	neverSeenID := int64(neverSeen["id"].(float64))
	delOffline := jsonObject(t, c.call("DELETE", fmt.Sprintf("/api/v1/admin/nodes/%d", neverSeenID), "", 200))
	if delOffline["deleted"] != true || delOffline["retiring"] != false {
		t.Fatalf("never-seen delete = %v, want deleted=true retiring=false", delOffline)
	}
	var cnt int
	if err := d.QueryRow("SELECT COUNT(*) FROM nodes WHERE id=?", neverSeenID).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 0 {
		t.Fatalf("expected never-seen node to be deleted immediately, count=%d", cnt)
	}

	// 2. Active/seen node with endpoint cannot be deleted (409), even with ?force=1.
	activeNode := jsonObject(t, c.call("POST", "/api/v1/admin/nodes", `{"code":"n-active","name":"Active Node"}`, 200))
	activeID := int64(activeNode["id"].(float64))
	activeToken := activeNode["node_token"].(string)

	ep := jsonObject(t, c.call("POST", "/api/v1/admin/endpoints", fmt.Sprintf(`{
		"name":"EP Active","protocol":"vless","physical_node_id":%d,
		"inbound_tag":"vless-a","tag_suffix":"direct","listen_addr":"::","listen_port":8443,
		"client_host":"example.com","client_port":8443,"allow_gold":1
	}`, activeID), 200))
	epID := int64(ep["id"].(float64))

	// Agent syncs once and applies the non-empty config.
	sync1 := jsonObject(t, syncAgent(t, c.app, activeToken, `{"report_id":"r1","agent_version":"1.0.0","current_config_hash":"old","sys_stats":{"mem_rss_kb":100,"core_alive":true},"traffic":[]}`, 200))
	if sync1["need_sync"] != true {
		t.Fatalf("expected need_sync=true on initial sync, got %v", sync1)
	}
	activeHash := sync1["config_hash"].(string)
	sync2 := jsonObject(t, syncAgent(t, c.app, activeToken, fmt.Sprintf(`{"report_id":"r2","agent_version":"1.0.0","current_config_hash":%q,"sys_stats":{"mem_rss_kb":100,"core_alive":true},"traffic":[]}`, activeHash), 200))
	if sync2["need_sync"] != false {
		t.Fatalf("expected need_sync=false after applying active config, got %v", sync2)
	}

	// Deleting while referenced by endpoint returns 409 (both normal and force).
	c.call("DELETE", fmt.Sprintf("/api/v1/admin/nodes/%d", activeID), "", 409)
	c.call("DELETE", fmt.Sprintf("/api/v1/admin/nodes/%d?force=1", activeID), "", 409)

	// Remove endpoint, then initiate normal delete -> enters retiring state.
	c.call("DELETE", fmt.Sprintf("/api/v1/admin/endpoints/%d", epID), "", 200)
	delActive := jsonObject(t, c.call("DELETE", fmt.Sprintf("/api/v1/admin/nodes/%d", activeID), "", 200))
	if delActive["deleted"] != false || delActive["retiring"] != true || delActive["status"] != "retiring" {
		t.Fatalf("active node delete = %v, want deleted=false retiring=true status=retiring", delActive)
	}
	var status string
	var retiringAt int64
	if err := d.QueryRow("SELECT status, retiring_at FROM nodes WHERE id=?", activeID).Scan(&status, &retiringAt); err != nil {
		t.Fatal(err)
	}
	if status != "disabled" || retiringAt <= 0 {
		t.Fatalf("node state after delete: status=%q retiring_at=%d, want disabled and >0", status, retiringAt)
	}

	// Repeated delete before confirmation stays retiring and preserves retiring_at.
	delAgain := jsonObject(t, c.call("DELETE", fmt.Sprintf("/api/v1/admin/nodes/%d", activeID), "", 200))
	if delAgain["deleted"] != false || delAgain["retiring"] != true {
		t.Fatalf("repeated delete before confirmation = %v, want deleted=false retiring=true", delAgain)
	}
	var retiringAt2 int64
	if err := d.QueryRow("SELECT retiring_at FROM nodes WHERE id=?", activeID).Scan(&retiringAt2); err != nil {
		t.Fatal(err)
	}
	if retiringAt2 != retiringAt {
		t.Fatalf("retiring_at changed on repeated delete: %d -> %d", retiringAt, retiringAt2)
	}

	// Guardrails while retiring: cannot assign endpoint (physical or relay), cannot activate, reset-traffic does not activate.
	c.call("POST", "/api/v1/admin/endpoints", fmt.Sprintf(`{
		"name":"EP Retiring","protocol":"vless","physical_node_id":%d,
		"inbound_tag":"vless-r","tag_suffix":"direct","listen_addr":"::","listen_port":8443,
		"client_host":"example.com","client_port":8443,"allow_gold":1
	}`, activeID), 409)
	otherNode := jsonObject(t, c.call("POST", "/api/v1/admin/nodes", `{"code":"n-other","name":"Other Node"}`, 200))
	otherID := int64(otherNode["id"].(float64))
	c.call("POST", "/api/v1/admin/endpoints", fmt.Sprintf(`{
		"name":"EP Relay Retiring","protocol":"vless","physical_node_id":%d,"relay_node_id":%d,
		"inbound_tag":"vless-rr","tag_suffix":"direct","listen_addr":"::","listen_port":8443,
		"client_host":"example.com","client_port":8443,"allow_gold":1
	}`, otherID, activeID), 409)
	c.call("PUT", fmt.Sprintf("/api/v1/admin/nodes/%d", activeID), `{"status":"active"}`, 409)

	// Retiring node still authenticates /api/v1/agent/sync and receives empty desired_state.
	syncRetire1 := jsonObject(t, syncAgent(t, c.app, activeToken, fmt.Sprintf(`{"report_id":"r3","agent_version":"1.0.0","current_config_hash":%q,"sys_stats":{"mem_rss_kb":100,"core_alive":true},"traffic":[]}`, activeHash), 200))
	if syncRetire1["need_sync"] != true {
		t.Fatalf("expected need_sync=true for retiring node with stale hash, got %v", syncRetire1)
	}
	desiredState, ok := syncRetire1["desired_state"].(map[string]any)
	if !ok {
		t.Fatalf("expected desired_state on retiring sync, got %v", syncRetire1)
	}
	inbounds, _ := desiredState["inbounds"].([]any)
	if len(inbounds) != 0 {
		t.Fatalf("expected empty inbounds for retiring node, got %v", inbounds)
	}
	emptyHash := syncRetire1["config_hash"].(string)

	// Node is still present until agent confirms emptyHash.
	if err := d.QueryRow("SELECT COUNT(*) FROM nodes WHERE id=?", activeID).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 1 {
		t.Fatalf("expected node to remain until agent confirms empty config, count=%d", cnt)
	}

	// Agent applies empty config and reports matching current_config_hash -> node auto-deleted!
	syncRetire2 := jsonObject(t, syncAgent(t, c.app, activeToken, fmt.Sprintf(`{"report_id":"r4","agent_version":"1.0.0","current_config_hash":%q,"sys_stats":{"mem_rss_kb":100,"core_alive":true},"traffic":[]}`, emptyHash), 200))
	if syncRetire2["ok"] != true || syncRetire2["need_sync"] != false {
		t.Fatalf("expected clean ok/need_sync=false on final retirement sync, got %v", syncRetire2)
	}
	if err := d.QueryRow("SELECT COUNT(*) FROM nodes WHERE id=?", activeID).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 0 {
		t.Fatalf("expected node to be auto-deleted after confirming empty config, count=%d", cnt)
	}
	// Subsequent agent sync fails with 401.
	syncAgent(t, c.app, activeToken, fmt.Sprintf(`{"report_id":"r5","agent_version":"1.0.0","current_config_hash":%q,"sys_stats":{"mem_rss_kb":100,"core_alive":true},"traffic":[]}`, emptyHash), 401)
}

func TestNodeRetireCancelForceAndManualDeleteAfterConfirm(t *testing.T) {
	c, d, token := setup(t)
	login(c, token)

	// Node A: test cancel-retire and reset-traffic guard.
	nodeA := jsonObject(t, c.call("POST", "/api/v1/admin/nodes", `{"code":"n-cancel","name":"Cancel Node"}`, 200))
	nodeAID := int64(nodeA["id"].(float64))
	if _, err := d.Exec("UPDATE nodes SET last_seen_at=1700000000, current_config_hash='stale' WHERE id=?", nodeAID); err != nil {
		t.Fatal(err)
	}
	delA := jsonObject(t, c.call("DELETE", fmt.Sprintf("/api/v1/admin/nodes/%d", nodeAID), "", 200))
	if delA["retiring"] != true || delA["deleted"] != false {
		t.Fatalf("expected retiring state, got %v", delA)
	}
	// Simulate paused_quota on a retiring node and verify reset-traffic does not activate it.
	if _, err := d.Exec("UPDATE nodes SET status='paused_quota', traffic_used_bytes=100 WHERE id=?", nodeAID); err != nil {
		t.Fatal(err)
	}
	c.call("POST", fmt.Sprintf("/api/v1/admin/nodes/%d/reset-traffic", nodeAID), "", 200)
	var status string
	if err := d.QueryRow("SELECT status FROM nodes WHERE id=?", nodeAID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status == "active" {
		t.Fatalf("reset-traffic must not reactivate a retiring node")
	}
	// Reset status back to disabled and call cancel-retire.
	if _, err := d.Exec("UPDATE nodes SET status='disabled' WHERE id=?", nodeAID); err != nil {
		t.Fatal(err)
	}
	c.call("POST", fmt.Sprintf("/api/v1/admin/nodes/%d/cancel-retire", nodeAID), "", 200)
	var retiringAt int64
	if err := d.QueryRow("SELECT status, retiring_at FROM nodes WHERE id=?", nodeAID).Scan(&status, &retiringAt); err != nil {
		t.Fatal(err)
	}
	if status != "disabled" || retiringAt != 0 {
		t.Fatalf("after cancel-retire: status=%q retiring_at=%d, want disabled and 0", status, retiringAt)
	}
	// Admin can now intentionally re-enable the node.
	c.call("PUT", fmt.Sprintf("/api/v1/admin/nodes/%d", nodeAID), `{"status":"active"}`, 200)
	// cancel-retire on non-existent node -> 404.
	c.call("POST", "/api/v1/admin/nodes/999999/cancel-retire", "", 404)

	// Node B: test ?force=1 delete while retiring (and before confirmation).
	nodeB := jsonObject(t, c.call("POST", "/api/v1/admin/nodes", `{"code":"n-force","name":"Force Node"}`, 200))
	nodeBID := int64(nodeB["id"].(float64))
	if _, err := d.Exec("UPDATE nodes SET last_seen_at=1700000000, current_config_hash='stale' WHERE id=?", nodeBID); err != nil {
		t.Fatal(err)
	}
	c.call("DELETE", fmt.Sprintf("/api/v1/admin/nodes/%d", nodeBID), "", 200)
	delForce := jsonObject(t, c.call("DELETE", fmt.Sprintf("/api/v1/admin/nodes/%d?force=1", nodeBID), "", 200))
	if delForce["deleted"] != true || delForce["forced"] != true || delForce["retiring"] != false {
		t.Fatalf("force delete = %v, want deleted=true forced=true retiring=false", delForce)
	}
	var cnt int
	if err := d.QueryRow("SELECT COUNT(*) FROM nodes WHERE id=?", nodeBID).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 0 {
		t.Fatalf("expected force-deleted node to be removed, count=%d", cnt)
	}

	// Node C: retiring node with already-matching empty hash deletes immediately on DELETE.
	nodeC := jsonObject(t, c.call("POST", "/api/v1/admin/nodes", `{"code":"n-confirm","name":"Confirm Node"}`, 200))
	nodeCID := int64(nodeC["id"].(float64))
	emptyHash, err := service.EmptyConfigHash(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec("UPDATE nodes SET status='disabled', retiring_at=1700000000, last_seen_at=1700000000, current_config_hash=? WHERE id=?", emptyHash, nodeCID); err != nil {
		t.Fatal(err)
	}
	delConfirm := jsonObject(t, c.call("DELETE", fmt.Sprintf("/api/v1/admin/nodes/%d", nodeCID), "", 200))
	if delConfirm["deleted"] != true || delConfirm["retiring"] != false {
		t.Fatalf("confirmed retiring delete = %v, want deleted=true retiring=false", delConfirm)
	}
}

func TestAgentComponentValidation(t *testing.T) {
	c, _, token := setup(t)
	login(c, token)

	node := jsonObject(t, c.call("POST", "/api/v1/admin/nodes", `{"code":"n-val","name":"Val Node"}`, 200))
	nodeID := int64(node["id"].(float64))

	badValues := []string{
		"bad>char",
		"bad#char",
		"bad\x00null",
		"bad\nnewline",
		"bad\rreturn",
		"bad\tTab",
		"bad\x7fdel",
		"bad\u0085c1",
	}

	for i, badVal := range badValues {
		payload, _ := json.Marshal(map[string]any{
			"username": fmt.Sprintf("user-bad-%d", i),
			"uid":      badVal,
		})
		c.call("POST", "/api/v1/admin/users", string(payload), 400)
	}

	// Valid endpoint baseline for update tests.
	ep := jsonObject(t, c.call("POST", "/api/v1/admin/endpoints", fmt.Sprintf(`{
		"name":"EP Valid","protocol":"vless","physical_node_id":%d,
		"inbound_tag":"vless-ok","tag_suffix":"direct","listen_addr":"::","listen_port":9443,
		"client_host":"example.com","client_port":9443,"allow_gold":1
	}`, nodeID), 200))
	epID := int64(ep["id"].(float64))

	for i, badVal := range badValues {
		// Create with invalid tag_suffix.
		createBadSuffix, _ := json.Marshal(map[string]any{
			"name":             fmt.Sprintf("EP Bad Suffix %d", i),
			"protocol":         "vless",
			"physical_node_id": nodeID,
			"inbound_tag":      fmt.Sprintf("vless-s-%d", i),
			"tag_suffix":       badVal,
			"listen_addr":      "::",
			"listen_port":      10000 + i,
			"client_host":      "example.com",
			"client_port":      10000 + i,
		})
		c.call("POST", "/api/v1/admin/endpoints", string(createBadSuffix), 400)

		// Update with invalid tag_suffix.
		updateBadSuffix, _ := json.Marshal(map[string]any{"tag_suffix": badVal})
		c.call("PUT", fmt.Sprintf("/api/v1/admin/endpoints/%d", epID), string(updateBadSuffix), 400)

		// Create with invalid inbound_tag.
		createBadTag, _ := json.Marshal(map[string]any{
			"name":             fmt.Sprintf("EP Bad Tag %d", i),
			"protocol":         "vless",
			"physical_node_id": nodeID,
			"inbound_tag":      badVal,
			"tag_suffix":       fmt.Sprintf("ok-%d", i),
			"listen_addr":      "::",
			"listen_port":      11000 + i,
			"client_host":      "example.com",
			"client_port":      11000 + i,
		})
		c.call("POST", "/api/v1/admin/endpoints", string(createBadTag), 400)

		// Update with invalid inbound_tag.
		updateBadTag, _ := json.Marshal(map[string]any{"inbound_tag": badVal})
		c.call("PUT", fmt.Sprintf("/api/v1/admin/endpoints/%d", epID), string(updateBadTag), 400)
	}

	// Verify BackupValidationDB schema CHECK constraints also reject '>' in uid and tag_suffix.
	vdb, err := db.BackupValidationDB(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer vdb.Close()
	if _, err := vdb.Exec(`INSERT INTO users(uid,username,sub_token,proxy_uuid,hy2_password) VALUES('bad>uid','u1','st1','pu1','hp1')`); err == nil {
		t.Fatal("expected schema CHECK constraint to reject '>' in users.uid")
	}
	if _, err := vdb.Exec(`INSERT INTO nodes(id,code,name,node_token) VALUES(1,'n1','Node 1','nt1')`); err != nil {
		t.Fatal(err)
	}
	if _, err := vdb.Exec(`INSERT INTO endpoints(name,protocol,physical_node_id,inbound_tag,tag_suffix,listen_port,client_host,client_port) VALUES('ep1','vless',1,'in1','bad>suf',443,'example.com',443)`); err == nil {
		t.Fatal("expected schema CHECK constraint to reject '>' in endpoints.tag_suffix")
	}
}

type pausingReader struct {
	data    []byte
	offset  int
	entered chan struct{}
	release chan struct{}
	once    bool
}

func (p *pausingReader) Read(dst []byte) (int, error) {
	if !p.once {
		p.once = true
		close(p.entered)
		<-p.release
	}
	if p.offset >= len(p.data) {
		return 0, io.EOF
	}
	n := copy(dst, p.data[p.offset:])
	p.offset += n
	return n, nil
}

func TestAdminRotateDecodesBodyBeforeTransaction(t *testing.T) {
	c, d, token := setup(t)
	login(c, token)

	user := jsonObject(t, c.call("POST", "/api/v1/admin/users", `{"username":"rotate-user","uid":"u-rotate-1"}`, 200))
	userID := int64(user["id"].(float64))

	pr := &pausingReader{
		data:    []byte(`{"scope":"both","expected_uid":"u-rotate-1"}`),
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}

	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("http://localhost:3002/api/v1/admin/users/%d/rotate-token", userID), pr)
	req.Header.Set("Origin", "http://localhost:3002")
	for _, cookie := range c.cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.app.ServeHTTP(rec, req)
	}()

	// Wait until the handler starts reading the HTTP request body.
	select {
	case <-pr.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for rotate handler to read request body")
	}

	// While the request body is paused, an independent DB read must succeed without blocking
	// on SQLite's single-connection pool.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var uid string
	if err := d.QueryRowContext(ctx, "SELECT uid FROM users WHERE id=?", userID).Scan(&uid); err != nil {
		close(pr.release)
		t.Fatalf("independent DB read blocked while rotate-token body was paused: %v", err)
	}
	if uid != "u-rotate-1" {
		close(pr.release)
		t.Fatalf("got uid=%q, want u-rotate-1", uid)
	}

	// Unpause body and verify rotation completes cleanly.
	close(pr.release)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for rotate handler to finish")
	}
	if rec.Code != 200 {
		t.Fatalf("POST rotate-token -> %d want 200: %s", rec.Code, rec.Body.String())
	}
	got := jsonObject(t, rec)
	if got["ok"] != true || got["sub_token"] == "" || got["mrs_token"] == "" {
		t.Fatalf("unexpected rotate response: %v", got)
	}
}
