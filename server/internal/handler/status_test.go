package handler_test

import (
	"reflect"
	"testing"
	"time"
)

const statusPath = "/api/v1/admin/status"

func TestReorderNodes(t *testing.T) {
	const nodesPath = "/api/v1/admin/nodes"
	const reorderPath = nodesPath + "/reorder"
	c, d, token := setup(t)
	c.call("POST", reorderPath, `{"ids":[3,1,2]}`, 401)
	login(c, token)
	if _, err := d.Exec(`INSERT INTO nodes(id,code,name,node_token,status) VALUES
		(1,'a','A','one','active'), (2,'b','B','two','disabled'), (3,'c','C','three','active')`); err != nil {
		t.Fatal(err)
	}
	got := jsonObject(t, c.call("POST", reorderPath, `{"ids":[3,1,2]}`, 200))
	if got["ok"] != true || !reflect.DeepEqual(got["ids"], []any{3.0, 1.0, 2.0}) {
		t.Fatalf("reorder response = %v", got)
	}
	for _, tc := range []struct {
		body string
		code int
	}{
		{`{"ids":[]}`, 400}, {`{"ids":[0,1,3]}`, 400}, {`{"ids":[-2,1,3]}`, 400},
		{`{"ids":[2,1,2]}`, 400}, {`{"ids":[2,1]}`, 409}, {`{"ids":[2,1,99]}`, 409},
	} {
		c.call("POST", reorderPath, tc.body, tc.code)
	}
	items := jsonObject(t, c.call("GET", nodesPath, "", 200))["items"].([]any)
	if len(items) != 3 {
		t.Fatalf("node count = %d, want 3", len(items))
	}
	for i, id := range []float64{3, 1, 2} {
		node := items[i].(map[string]any)
		if node["id"] != id || node["sort_order"] != float64((i+1)*10) {
			t.Errorf("node at index %d has id %v and sort_order %v", i, node["id"], node["sort_order"])
		}
	}
	active := jsonObject(t, c.call("GET", statusPath, "", 200))["nodes"].([]any)
	if len(active) != 2 || active[0].(map[string]any)["id"] != 3.0 || active[1].(map[string]any)["id"] != 1.0 {
		t.Fatal("status did not return active nodes in the saved order")
	}
}

func TestAdminStatusAccessAndEmptyInventory(t *testing.T) {
	c, _, token := setup(t)
	c.call("GET", statusPath, "", 401)
	login(c, token)
	start := time.Now().Unix()
	got := jsonObject(t, c.call("GET", statusPath, "", 200))
	if ts, ok := got["generated_at"].(float64); !ok || ts < float64(start) || ts > float64(time.Now().Unix()) {
		t.Errorf("generated_at = %v", got["generated_at"])
	}
	want := map[string]any{
		"state": "degraded", "online_count": 0.0, "total_count": 0.0, "nodes_online": 0.0,
		"nodes_total": 0.0, "overall_uptime_60h": 0.0, "overall_uptime_30d": 0.0,
	}
	if !reflect.DeepEqual(got["status_summary"], want) {
		t.Errorf("empty summary = %v", got["status_summary"])
	}
	for _, key := range []string{"endpoints", "nodes"} {
		if !reflect.DeepEqual(got[key], []any{}) {
			t.Errorf("%s = %#v, want []", key, got[key])
		}
	}
}

func TestAdminStatusInventoryAndUptime(t *testing.T) {
	c, d, token := setup(t)
	login(c, token)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := d.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().Unix()
	hour := now - now%3600 - 3600
	exec(`INSERT INTO nodes(id,code,name,region,status,node_token,last_seen_at,core_alive) VALUES
		(1,'landing-a','Tokyo','JP','active','secret-1',?,1),
		(2,'edge-b','Relay','DE','active','secret-2',?,1),
		(3,'edge-c','Idle','US','active','secret-3',?,1),
		(4,'edge-d','Paused','FR','paused_quota','secret-4',?,1)`, now, now, now, now)
	exec(`INSERT INTO endpoints(id,name,sort_order,physical_node_id,relay_node_id,enabled,protocol,
		tag_suffix,inbound_tag,listen_port,client_port,client_host,rate_multiplier,tls_key_pem) VALUES
		(1,'Direct',20,1,NULL,1,'vless','a','a',443,443,'test',1,'secret-a'),
		(2,'Relay',10,1,2,1,'vless','b','b',444,444,'test',1.5,'secret-b'),
		(3,'Second direct',20,1,NULL,1,'hysteria2','c','c',445,445,'test',2,'secret-c'),
		(4,'Disabled',1,1,NULL,0,'vless','d','d',446,446,'test',1,'secret-d'),
		(5,'Paused physical',1,4,NULL,1,'vless','e','e',447,447,'test',1,'secret-e'),
		(6,'Paused relay',1,1,4,1,'vless','f','f',448,448,'test',1,'secret-f')`)
	exec(`INSERT INTO node_uptime_buckets(node_id,bucket_ts,ok_checks,fail_checks) VALUES
		(1,?,15,5),(2,?,10,10),(1,?,20,0),(2,?,20,0)`, hour, hour, hour-7*86400, hour-7*86400)

	read := func(state string, online, total, nodesOnline int) map[string]any {
		t.Helper()
		got := jsonObject(t, c.call("GET", statusPath, "", 200))
		summary := got["status_summary"].(map[string]any)
		if summary["state"] != state || summary["online_count"] != float64(online) ||
			summary["total_count"] != float64(total) || summary["nodes_online"] != float64(nodesOnline) ||
			summary["nodes_total"] != 3.0 {
			t.Fatalf("summary = %v, want %s with %d/%d endpoints and %d/3 nodes", summary, state, online, total, nodesOnline)
		}
		return got
	}
	got := read("operational", 3, 3, 3)
	summary := got["status_summary"].(map[string]any)
	if summary["overall_uptime_60h"] != 62.5 || summary["overall_uptime_30d"] != 81.25 {
		t.Errorf("endpoint-weighted uptime = %v", summary)
	}
	eps := got["endpoints"].([]any)
	nodes := got["nodes"].([]any)
	if len(eps) != 3 || len(nodes) != 3 {
		t.Fatalf("inventory lengths = %d endpoints and %d nodes", len(eps), len(nodes))
	}
	relay := eps[0].(map[string]any)
	direct := eps[1].(map[string]any)
	if direct["id"] != 1.0 || direct["is_relay"] != false || direct["relay_node_code"] != "" ||
		eps[2].(map[string]any)["id"] != 3.0 {
		t.Fatal("incorrect direct endpoint order or relay metadata")
	}
	// Require an exact field set, so new private columns cannot leak into the response.
	checkMetadata := func(row, want map[string]any) {
		t.Helper()
		meta := make(map[string]any)
		for k, v := range row {
			if k != "bars_30d" && k != "bars_60h" {
				meta[k] = v
			}
		}
		if !reflect.DeepEqual(meta, want) {
			t.Errorf("metadata = %v, want %v", meta, want)
		}
	}
	checkMetadata(relay, map[string]any{
		"id": 2.0, "name": "Relay", "protocol": "vless", "region": "JP", "rate_multiplier": 1.5,
		"enabled": 1.0, "physical_node_code": "landing-a", "relay_node_code": "edge-b", "is_relay": true,
		"online": true, "uptime_60h": 37.5, "uptime_30d": 68.75,
	})
	physical := nodes[0].(map[string]any)
	checkMetadata(physical, map[string]any{
		"id": 1.0, "name": "Tokyo", "code": "landing-a", "region": "JP", "status": "active",
		"last_seen_at": float64(now), "last_error": "", "core_alive": 1.0,
		"last_tcp_conns": 0.0, "last_udp_conns": 0.0,
		"online": true, "uptime_60h": 75.0, "uptime_30d": 87.5,
		"probe_requested_at": 0.0, "probes": map[string]any{},
	})
	if nodes[1].(map[string]any)["code"] != "edge-b" || nodes[2].(map[string]any)["code"] != "edge-c" {
		t.Fatal("expected active nodes with equal sort_order ordered by id, including the idle node")
	}
	for _, window := range []struct {
		key         string
		step, count int64
	}{{"bars_60h", 3600, 60}, {"bars_30d", 86400, 30}} {
		ts := int64(got["generated_at"].(float64))
		first := ts - ts%window.step - (window.count-1)*window.step
		bars := relay[window.key].([]any)
		if int64(len(bars)) != window.count {
			t.Fatalf("%s length = %d", window.key, len(bars))
		}
		index := (hour - first) / window.step
		want := map[string]any{"ts": float64(first + index*window.step), "ok": 8.0, "fail": 12.0, "pct": 37.5, "status": "down"}
		if !reflect.DeepEqual(bars[index], want) {
			t.Errorf("%s joint uptime = %v, want %v", window.key, bars[index], want)
		}
		if !reflect.DeepEqual(physical[window.key], direct[window.key]) {
			t.Errorf("%s mismatch between direct endpoint and physical node", window.key)
		}
		empty := nodes[2].(map[string]any)[window.key].([]any)
		if int64(len(empty)) != window.count || empty[0].(map[string]any)["status"] != "none" {
			t.Errorf("%s missing unsampled history for idle node", window.key)
		}
	}

	exec("UPDATE nodes SET last_error='core stopped' WHERE id=3")
	got = read("degraded", 3, 3, 2)
	idle := got["nodes"].([]any)[2].(map[string]any)
	if idle["last_error"] != "core stopped" || idle["online"] != false {
		t.Error("missing idle node failure")
	}
	exec("UPDATE nodes SET last_seen_at=0 WHERE id=2")
	got = read("degraded", 2, 3, 1)
	if got["endpoints"].([]any)[0].(map[string]any)["online"] != false {
		t.Error("relay endpoint stayed online after relay heartbeat expired")
	}
	exec("UPDATE nodes SET last_error='' WHERE id=3")
	exec("UPDATE nodes SET core_alive=0 WHERE id=1")
	read("outage", 0, 3, 1)
	exec("UPDATE endpoints SET enabled=0")
	exec("UPDATE nodes SET core_alive=0")
	read("outage", 0, 0, 0)
}
