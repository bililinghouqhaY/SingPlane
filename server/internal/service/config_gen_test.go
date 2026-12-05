package service_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"singplane/server/internal/db"
	"singplane/server/internal/service"
	"slices"
	"testing"
	"time"
)

func addHy2(t *testing.T, d *sql.DB) {
	execSQL(t, d, `INSERT INTO endpoints(id,name,protocol,physical_node_id,inbound_tag,tag_suffix,listen_port,client_host,client_port,tls_sni,tls_cert_pem,tls_key_pem,tls_alpn,skip_cert_verify,hy2_obfs,hy2_obfs_password,hy2_up_mbps,hy2_down_mbps,allow_normal)
 VALUES(2,'Japan Hysteria','hysteria2',1,'a-hy2','direct',8443,'hy.example',49568,'hy.example','CERT'||char(10)||'PEM','KEY'||char(10)||'PEM','["h3"]',1,'salamander','obfs-secret',20,80,1)`)
}
func TestBothProtocolsAndCanonicalHash(t *testing.T) {
	d := fixture(t)
	addHy2(t, d)
	ctx := context.Background()
	now := time.Now().Unix()
	execSQL(t, d, `INSERT INTO users(uid,username,sub_token,proxy_uuid,hy2_password,tier) VALUES('user-a','Bob','sub2','22222222-2222-4222-8222-222222222222','other-secret','normal'),('expired','Expired','e','e','e','gold')`)
	execSQL(t, d, "UPDATE users SET expire_at=? WHERE uid='expired'", now)
	s, h, err := service.Config(ctx, d, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Inbounds) != 2 {
		t.Fatal(s)
	}
	hy, v := s.Inbounds[0], s.Inbounds[1]
	if hy["protocol"] != "hysteria2" || hy["tls_cert_pem"] != "CERT\nPEM" || hy["tls_key_pem"] != "KEY\nPEM" || hy["tls_alpn"].([]string)[0] != "h3" || hy["listen_port"] != int64(8443) || hy["hy2_up_mbps"] != int64(20) {
		t.Fatal("hy2 parameters")
	}
	members := hy["users"].([]db.Record)
	if len(members) != 2 || members[0]["uid"] != "user-a" || members[1]["password"] != "secret1" {
		t.Fatal("members", members)
	}
	if v["flow"] != "xtls-rprx-vision" || v["reality_private_key"] != "private" || len(v["users"].([]db.Record)) != 1 || v["users"].([]db.Record)[0]["uuid"] == nil {
		t.Fatal("vless parameters")
	}
	data, _ := json.Marshal(s)
	var wire map[string]any
	if err := json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	sorted, err := json.Marshal(wire)
	if _, ok := wire["relays"]; ok {
		t.Fatal("unmanaged state includes relays")
	}
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(sorted)) != h {
		t.Fatal("noncanonical digest")
	}
	_, h2, err := service.Config(ctx, d, 1, now)
	if err != nil || h2 != h {
		t.Fatal("unstable digest", err)
	}
	execSQL(t, d, "UPDATE nodes SET status='disabled' WHERE id=1")
	empty, h3, err := service.Config(ctx, d, 1, now)
	if err != nil || empty.Inbounds == nil || len(empty.Inbounds) != 0 || h3 == h {
		t.Fatal("disabled state", err)
	}
	canonical, err := json.Marshal(empty)
	if err != nil || h3 != fmt.Sprintf("%x", sha256.Sum256(canonical)) {
		t.Fatal("incorrect withdrawal hash")
	}
	for _, status := range []string{"disabled", "paused_quota"} {
		execSQL(t, d, "UPDATE nodes SET status=? WHERE id=1", status)
		b := service.Billing{DB: d}
		reply, err := b.Sync(ctx, "landing-atoken", service.Report{ID: status, Hash: h}, time.Unix(now, 0))
		if err != nil || !reply.NeedSync || reply.State == nil || reply.State.Inbounds == nil || len(reply.State.Inbounds) != 0 || reply.Hash != h3 {
			t.Fatal(status, reply, err)
		}
		ack, err := b.Sync(ctx, "landing-atoken", service.Report{ID: status + "-applied", Hash: h3}, time.Unix(now, 0))
		if err != nil || ack.NeedSync || ack.State != nil || ack.Hash != h3 {
			t.Fatal(status, ack, err)
		}
	}
}

func TestManagedRelayDesiredState(t *testing.T) {
	d := fixture(t)
	const now = 1000
	config := func(node int64) (service.State, string) {
		t.Helper()
		state, hash, err := service.Config(context.Background(), d, node, now)
		if err != nil {
			t.Fatal(err)
		}
		return state, hash
	}
	empty, emptyHash := config(2)
	if len(empty.Relays) != 0 {
		t.Fatal("unmanaged endpoint emitted a forward")
	}
	addHy2(t, d)
	execSQL(t, d, `UPDATE endpoints SET relay_managed=1, relay_node_id=2, relay_target_host=' landing.example ';
		UPDATE endpoints SET relay_target_port=9443 WHERE id=1;
		INSERT INTO endpoints(id,name,protocol,physical_node_id,relay_node_id,inbound_tag,tag_suffix,
			listen_port,client_host,client_port,relay_managed,relay_target_host)
		VALUES(3,'TLS','anytls',1,2,'tls','tls',443,'relay.example',444,1,'2001:db8::1')`)
	want := []service.RelayForward{
		{ListenAddr: "::", ListenPort: 59425, Network: "tcp", Tag: "singplane-relay-1", TargetHost: "landing.example", TargetPort: 9443},
		{ListenAddr: "::", ListenPort: 49568, Network: "udp", Tag: "singplane-relay-2", TargetHost: "landing.example", TargetPort: 8443},
		{ListenAddr: "::", ListenPort: 444, Network: "tcp", Tag: "singplane-relay-3", TargetHost: "2001:db8::1", TargetPort: 443},
	}
	state, activeHash := config(2)
	if !slices.Equal(state.Relays, want) || len(state.Inbounds) != 0 || activeHash == emptyHash {
		t.Fatalf("relay node state = %+v", state)
	}
	execSQL(t, d, "UPDATE endpoints SET relay_listen_port=8444 WHERE id=1 AND client_port=59425")
	withNAT, natHash := config(2)
	wantNAT := slices.Clone(want)
	wantNAT[0].ListenPort = 8444
	if !slices.Equal(withNAT.Relays, wantNAT) || natHash == activeHash {
		t.Fatalf("relay node behind NAT = %+v", withNAT.Relays)
	}
	execSQL(t, d, "UPDATE endpoints SET relay_listen_port=0 WHERE id=1")
	if fallback, hash := config(2); !slices.Equal(fallback.Relays, want) || hash != activeHash {
		t.Fatalf("expected original client port 59425 and hash after reset, got %+v", fallback.Relays)
	}
	landing, _ := config(1)
	if len(landing.Relays) != 0 || len(landing.Inbounds) != 3 {
		t.Fatal("landing node did not retain just its protocol inbounds")
	}
	raw, err := json.Marshal(state)
	var sorted map[string]any
	if err != nil || json.Unmarshal(raw, &sorted) != nil {
		t.Fatal("invalid state JSON")
	}
	canonical, err := json.Marshal(sorted)
	if err != nil || activeHash != fmt.Sprintf("%x", sha256.Sum256(canonical)) {
		t.Fatal("managed relay digest must match recursively sorted JSON")
	}
	execSQL(t, d, "UPDATE users SET tier='normal'")
	if state, _ := config(2); !slices.Equal(state.Relays, want[1:2]) {
		t.Fatalf("normal member should enable only the Hysteria2 relay, got %+v", state.Relays)
	}
	execSQL(t, d, "UPDATE users SET tier='gold'")
	for _, tc := range []struct{ reason, withdraw, restore string }{
		{"paused landing", "UPDATE nodes SET status='paused_quota' WHERE id=1", "UPDATE nodes SET status='active' WHERE id=1"},
		{"paused relay", "UPDATE nodes SET status='paused_quota' WHERE id=2", "UPDATE nodes SET status='active' WHERE id=2"},
		{"inactive user", "UPDATE users SET status='disabled'", "UPDATE users SET status='active'"},
		{"expired user", "UPDATE users SET expire_at=1000", "UPDATE users SET expire_at=1001"},
		{"ineligible tier", "UPDATE users SET tier='silver'", "UPDATE users SET tier='gold'"},
		{"disabled endpoints", "UPDATE endpoints SET enabled=0", "UPDATE endpoints SET enabled=1"},
		{"missing target", "UPDATE endpoints SET relay_target_host='  '", ""},
	} {
		execSQL(t, d, tc.withdraw)
		state, hash := config(2)
		if len(state.Relays) != 0 || hash != emptyHash {
			t.Fatalf("%s: expected original empty state, got %+v", tc.reason, state)
		}
		if tc.restore != "" {
			execSQL(t, d, tc.restore)
			if _, hash := config(2); hash != activeHash {
				t.Fatalf("%s: original relay state did not return", tc.reason)
			}
		}
	}
}
