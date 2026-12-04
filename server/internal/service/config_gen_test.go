package service_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"singplane/server/internal/db"
	"singplane/server/internal/service"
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
		reply, err := b.Sync(ctx, "jp5token", service.Report{ID: status, Hash: h}, time.Unix(now, 0))
		if err != nil || !reply.NeedSync || reply.State == nil || reply.State.Inbounds == nil || len(reply.State.Inbounds) != 0 || reply.Hash != h3 {
			t.Fatal(status, reply, err)
		}
		ack, err := b.Sync(ctx, "jp5token", service.Report{ID: status + "-applied", Hash: h3}, time.Unix(now, 0))
		if err != nil || ack.NeedSync || ack.State != nil || ack.Hash != h3 {
			t.Fatal(status, ack, err)
		}
	}
}
