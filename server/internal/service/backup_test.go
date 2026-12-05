package service_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"

	"singplane/server/internal/service"
)

func TestBackupManagedRelayAndLegacyDefaults(t *testing.T) {
	d := fixture(t)
	ctx := context.Background()
	execSQL(t, d, "UPDATE endpoints SET relay_managed=1, relay_listen_port=8444, relay_target_host='landing.example', relay_target_port=8443 WHERE id=1")
	data, _, err := service.ExportBackup(ctx, d, 0, "full")
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := service.DecodeBackup(ctx, data, "")
	if err != nil {
		t.Fatal(err)
	}
	e := b.Endpoints[0]
	if e["relay_managed"] != json.Number("1") || e["relay_listen_port"] != json.Number("8444") || e["relay_target_host"] != "landing.example" || e["relay_target_port"] != json.Number("8443") {
		t.Fatal("export did not preserve managed relay fields")
	}
	restore := func(wantManaged, wantListen int, wantHost string, wantPort int) {
		t.Helper()
		if _, err := service.RestoreBackup(ctx, d, b, "full", "admin"); err != nil {
			t.Fatal(err)
		}
		var managed, listen, port, relay int
		var host string
		err := d.QueryRow("SELECT relay_node_id,relay_managed,relay_listen_port,relay_target_host,relay_target_port FROM endpoints WHERE id=1").Scan(&relay, &managed, &listen, &host, &port)
		if err != nil || relay != 2 || managed != wantManaged || listen != wantListen || host != wantHost || port != wantPort {
			t.Fatalf("restored relay = %d %d %d %q %d, %v", relay, managed, listen, host, port, err)
		}
	}
	execSQL(t, d, "DELETE FROM endpoints")
	restore(1, 8444, "landing.example", 8443)

	readLegacy := func(missing ...string) {
		t.Helper()
		for _, key := range missing {
			delete(b.Endpoints[0], key)
		}
		b.SHA256 = ""
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		b.SHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
		raw, err = json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		b, _, err = service.DecodeBackup(ctx, raw, "")
		if err != nil {
			t.Fatal(err)
		}
	}
	readLegacy("relay_listen_port")
	restore(1, 0, "landing.example", 8443)
	readLegacy("relay_managed", "relay_target_host", "relay_target_port")
	restore(0, 0, "", 0)
}
