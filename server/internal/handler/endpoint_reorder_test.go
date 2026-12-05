package handler

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"singplane/server/internal/db"
)

func TestReorderEndpoints(t *testing.T) {
	conn, err := db.Open(filepath.Join(t.TempDir(), "api.db"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := conn.Exec(`INSERT INTO nodes(id,code,name,node_token) VALUES(1,'jp','Tokyo','test');
		INSERT INTO endpoints(id,name,physical_node_id,enabled,protocol,tag_suffix,inbound_tag,
			listen_port,client_port,client_host,sort_order) VALUES
		(1,'One',1,1,'vless','a','a',443,443,'test',100),
		(2,'Two',1,0,'vless','b','b',444,444,'test',100),
		(3,'Three',1,1,'hysteria2','c','c',445,445,'test',100)`); err != nil {
		t.Fatal(err)
	}
	api := &API{db: conn}
	reorder := func(body string) (any, error) {
		return api.reorderEndpoints(nil, httptest.NewRequest(http.MethodPost, "/endpoints/reorder", strings.NewReader(body)))
	}
	order := []int64{3, 2, 1}
	// A repeated save must also succeed when every row already has the requested position.
	for i := 0; i < 2; i++ {
		got, err := reorder(`{"ids":[3,2,1]}`)
		if err != nil {
			t.Fatal(err)
		}
		result := got.(db.Record)
		if result["ok"] != true || !slices.Equal(result["ids"].([]int64), order) {
			t.Fatalf("reorder response = %v", result)
		}
	}
	checkSavedOrder := func(t *testing.T) {
		t.Helper()
		list, err := api.list(httptest.NewRequest(http.MethodGet, "/endpoints", nil), "endpoints", resources["endpoints"])
		if err != nil {
			t.Fatal(err)
		}
		rows := list.(db.Record)["items"].([]db.Record)
		if len(rows) != len(order) {
			t.Fatalf("endpoint count = %d, want %d", len(rows), len(order))
		}
		for i, row := range rows {
			if row["id"] != order[i] || row["sort_order"] != int64((i+1)*10) {
				t.Fatalf("endpoint at index %d has id %v and sort_order %v", i, row["id"], row["sort_order"])
			}
		}
	}
	checkSavedOrder(t)
	status, err := api.adminStatus(nil, httptest.NewRequest(http.MethodGet, "/status", nil))
	if err != nil {
		t.Fatal(err)
	}
	active := status.(db.Record)["endpoints"].([]db.Record)
	if len(active) != 2 || active[0]["id"] != int64(3) || active[1]["id"] != int64(1) {
		t.Fatalf("status endpoints did not follow the saved order of enabled endpoints")
	}

	for _, tc := range []struct {
		name, body string
		code       int
	}{
		{"empty", `{"ids":[]}`, 400},
		{"absent", `{}`, 400},
		{"malformed", `{"ids":[1.5]}`, 400},
		{"zero", `{"ids":[1,0,3]}`, 400},
		{"negative", `{"ids":[1,-2,3]}`, 400},
		{"duplicate", `{"ids":[1,2,1]}`, 400},
		{"missing", `{"ids":[1,3]}`, 409},
		{"extra", `{"ids":[1,2,3,99]}`, 409},
		{"stale", `{"ids":[1,2,99]}`, 409},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := reorder(tc.body)
			var got apiError
			if !errors.As(err, &got) || got.status != tc.code {
				t.Fatalf("error = %v, want status %d", err, tc.code)
			}
			if tc.code == 409 && got.message != "endpoint list changed; reload before reordering" {
				t.Errorf("unexpected conflict message %q", got.message)
			}
			checkSavedOrder(t)
		})
	}
}
