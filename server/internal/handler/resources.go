package handler

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/go-chi/chi/v5"
	"maps"
	"modernc.org/sqlite"
	"net/http"
	"net/url"
	"os"
	"singplane/server/internal/db"
	"singplane/server/internal/service"
	"slices"
	"strings"
	"unicode"
)

type resource struct{ list, create, update string }

const endpointFields = "name protocol physical_node_id relay_node_id relay_managed relay_listen_port relay_target_host relay_target_port inbound_tag tag_suffix listen_addr listen_port client_host client_port tls_sni tls_cert_pem tls_key_pem tls_alpn skip_cert_verify reality_public_key reality_private_key reality_short_id reality_handshake_server reality_handshake_port vless_flow hy2_obfs hy2_obfs_password hy2_up_mbps hy2_down_mbps anytls_padding_scheme allow_normal allow_silver allow_gold rate_multiplier sort_order enabled"
const nodeOptions = "name region arch os_type traffic_quota_bytes traffic_used_bytes overhead_factor billing_reset_day traffic_reset_day billing_expire_at cost_label status auto_pause_percent base_config_json desired_core_version desired_agent_version sort_order"
const userOptions = "tier traffic_limit_bytes upload_bytes download_bytes reset_day expire_at status remark"

var resources = map[string]resource{
	"users":     {"SELECT * FROM users ORDER BY id", "uid username sub_token mrs_token proxy_uuid hy2_password anytls_password " + userOptions, userOptions},
	"nodes":     {`SELECT n.*,last_seen_at>=unixepoch()-180 AS online,coalesce(100.0*traffic_used_bytes/nullif(traffic_quota_bytes,0),0) AS used_percent,(SELECT count(*) FROM endpoints WHERE physical_node_id=n.id OR relay_node_id=n.id) AS endpoint_count FROM nodes n ORDER BY n.sort_order,n.id`, "code node_token core_type " + nodeOptions, nodeOptions},
	"endpoints": {`SELECT e.*,p.code AS physical_node_code,p.name AS physical_node_name,r.code AS relay_node_code,r.name AS relay_node_name FROM endpoints e JOIN nodes p ON p.id=e.physical_node_id LEFT JOIN nodes r ON r.id=e.relay_node_id ORDER BY e.sort_order,e.id`, endpointFields, endpointFields},
}

var endpointSecrets = []string{"reality_private_key", "tls_key_pem", "hy2_obfs_password"}

func redact(row db.Record, includeNodeToken bool) db.Record {
	delete(row, "init_password_hash")
	if !includeNodeToken {
		delete(row, "node_token")
	}
	for _, k := range endpointSecrets {
		if value, ok := row[k]; ok {
			row["has_"+k] = value != ""
			row[k] = ""
		}
	}
	return row
}
func redactUserSecrets(row db.Record) db.Record {
	delete(row, "sub_token")
	delete(row, "mrs_token")
	delete(row, "proxy_uuid")
	delete(row, "hy2_password")
	delete(row, "anytls_password")
	return row
}
func (a *API) list(r *http.Request, table string, s resource) (any, error) {
	rows, err := db.Rows(r.Context(), a.db, s.list)
	var probes map[int64]map[string]service.ProbeResult
	if err == nil && table == "nodes" {
		probes, err = service.NodeProbesMap(r.Context(), a.db)
	}
	for _, row := range rows {
		redact(row, false)
		if table == "users" {
			redactUserSecrets(row)
		}
		if table == "nodes" {
			if id, ok := row["id"].(int64); ok && probes[id] != nil {
				row["probes"] = probes[id]
			} else {
				row["probes"] = map[string]service.ProbeResult{}
			}
		}
		for _, k := range []string{"online", "core_alive"} {
			if v, ok := row[k].(int64); ok {
				row[k] = v != 0
			}
		}
	}
	return db.Record{"items": rows}, err
}
func (a *API) reorderNodes(_ http.ResponseWriter, r *http.Request) (any, error) {
	var body struct {
		IDs []int64 `json:"ids"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if len(body.IDs) == 0 {
		return nil, bad("ids must contain at least one node")
	}
	seen := make(map[int64]bool, len(body.IDs))
	for _, id := range body.IDs {
		if id <= 0 || seen[id] {
			return nil, bad("node ids must be positive and distinct")
		}
		seen[id] = true
	}
	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	stale := apiError{http.StatusConflict, "node list changed; reload before reordering"}
	update, err := tx.PrepareContext(ctx, "UPDATE nodes SET sort_order=? WHERE id=?")
	if err != nil {
		return nil, err
	}
	defer update.Close()
	for idx, id := range body.IDs {
		res, err := update.ExecContext(ctx, (idx+1)*10, id)
		if err != nil {
			return nil, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return nil, err
		}
		if n != 1 {
			return nil, stale
		}
	}
	// The write lock covers the membership check and all tentative updates.
	var total int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM nodes").Scan(&total); err != nil {
		return nil, err
	}
	if len(body.IDs) != total {
		return nil, stale
	}
	return db.Record{"ok": true, "ids": body.IDs}, tx.Commit()
}

func uuid() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
func dbError(err error) error {
	var se *sqlite.Error
	if errors.As(err, &se) && se.Code()&255 == 19 {
		switch se.Code() {
		case 2067, 1555:
			return apiError{409, "a record with this identifier already exists"}
		case 787, 1811:
			return apiError{409, "a related record is missing or still in use"}
		}
		return bad("field constraint failed")
	}
	return err
}

func validAgentComponent(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r == '#' || r == '>' || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validCertificatePEM(raw string) bool {
	if raw == "" {
		return true
	}
	data := []byte(raw)
	for {
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			return false
		}
		// pem.Decode skips malformed blocks and arbitrary leading text.
		consumed := bytes.TrimSpace(data[:len(data)-len(rest)])
		if !bytes.HasPrefix(consumed, []byte("-----BEGIN CERTIFICATE-----")) || bytes.Count(consumed, []byte("-----BEGIN ")) != 1 {
			return false
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return false
		}
		if len(bytes.TrimSpace(rest)) == 0 {
			return true
		}
		data = rest
	}
}
func (a *API) save(r *http.Request, table string, s resource, create bool) (any, error) {
	var fields db.Record
	if err := decode(r, &fields); err != nil {
		return nil, err
	}
	if fields == nil {
		return nil, bad("expected object")
	}
	allowed := s.update
	if create {
		allowed = s.create
		if table == "users" {
			for _, k := range []string{"uid", "sub_token", "mrs_token", "proxy_uuid", "hy2_password", "anytls_password"} {
				if fields[k] == nil || fields[k] == "" {
					switch k {
					case "uid":
						fields[k] = "u" + db.Token()[:16]
					case "proxy_uuid":
						fields[k] = uuid()
					default:
						fields[k] = db.Token()
					}
				}
			}
		}
		if table == "nodes" && (fields["node_token"] == nil || fields["node_token"] == "") {
			fields["node_token"] = db.Token()
		}
	}
	writable := strings.Fields(allowed)
	for k, v := range fields {
		if !slices.Contains(writable, k) {
			return nil, bad("unsupported field: " + k)
		}
		switch t := v.(type) {
		case nil:
			if k != "relay_node_id" && k != "relay_target_host" && k != "relay_target_port" && k != "relay_listen_port" && k != "relay_managed" {
				return nil, bad(k + " cannot be null")
			}
		case string, bool:
		case json.Number:
			if i, err := t.Int64(); err == nil {
				fields[k] = i
			} else if f, err := t.Float64(); err == nil {
				fields[k] = f
			} else {
				return nil, bad("invalid number")
			}
		default:
			return nil, bad("expected scalar for " + k)
		}
		switch k {
		case "tls_cert_pem":
			if raw, ok := v.(string); !ok || !validCertificatePEM(raw) {
				return nil, bad("tls_cert_pem must contain PEM-encoded X.509 certificates")
			}
		case "reality_handshake_server":
			raw, ok := v.(string)
			if !ok {
				return nil, bad("reality_handshake_server must be a string")
			}
			normalized, err := service.NormalizeRealityHandshakeServer(raw)
			if err != nil {
				return nil, bad(err.Error())
			}
			fields[k] = normalized
		case "uid":
			raw, ok := v.(string)
			if !ok || !validAgentComponent(raw) {
				return nil, bad("uid must be non-empty and cannot contain '#', '>', or control characters")
			}
		case "tag_suffix":
			raw, ok := v.(string)
			if !ok || !validAgentComponent(raw) {
				return nil, bad("tag_suffix must be non-empty and cannot contain '#', '>', or control characters")
			}
		case "inbound_tag":
			raw, ok := v.(string)
			if !ok || !validAgentComponent(raw) {
				return nil, bad("inbound_tag must be non-empty and cannot contain '#', '>', or control characters")
			}
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(raw)), "singplane-relay-") {
				return nil, bad("inbound_tag cannot use reserved singplane-relay- prefix")
			}
		case "rate_multiplier":
			n, ok := v.(json.Number)
			f, err := n.Float64()
			if !ok || err != nil || f < 0.01 || f > 100 {
				return nil, bad("rate_multiplier must be between 0.01 and 100")
			}
		case "desired_core_version", "desired_agent_version", "sub_token", "mrs_token", "anytls_password":
			if _, ok := v.(string); !ok {
				return nil, bad(k + " must be a string")
			}
		case "anytls_padding_scheme":
			raw, ok := v.(string)
			if !ok {
				return nil, bad("anytls_padding_scheme must be a string")
			}
			if _, err := service.ParseAnyTLSPaddingScheme(raw); err != nil {
				return nil, bad(err.Error())
			}
		case "traffic_used_bytes", "upload_bytes", "download_bytes":
			if n, ok := fields[k].(int64); !ok || n < 0 {
				return nil, bad(k + " must be a nonnegative integer")
			}
		}
		if k == "base_config_json" {
			raw, ok := v.(string)
			var obj map[string]any
			if !ok || json.Unmarshal([]byte(raw), &obj) != nil || obj == nil {
				return nil, bad("base_config_json must contain a JSON object")
			}
		}
	}
	if len(fields) == 0 {
		return nil, bad("no fields supplied")
	}
	calibrate := (table == "users" || table == "nodes") && (create || fields["status"] == "active" ||
		fields["traffic_used_bytes"] != nil || fields["upload_bytes"] != nil || fields["download_bytes"] != nil ||
		fields["traffic_limit_bytes"] != nil || fields["traffic_quota_bytes"] != nil || fields["auto_pause_percent"] != nil)
	var q db.Querier = a.db
	var tx *sql.Tx
	if calibrate || table == "users" || table == "endpoints" {
		var err error
		tx, err = a.db.BeginTx(r.Context(), nil)
		if err != nil {
			return nil, err
		}
		defer tx.Rollback()
		if table == "users" && !create {
			if _, err := db.UserUID(r.Context(), tx, chi.URLParam(r, "id"), r.URL.Query().Get("expected_uid")); err != nil {
				return nil, err
			}
		}
		if table == "nodes" && !create && fields["status"] == "active" {
			var retiringAt int64
			if err := tx.QueryRowContext(r.Context(), "SELECT retiring_at FROM nodes WHERE id=?", chi.URLParam(r, "id")).Scan(&retiringAt); err != nil {
				return nil, err
			}
			if retiringAt > 0 {
				return nil, apiError{409, "cannot activate a retiring node; cancel retirement first"}
			}
		}
		q = tx
	}
	if table == "endpoints" {
		if err := validateEndpointRelay(r, tx, fields, create); err != nil {
			return nil, err
		}
	}
	keys := slices.Sorted(maps.Keys(fields))
	args := make([]any, 0, len(keys)+1)
	for _, k := range keys {
		args = append(args, fields[k])
	}
	var stmt string
	if create {
		marks := strings.TrimSuffix(strings.Repeat("?,", len(keys)), ",")
		stmt = "INSERT INTO " + table + "(" + strings.Join(keys, ",") + ") VALUES(" + marks + ")"
	} else {
		assign := make([]string, 0, len(keys))
		for _, k := range keys {
			if table == "endpoints" && slices.Contains(endpointSecrets, k) {
				assign = append(assign, k+"=coalesce(nullif(?,''),"+k+")")
			} else {
				assign = append(assign, k+"=?")
			}
		}
		if table == "users" {
			assign = append(assign, "updated_at=unixepoch()")
		}
		stmt = "UPDATE " + table + " SET " + strings.Join(assign, ",") + " WHERE id=?"
		args = append(args, chi.URLParam(r, "id"))
	}
	if calibrate {
		return a.calibrate(r, tx, table, fields, stmt, args, create)
	}
	rows, err := db.Rows(r.Context(), q, stmt+" RETURNING *", args...)
	if err != nil {
		return nil, dbError(err)
	}
	if len(rows) == 0 {
		return nil, sql.ErrNoRows
	}
	if table == "endpoints" {
		if err := validateAnyTLSEndpoint(rows[0]); err != nil {
			return nil, err
		}
	}
	res := redact(rows[0], create && table == "nodes")
	if table == "users" {
		if !create {
			redactUserSecrets(res)
		} else {
			delete(res, "anytls_password")
		}
	}
	if tx != nil {
		return res, tx.Commit()
	}
	return res, nil
}

func validateEndpointRelay(r *http.Request, tx *sql.Tx, fields db.Record, create bool) error {
	current := db.Record{"relay_managed": int64(0), "enabled": int64(1)}
	if !create {
		rows, err := db.Rows(r.Context(), tx, `SELECT id, protocol, enabled, physical_node_id, listen_port,
			relay_node_id, relay_managed, relay_listen_port, relay_target_host, client_port FROM endpoints WHERE id=?`, chi.URLParam(r, "id"))
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return sql.ErrNoRows
		}
		current = rows[0]
	}
	maps.Copy(current, fields)
	for _, nodeKey := range []string{"physical_node_id", "relay_node_id"} {
		if nodeID := current[nodeKey]; nodeID != nil {
			var retiringAt int64
			err := tx.QueryRowContext(r.Context(), "SELECT retiring_at FROM nodes WHERE id=?", nodeID).Scan(&retiringAt)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if err == nil && retiringAt > 0 {
				return apiError{409, "cannot assign endpoint to a retiring node"}
			}
		}
	}
	if current["relay_node_id"] == nil {
		fields["relay_managed"], fields["relay_target_host"], fields["relay_target_port"] = 0, "", 0
		fields["relay_listen_port"] = 0
		current["relay_managed"] = int64(0)
		return validateRelayPorts(r, tx, current)
	}
	switch current["relay_managed"] {
	case true, int64(1):
		fields["relay_managed"] = int64(1)
	case false, int64(0):
		fields["relay_managed"] = int64(0)
	default:
		return bad("relay_managed must be true, false, 0 or 1")
	}
	for _, key := range []string{"relay_listen_port", "relay_target_port"} {
		if v, supplied := fields[key]; supplied {
			if port, ok := v.(int64); !ok || port < 0 || port > 65535 {
				return bad(key + " must be an integer between 0 and 65535")
			}
		}
	}
	if v, supplied := fields["relay_target_host"]; supplied {
		if _, ok := v.(string); !ok {
			return bad("relay_target_host must be a string")
		}
	}
	if fields["relay_managed"] == int64(1) {
		host, _ := current["relay_target_host"].(string)
		normalized, err := service.NormalizeRelayTargetHost(host)
		if err != nil {
			return bad(err.Error())
		}
		fields["relay_target_host"] = normalized
	}
	current["relay_managed"] = fields["relay_managed"]
	return validateRelayPorts(r, tx, current)
}

func validateRelayPorts(r *http.Request, tx *sql.Tx, e db.Record) error {
	relayListen := e["client_port"]
	if port, _ := e["relay_listen_port"].(int64); port > 0 {
		relayListen = port
	}
	isUDP := e["protocol"] == "hysteria2"
	isEnabled := e["enabled"] == true || e["enabled"] == int64(1)
	if isEnabled && !isUDP {
		if lp, _ := e["listen_port"].(int64); lp == 10085 {
			return bad("TCP listen_port 10085 is reserved for sing-box stats API")
		}
		if e["relay_managed"] == int64(1) {
			if rp, _ := relayListen.(int64); rp == 10085 {
				return bad("TCP relay_listen_port 10085 is reserved for sing-box stats API")
			}
		}
	}
	var conflict bool
	err := tx.QueryRowContext(r.Context(), `WITH listeners AS (
		SELECT physical_node_id, listen_port, relay_managed, relay_node_id,
			coalesce(nullif(relay_listen_port,0),client_port) AS local_relay_port
		FROM endpoints WHERE enabled=1 AND id IS NOT :id AND (protocol='hysteria2')=:udp
	) SELECT CAST(:enabled AS NUMERIC)=1 AND EXISTS (
		SELECT 1 FROM listeners WHERE (
			(physical_node_id=:landing AND listen_port=CAST(:listen AS NUMERIC))
			OR (relay_managed=1 AND relay_node_id=:landing AND local_relay_port=CAST(:listen AS NUMERIC))
			OR (:managed=1 AND physical_node_id=:relay AND listen_port=:relayListen)
			OR (:managed=1 AND relay_managed=1 AND relay_node_id=:relay AND local_relay_port=CAST(:relayListen AS NUMERIC))
		))`, sql.Named("enabled", e["enabled"]), sql.Named("id", e["id"]), sql.Named("udp", isUDP),
		sql.Named("landing", e["physical_node_id"]), sql.Named("listen", e["listen_port"]), sql.Named("managed", e["relay_managed"]),
		sql.Named("relay", e["relay_node_id"]), sql.Named("relayListen", relayListen)).Scan(&conflict)
	if err != nil {
		return err
	}
	if conflict {
		return bad("endpoint or managed relay listener conflicts with another endpoint on the same node, network and port")
	}
	return nil
}

func validateAnyTLSEndpoint(fields db.Record) error {
	proto, _ := fields["protocol"].(string)
	cert, _ := fields["tls_cert_pem"].(string)
	key, _ := fields["tls_key_pem"].(string)
	if proto != "anytls" {
		return nil
	}
	if strings.TrimSpace(cert) == "" || strings.TrimSpace(key) == "" {
		return bad("AnyTLS endpoint requires tls_cert_pem and tls_key_pem")
	}
	if _, err := tls.X509KeyPair([]byte(cert), []byte(key)); err != nil {
		return bad("AnyTLS tls_cert_pem and tls_key_pem do not form a valid key pair")
	}
	return nil
}

// Evaluate thresholds against the saved quota and both saved counters in the same write transaction.
func (a *API) calibrate(r *http.Request, tx *sql.Tx, table string, fields db.Record, stmt string, args []any, create bool) (any, error) {
	ctx := r.Context()
	var err error
	if create && table == "users" {
		if fields["sub_token"] == fields["mrs_token"] {
			return nil, apiError{409, "subscription tokens must be distinct"}
		}
		for _, key := range []string{"sub_token", "mrs_token"} {
			taken, err := db.UserTokenInUse(ctx, tx, fields[key].(string))
			if err != nil {
				return nil, err
			}
			if taken {
				return nil, apiError{409, "subscription token already in use"}
			}
		}
	}
	var id int64
	if err := tx.QueryRowContext(ctx, stmt+" RETURNING id", args...).Scan(&id); err != nil {
		return nil, dbError(err)
	}
	var rows []db.Record
	if table == "nodes" {
		const belowPause = "traffic_quota_bytes=0 OR 100.0*traffic_used_bytes < traffic_quota_bytes*auto_pause_percent"
		rows, err = db.Rows(ctx, tx, `UPDATE nodes SET
			alert_80_sent=CASE WHEN traffic_quota_bytes=0 OR traffic_used_bytes < traffic_quota_bytes-traffic_quota_bytes/5 THEN 0 ELSE alert_80_sent END,
			alert_98_sent=CASE WHEN `+belowPause+` THEN 0 ELSE alert_98_sent END,
			status=CASE WHEN status='paused_quota' AND retiring_at=0 AND ? AND (`+belowPause+`) THEN 'active' WHEN status='active' AND NOT (`+belowPause+`) THEN 'paused_quota' ELSE status END
			WHERE id=? RETURNING *`, fields["status"] != "paused_quota", id)
	} else {
		const belowLimit = "traffic_limit_bytes=0 OR upload_bytes+download_bytes < traffic_limit_bytes"
		rows, err = db.Rows(ctx, tx, `UPDATE users SET
			alert_80_sent=CASE WHEN traffic_limit_bytes=0 OR upload_bytes+download_bytes < traffic_limit_bytes-traffic_limit_bytes/5 THEN 0 ELSE alert_80_sent END,
			alert_100_sent=CASE WHEN `+belowLimit+` THEN 0 ELSE alert_100_sent END,
			status=CASE WHEN status='exceeded' AND (`+belowLimit+`) THEN 'active' WHEN status='active' AND NOT (`+belowLimit+`) THEN 'exceeded' ELSE status END
			WHERE id=? RETURNING *`, id)
	}
	if err != nil {
		return nil, dbError(err)
	}
	if len(rows) == 0 {
		return nil, sql.ErrNoRows
	}
	res := redact(rows[0], create && table == "nodes")
	if table == "users" {
		if !create {
			redactUserSecrets(res)
		} else {
			delete(res, "anytls_password")
		}
	}
	return res, tx.Commit()
}
func (a *API) deleteNode(r *http.Request) (any, error) {
	ctx, id := r.Context(), chi.URLParam(r, "id")
	forceParam := r.URL.Query().Get("force")
	force := forceParam == "1" || forceParam == "true"
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var nodeID, lastSeenAt, retiringAt int64
	var status, currentConfigHash string
	if err := tx.QueryRowContext(ctx, "SELECT id,status,last_seen_at,current_config_hash,retiring_at FROM nodes WHERE id=?", id).
		Scan(&nodeID, &status, &lastSeenAt, &currentConfigHash, &retiringAt); err != nil {
		return nil, err
	}
	var endpointRefs int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM endpoints WHERE physical_node_id=? OR relay_node_id=?", nodeID, nodeID).Scan(&endpointRefs); err != nil {
		return nil, err
	}
	if endpointRefs > 0 {
		return nil, apiError{409, "node still referenced by endpoints; remove or reassign endpoints first"}
	}
	emptyHash, err := service.EmptyConfigHash(ctx, tx)
	if err != nil {
		return nil, err
	}
	if force {
		if _, err := tx.ExecContext(ctx, "DELETE FROM nodes WHERE id=?", nodeID); err != nil {
			return nil, dbError(err)
		}
		return db.Record{"ok": true, "deleted": true, "forced": true, "retiring": false}, tx.Commit()
	}
	if lastSeenAt == 0 || (retiringAt > 0 && currentConfigHash == emptyHash) {
		if _, err := tx.ExecContext(ctx, "DELETE FROM nodes WHERE id=?", nodeID); err != nil {
			return nil, dbError(err)
		}
		return db.Record{"ok": true, "deleted": true, "retiring": false}, tx.Commit()
	}
	if _, err := tx.ExecContext(ctx, "UPDATE nodes SET status='disabled', retiring_at=CASE WHEN retiring_at>0 THEN retiring_at ELSE unixepoch() END WHERE id=?", nodeID); err != nil {
		return nil, dbError(err)
	}
	return db.Record{"ok": true, "deleted": false, "retiring": true, "status": "retiring"}, tx.Commit()
}

func (a *API) cancelRetireNode(_ http.ResponseWriter, r *http.Request) (any, error) {
	ctx, id := r.Context(), chi.URLParam(r, "id")
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var retiringAt int64
	if err := tx.QueryRowContext(ctx, "SELECT retiring_at FROM nodes WHERE id=?", id).Scan(&retiringAt); err != nil {
		return nil, err
	}
	if retiringAt > 0 {
		if _, err := tx.ExecContext(ctx, "UPDATE nodes SET retiring_at=0 WHERE id=? AND retiring_at>0", id); err != nil {
			return nil, dbError(err)
		}
	}
	return db.Record{"ok": true}, tx.Commit()
}

func (a *API) deleteUser(r *http.Request) (any, error) {
	ctx, id := r.Context(), chi.URLParam(r, "id")
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	uid, err := db.UserUID(ctx, tx, id, r.URL.Query().Get("expected_uid"))
	if err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM users WHERE id=?", id); err != nil {
		return nil, dbError(err)
	}
	if err = service.PruneLegacyTokens(ctx, tx, uid); err != nil {
		return nil, err
	}
	return db.Record{"ok": true}, tx.Commit()
}

func (a *API) resetUserTraffic(_ http.ResponseWriter, r *http.Request) (any, error) {
	ctx, id := r.Context(), chi.URLParam(r, "id")
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := db.UserUID(ctx, tx, id, r.URL.Query().Get("expected_uid")); err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE users SET upload_bytes=0,download_bytes=0,alert_80_sent=0,alert_100_sent=0,
		status=CASE status WHEN 'exceeded' THEN 'active' ELSE status END,updated_at=unixepoch() WHERE id=?`, id); err != nil {
		return nil, dbError(err)
	}
	return db.Record{"ok": true}, tx.Commit()
}

func (a *API) change(r *http.Request, stmt string, args ...any) (any, error) {
	res, err := a.db.ExecContext(r.Context(), stmt, args...)
	if err != nil {
		return nil, dbError(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, sql.ErrNoRows
	}
	return db.Record{"ok": true}, nil
}

type rotateTokensRequest struct {
	Scope       string
	ExpectedUID string
}

func decodeRotateTokensRequest(r *http.Request) (rotateTokensRequest, error) {
	body := &struct {
		Scope       *string `json:"scope"`
		ExpectedUID *string `json:"expected_uid"`
	}{Scope: new(string)}
	if err := decodeBody(r, &body, true); err != nil {
		return rotateTokensRequest{}, err
	}
	if body == nil || body.Scope == nil {
		return rotateTokensRequest{}, bad("expected an object with an optional string scope")
	}
	scope := *body.Scope
	if scope == "" {
		scope = "both"
	}
	if scope != "sub" && scope != "mrs" && scope != "both" {
		return rotateTokensRequest{}, bad("scope must be sub, mrs, or both")
	}
	var expectedUID string
	if body.ExpectedUID != nil {
		expectedUID = *body.ExpectedUID
	}
	return rotateTokensRequest{Scope: scope, ExpectedUID: expectedUID}, nil
}

func (a *API) rotate(w http.ResponseWriter, r *http.Request) (any, error) {
	req, err := decodeRotateTokensRequest(r)
	if err != nil {
		return nil, err
	}
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	id := chi.URLParam(r, "id")
	tokens, err := rotateTokensBody(r.Context(), tx, id, "", req)
	if err != nil {
		return nil, err
	}
	links, err := subscriptionURLs(r, tx, id, "")
	if err != nil {
		return nil, err
	}
	for key, token := range tokens {
		links[key] = token
	}
	links["ok"] = true
	return links, tx.Commit()
}

func rotateTokens(r *http.Request, tx *sql.Tx, id any, memberUID string) (db.Record, error) {
	req, err := decodeRotateTokensRequest(r)
	if err != nil {
		return nil, err
	}
	return rotateTokensBody(r.Context(), tx, id, memberUID, req)
}

func rotateTokensBody(ctx context.Context, tx *sql.Tx, id any, memberUID string, req rotateTokensRequest) (db.Record, error) {
	if req.ExpectedUID != "" {
		actualUID := memberUID
		if actualUID == "" {
			if err := tx.QueryRowContext(ctx, "SELECT uid FROM users WHERE id=?", id).Scan(&actualUID); err != nil {
				return nil, err
			}
		}
		if req.ExpectedUID != actualUID {
			return nil, apiError{409, "user identity has changed"}
		}
	}
	scope := req.Scope
	if scope == "" {
		scope = "both"
	}
	if scope != "sub" && scope != "mrs" && scope != "both" {
		return nil, bad("scope must be sub, mrs, or both")
	}
	tokens := db.Record{}
	if scope == "sub" || scope == "both" {
		token, err := service.RotateSubToken(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		tokens["sub_token"] = token
	}
	if scope == "mrs" || scope == "both" {
		token, err := db.RotateMRSToken(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		tokens["mrs_token"] = token
	}
	return tokens, nil
}
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
func (a *API) install(w http.ResponseWriter, r *http.Request) (any, error) {
	var panel, token, code, version, subDomain, subBase string
	err := a.db.QueryRowContext(r.Context(), `SELECT node_token,code,
		(SELECT value FROM system_settings WHERE key='panel_base_url'),
		(SELECT value FROM system_settings WHERE key='sub_domain'),
		(SELECT value FROM system_settings WHERE key='sub_base_url'),
		coalesce((SELECT value FROM system_settings WHERE key='singbox_target_version'),'')
		FROM nodes WHERE id=?`, chi.URLParam(r, "id")).Scan(&token, &code, &panel, &subDomain, &subBase, &version)
	if err != nil {
		return nil, err
	}
	if expected := r.URL.Query().Get("expected_code"); expected != "" && expected != code {
		return nil, apiError{409, "node identity has changed"}
	}
	if subDomain == "" {
		base, err := url.Parse(subBase)
		if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil {
			return nil, bad("configure an HTTPS subscription origin for the installer")
		}
		subDomain = base.Host
	}
	script := os.Getenv("SINGPLANE_INSTALL_SCRIPT_URL")
	if script == "" {
		script = "https://" + subDomain + "/install-agent.sh"
	}
	u, err := url.Parse(script)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || !strings.EqualFold(u.Host, subDomain) || u.User != nil || u.Fragment != "" {
		return nil, bad("installer URL must use HTTPS on the configured subscription origin")
	}
	command := `(umask 077 && tmp=$(mktemp) && trap 'rm -f -- "$tmp"' EXIT && status=$(curl --disable --globoff --proto '=https' -fsS -o "$tmp" -w '%{http_code}' -- ` + shellQuote(script) +
		`) && [ "$status" = 200 ] && SINGPLANE_NODE_TOKEN=` + shellQuote(token) + ` sh "$tmp" --panel-url ` + shellQuote(panel) + " --node-code " + shellQuote(code)
	if realm := r.URL.Query().Get("with_realm"); realm == "1" || realm == "true" {
		command += " --with-realm"
	}
	if version != "" {
		command += " --singbox-version " + shellQuote(strings.TrimPrefix(version, "v"))
	}
	return db.Record{"node_token": token, "panel_url": panel, "command": command + ")"}, nil
}
