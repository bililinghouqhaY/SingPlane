package handler

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/go-chi/chi/v5"
	"modernc.org/sqlite"
	"net/http"
	"net/url"
	"os"
	"singplane/server/internal/db"
	"singplane/server/internal/service"
	"slices"
	"sort"
	"strings"
)

type resource struct{ list, create, update string }

const endpointFields = "name protocol physical_node_id relay_node_id inbound_tag tag_suffix listen_addr listen_port client_host client_port tls_sni tls_cert_pem tls_key_pem tls_alpn skip_cert_verify reality_public_key reality_private_key reality_short_id reality_handshake_server reality_handshake_port vless_flow hy2_obfs hy2_obfs_password hy2_up_mbps hy2_down_mbps allow_normal allow_silver allow_gold rate_multiplier sort_order enabled"
const nodeOptions = "name region arch os_type traffic_quota_bytes traffic_used_bytes overhead_factor billing_reset_day traffic_reset_day billing_expire_at cost_label status auto_pause_percent base_config_json desired_core_version sort_order"
const userOptions = "tier traffic_limit_bytes upload_bytes download_bytes reset_day expire_at status remark"

var resources = map[string]resource{
	"users":     {"SELECT * FROM users ORDER BY id", "uid username sub_token mrs_token proxy_uuid hy2_password " + userOptions, userOptions},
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
func (a *API) list(r *http.Request, table string, s resource) (any, error) {
	rows, err := db.Rows(r.Context(), a.db, s.list)
	for _, row := range rows {
		redact(row, false)
		if table == "users" {
			delete(row, "sub_token")
			delete(row, "mrs_token")
			delete(row, "proxy_uuid")
			delete(row, "hy2_password")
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
			for _, k := range []string{"uid", "sub_token", "mrs_token", "proxy_uuid", "hy2_password"} {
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
	keys := make([]string, 0, len(fields))
	for k, v := range fields {
		if !slices.Contains(writable, k) {
			return nil, bad("unsupported field: " + k)
		}
		switch t := v.(type) {
		case nil:
			if k != "relay_node_id" {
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
		case "rate_multiplier":
			n, ok := v.(json.Number)
			f, err := n.Float64()
			if !ok || err != nil || f < 0.01 || f > 100 {
				return nil, bad("rate_multiplier must be between 0.01 and 100")
			}
		case "desired_core_version", "sub_token", "mrs_token":
			if _, ok := v.(string); !ok {
				return nil, bad(k + " must be a string")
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
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, bad("no fields supplied")
	}
	sort.Strings(keys)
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
	if (table == "users" || table == "nodes") && (create || fields["status"] == "active" ||
		fields["traffic_used_bytes"] != nil || fields["upload_bytes"] != nil || fields["download_bytes"] != nil ||
		fields["traffic_limit_bytes"] != nil || fields["traffic_quota_bytes"] != nil || fields["auto_pause_percent"] != nil) {
		return a.calibrate(r, table, fields, stmt, args, create)
	}
	rows, err := db.Rows(r.Context(), a.db, stmt+" RETURNING *", args...)
	if err != nil {
		return nil, dbError(err)
	}
	if len(rows) == 0 {
		return nil, sql.ErrNoRows
	}
	return redact(rows[0], create && table == "nodes"), nil
}

// Evaluate thresholds against the saved quota and both saved counters in the same write transaction.
func (a *API) calibrate(r *http.Request, table string, fields db.Record, stmt string, args []any, create bool) (any, error) {
	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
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
			status=CASE WHEN status='paused_quota' AND ? AND (`+belowPause+`) THEN 'active' WHEN status='active' AND NOT (`+belowPause+`) THEN 'paused_quota' ELSE status END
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
	return redact(rows[0], create && table == "nodes"), tx.Commit()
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
func (a *API) rotate(w http.ResponseWriter, r *http.Request) (any, error) {
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	id := chi.URLParam(r, "id")
	tokens, err := rotateTokens(r, tx, id, "")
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
	body := &struct {
		Scope       *string `json:"scope"`
		ExpectedUID *string `json:"expected_uid"`
	}{Scope: new(string)}
	if err := decodeBody(r, &body, true); err != nil {
		return nil, err
	}
	if body == nil || body.Scope == nil {
		return nil, bad("expected an object with an optional string scope")
	}
	if body.ExpectedUID != nil && *body.ExpectedUID != "" {
		actualUID := memberUID
		if actualUID == "" {
			if err := tx.QueryRowContext(r.Context(), "SELECT uid FROM users WHERE id=?", id).Scan(&actualUID); err != nil {
				return nil, err
			}
		}
		if *body.ExpectedUID != actualUID {
			return nil, apiError{409, "user identity has changed"}
		}
	}
	scope := *body.Scope
	if scope == "" {
		scope = "both"
	}
	if scope != "sub" && scope != "mrs" && scope != "both" {
		return nil, bad("scope must be sub, mrs, or both")
	}
	tokens := db.Record{}
	if scope == "sub" || scope == "both" {
		token, err := service.RotateSubToken(r.Context(), tx, id)
		if err != nil {
			return nil, err
		}
		tokens["sub_token"] = token
	}
	if scope == "mrs" || scope == "both" {
		token, err := db.RotateMRSToken(r.Context(), tx, id)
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
