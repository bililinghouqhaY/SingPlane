package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"singplane/server/internal/db"
	"slices"
	"strings"
)

type RelayForward struct {
	ListenAddr string `json:"listen_addr"`
	ListenPort int    `json:"listen_port"`
	Network    string `json:"network"`
	Tag        string `json:"tag"`
	TargetHost string `json:"target_host"`
	TargetPort int    `json:"target_port"`
}

type State struct {
	CoreType       string             `json:"core_type"`
	Inbounds       []db.Record        `json:"inbounds"`
	LogLevel       string             `json:"log_level"`
	Relays         []RelayForward     `json:"relays,omitempty"`
	SecurityPolicy NodeSecurityPolicy `json:"security_policy"`
	StatsListen    string             `json:"stats_listen"`
}

const activeEndpoints = ` FROM endpoints e JOIN nodes p ON p.id=e.physical_node_id LEFT JOIN nodes r ON r.id=e.relay_node_id
 WHERE e.enabled=1 AND p.status='active' AND p.retiring_at=0 AND (e.relay_node_id IS NULL OR (r.status='active' AND r.retiring_at=0)) `

func alpn(s string) []string {
	var items []string
	if json.Unmarshal([]byte(s), &items) != nil {
		items = strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
	}
	if len(items) == 0 {
		return []string{"h3"}
	}
	return items
}

func emptyState(ctx context.Context, q db.Querier) (State, error) {
	state := State{CoreType: "singbox", StatsListen: "127.0.0.1:10085", LogLevel: "warn", Inbounds: []db.Record{}}
	secPol, err := CurrentSecurityPolicy(ctx, q)
	if err != nil {
		return state, err
	}
	state.SecurityPolicy = secPol.NodeSecurityPolicy
	return state, nil
}

// EmptyConfigHash returns the config hash produced for a disabled or retiring node.
func EmptyConfigHash(ctx context.Context, q db.Querier) (string, error) {
	state, err := emptyState(ctx, q)
	if err != nil {
		return "", err
	}
	_, hash, err := hashState(state)
	return hash, err
}

func Config(ctx context.Context, q db.Querier, node, now int64) (State, string, error) {
	state, err := emptyState(ctx, q)
	if err != nil {
		return state, "", err
	}
	var config, status string
	var retiringAt int64
	if err := q.QueryRowContext(ctx, "SELECT base_config_json,status,retiring_at FROM nodes WHERE id=?", node).Scan(&config, &status, &retiringAt); err != nil {
		return state, "", err
	}
	if status != "active" || retiringAt > 0 {
		return hashState(state)
	}
	var base struct {
		LogLevel string `json:"log_level"`
		Log      struct {
			Level string `json:"level"`
		} `json:"log"`
	}
	if err := json.Unmarshal([]byte(config), &base); err != nil {
		return state, "", err
	}
	if base.LogLevel != "" {
		state.LogLevel = base.LogLevel
	} else if base.Log.Level != "" {
		state.LogLevel = base.Log.Level
	}
	endpoints, err := db.Rows(ctx, q, "SELECT e.*"+activeEndpoints+" AND p.id=? ORDER BY e.inbound_tag", node)
	if err != nil {
		return state, "", err
	}
	users, err := db.Rows(ctx, q, `SELECT uid,tier,proxy_uuid,hy2_password,anytls_password FROM users WHERE status='active' AND (expire_at=0 OR expire_at>?) ORDER BY uid`, now)
	if err != nil {
		return state, "", err
	}
	for _, e := range endpoints {
		if e["protocol"] == "anytls" {
			in, err := BuildAnyTLSInboundRecord(e, users)
			if err != nil {
				return state, "", err
			}
			if members, _ := in["users"].([]db.Record); len(members) > 0 {
				state.Inbounds = append(state.Inbounds, in)
			}
			continue
		}
		in := db.Record{"protocol": e["protocol"], "tag": e["inbound_tag"], "tag_suffix": e["tag_suffix"], "listen": e["listen_addr"], "listen_port": e["listen_port"], "tls_sni": e["tls_sni"]}
		var keys []string
		if e["protocol"] == "vless" {
			in["flow"] = e["vless_flow"]
			keys = []string{"reality_private_key", "reality_short_id", "reality_handshake_server", "reality_handshake_port"}
			if rawHandshake, _ := e["reality_handshake_server"].(string); strings.TrimSpace(rawHandshake) != "" {
				if _, err := NormalizeRealityHandshakeServer(rawHandshake); err != nil {
					return state, "", err
				}
			}
			if cert, _ := e["tls_cert_pem"].(string); cert != "" {
				in["tls_cert_pem"] = cert
			}
			if key, _ := e["tls_key_pem"].(string); key != "" {
				in["tls_key_pem"] = key
			}
		} else {
			in["tls_alpn"] = alpn(e["tls_alpn"].(string))
			keys = []string{"tls_cert_pem", "tls_key_pem", "hy2_obfs", "hy2_obfs_password", "hy2_up_mbps", "hy2_down_mbps"}
		}
		for _, k := range keys {
			in[k] = e[k]
		}
		members := []db.Record{}
		for _, u := range users {
			if e["allow_"+u["tier"].(string)] != int64(1) {
				continue
			}
			m := db.Record{"uid": u["uid"]}
			if e["protocol"] == "vless" {
				m["uuid"] = u["proxy_uuid"]
			} else {
				m["password"] = u["hy2_password"]
			}
			members = append(members, m)
		}
		if len(members) > 0 {
			in["users"] = members
			state.Inbounds = append(state.Inbounds, in)
		}
	}
	relays, err := db.Rows(ctx, q, "SELECT e.*"+activeEndpoints+" AND e.relay_managed=1 AND e.relay_node_id=? ORDER BY e.id", node)
	if err != nil {
		return state, "", err
	}
	for _, e := range relays {
		rawHost := strings.TrimSpace(e["relay_target_host"].(string))
		if rawHost == "" || !slices.ContainsFunc(users, func(u db.Record) bool {
			return e["allow_"+u["tier"].(string)] == int64(1)
		}) {
			continue
		}
		host, err := NormalizeRelayTargetHost(rawHost)
		if err != nil {
			continue
		}
		listenPort := e["relay_listen_port"].(int64)
		if listenPort == 0 {
			listenPort = e["client_port"].(int64)
		}
		targetPort := e["relay_target_port"].(int64)
		if targetPort == 0 {
			targetPort = e["listen_port"].(int64)
		}
		network := "tcp"
		if e["protocol"] == "hysteria2" {
			network = "udp"
		}
		state.Relays = append(state.Relays, RelayForward{
			ListenAddr: "::", ListenPort: int(listenPort), Network: network,
			Tag: fmt.Sprintf("singplane-relay-%d", e["id"]), TargetHost: host, TargetPort: int(targetPort),
		})
	}
	return hashState(state)
}

func hashState(state State) (State, string, error) {
	encoded, err := json.Marshal(state)
	if err != nil {
		return state, "", err
	}
	h := sha256.Sum256(encoded)
	return state, hex.EncodeToString(h[:]), nil
}
