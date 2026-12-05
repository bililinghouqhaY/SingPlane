CREATE TABLE IF NOT EXISTS admins (
 id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL,
 recovery_token_hash TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE TABLE IF NOT EXISTS passkey_credentials (
 id TEXT PRIMARY KEY, admin_id INTEGER NOT NULL REFERENCES admins ON DELETE CASCADE,
 name TEXT NOT NULL, credential_json TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT (unixepoch()),
 last_used_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY, uid TEXT NOT NULL UNIQUE CHECK(length(uid)>0 AND instr(uid,'#')=0 AND instr(uid,'>')=0),
 username TEXT NOT NULL UNIQUE CHECK(length(trim(username))>0), sub_token TEXT NOT NULL UNIQUE CHECK(length(sub_token)>0),
 mrs_token TEXT NOT NULL DEFAULT '',
 proxy_uuid TEXT NOT NULL UNIQUE CHECK(length(proxy_uuid)>0), hy2_password TEXT NOT NULL UNIQUE CHECK(length(hy2_password)>0),
 anytls_password TEXT NOT NULL DEFAULT '',
 tier TEXT NOT NULL DEFAULT 'normal' CHECK(tier IN ('normal','silver','gold')),
 traffic_limit_bytes INTEGER NOT NULL DEFAULT 0 CHECK(traffic_limit_bytes>=0),
 upload_bytes INTEGER NOT NULL DEFAULT 0 CHECK(upload_bytes>=0),
 download_bytes INTEGER NOT NULL DEFAULT 0 CHECK(download_bytes>=0),
 reset_day INTEGER NOT NULL DEFAULT 1 CHECK(reset_day BETWEEN 1 AND 31),
 expire_at INTEGER NOT NULL DEFAULT 0 CHECK(expire_at>=0),
 status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled','exceeded','expired')),
 alert_80_sent INTEGER NOT NULL DEFAULT 0, alert_100_sent INTEGER NOT NULL DEFAULT 0,
 init_password_hash TEXT NOT NULL DEFAULT '', init_password_expires_at INTEGER NOT NULL DEFAULT 0,
 must_enroll_passkey INTEGER NOT NULL DEFAULT 0,
 remark TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT (unixepoch()), updated_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TABLE IF NOT EXISTS user_passkey_credentials (
 id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 name TEXT NOT NULL, credential_json TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT (unixepoch()),
 last_used_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS user_passkeys_by_user ON user_passkey_credentials(user_id);
CREATE TABLE IF NOT EXISTS singbox_releases (
 version TEXT NOT NULL, arch TEXT NOT NULL, sha256 TEXT NOT NULL,
 signature_amd64 TEXT NOT NULL DEFAULT '', signature_arm64 TEXT NOT NULL DEFAULT '',
 created_at INTEGER NOT NULL DEFAULT (unixepoch()), PRIMARY KEY(version,arch)
);
CREATE TABLE IF NOT EXISTS agent_releases (
 version TEXT NOT NULL, arch TEXT NOT NULL, sha256 TEXT NOT NULL,
 signature_amd64 TEXT NOT NULL DEFAULT '', signature_arm64 TEXT NOT NULL DEFAULT '',
 created_at INTEGER NOT NULL DEFAULT (unixepoch()), PRIMARY KEY(version,arch)
) STRICT;
CREATE TABLE IF NOT EXISTS nodes (
 id INTEGER PRIMARY KEY, code TEXT NOT NULL UNIQUE CHECK(length(trim(code))>0), name TEXT NOT NULL, region TEXT NOT NULL DEFAULT '',
 arch TEXT NOT NULL DEFAULT 'amd64', os_type TEXT NOT NULL DEFAULT 'alpine',
 core_type TEXT NOT NULL DEFAULT 'singbox' CHECK(core_type='singbox'), node_token TEXT NOT NULL UNIQUE CHECK(length(node_token)>0),
 traffic_quota_bytes INTEGER NOT NULL DEFAULT 0 CHECK(traffic_quota_bytes>=0), traffic_used_bytes INTEGER NOT NULL DEFAULT 0 CHECK(traffic_used_bytes>=0),
 overhead_factor REAL NOT NULL DEFAULT 1.08 CHECK(overhead_factor>0), billing_reset_day INTEGER NOT NULL DEFAULT 1 CHECK(billing_reset_day BETWEEN 1 AND 31),
 traffic_reset_day INTEGER NOT NULL DEFAULT 0 CHECK(traffic_reset_day BETWEEN 0 AND 31),
 billing_expire_at INTEGER NOT NULL DEFAULT 0, cost_label TEXT NOT NULL DEFAULT '',
 status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','paused_quota','disabled')),
 auto_pause_percent REAL NOT NULL DEFAULT 98 CHECK(auto_pause_percent>0 AND auto_pause_percent<=100),
 alert_80_sent INTEGER NOT NULL DEFAULT 0, alert_98_sent INTEGER NOT NULL DEFAULT 0,
 base_config_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(base_config_json)), current_config_hash TEXT NOT NULL DEFAULT '',
 last_seen_at INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '', last_mem_rss_kb INTEGER NOT NULL DEFAULT 0,
 last_tcp_conns INTEGER NOT NULL DEFAULT 0, last_udp_conns INTEGER NOT NULL DEFAULT 0,
 core_alive INTEGER NOT NULL DEFAULT 0, agent_version TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT (unixepoch()),
 core_version TEXT NOT NULL DEFAULT '', desired_core_version TEXT NOT NULL DEFAULT '',
 desired_agent_version TEXT NOT NULL DEFAULT '',
 probe_requested_at INTEGER NOT NULL DEFAULT 0,
 sort_order INTEGER NOT NULL DEFAULT 100,
 retiring_at INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE IF NOT EXISTS endpoints (
 id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE CHECK(length(trim(name))>0),
 protocol TEXT NOT NULL CHECK(protocol IN ('vless','hysteria2','anytls')),
 physical_node_id INTEGER NOT NULL REFERENCES nodes, relay_node_id INTEGER REFERENCES nodes CHECK(relay_node_id IS NULL OR relay_node_id!=physical_node_id),
 relay_managed INTEGER NOT NULL DEFAULT 0 CHECK(relay_managed IN (0,1)),
 relay_listen_port INTEGER NOT NULL DEFAULT 0 CHECK(relay_listen_port BETWEEN 0 AND 65535),
 relay_target_host TEXT NOT NULL DEFAULT '',
 relay_target_port INTEGER NOT NULL DEFAULT 0 CHECK(relay_target_port BETWEEN 0 AND 65535),
 inbound_tag TEXT NOT NULL CHECK(length(inbound_tag)>0), tag_suffix TEXT NOT NULL DEFAULT 'direct' CHECK(length(tag_suffix)>0 AND instr(tag_suffix,'#')=0 AND instr(tag_suffix,'>')=0),
 listen_addr TEXT NOT NULL DEFAULT '::', listen_port INTEGER NOT NULL CHECK(listen_port BETWEEN 1 AND 65535),
 client_host TEXT NOT NULL CHECK(length(client_host)>0), client_port INTEGER NOT NULL CHECK(client_port BETWEEN 1 AND 65535),
 tls_sni TEXT NOT NULL DEFAULT '', tls_cert_pem TEXT NOT NULL DEFAULT '', tls_key_pem TEXT NOT NULL DEFAULT '', tls_alpn TEXT NOT NULL DEFAULT '',
 skip_cert_verify INTEGER NOT NULL DEFAULT 0, reality_public_key TEXT NOT NULL DEFAULT '', reality_private_key TEXT NOT NULL DEFAULT '',
 reality_short_id TEXT NOT NULL DEFAULT '', reality_handshake_server TEXT NOT NULL DEFAULT '', reality_handshake_port INTEGER NOT NULL DEFAULT 443 CHECK(reality_handshake_port BETWEEN 1 AND 65535),
 vless_flow TEXT NOT NULL DEFAULT 'xtls-rprx-vision', hy2_obfs TEXT NOT NULL DEFAULT '', hy2_obfs_password TEXT NOT NULL DEFAULT '',
 hy2_up_mbps INTEGER NOT NULL DEFAULT 0 CHECK(hy2_up_mbps>=0), hy2_down_mbps INTEGER NOT NULL DEFAULT 0 CHECK(hy2_down_mbps>=0),
 anytls_padding_scheme TEXT NOT NULL DEFAULT '',
 allow_normal INTEGER NOT NULL DEFAULT 0, allow_silver INTEGER NOT NULL DEFAULT 0, allow_gold INTEGER NOT NULL DEFAULT 1,
 rate_multiplier REAL NOT NULL DEFAULT 1.0 CHECK(rate_multiplier BETWEEN 0.01 AND 100), sort_order INTEGER NOT NULL DEFAULT 100, enabled INTEGER NOT NULL DEFAULT 1,
 UNIQUE(physical_node_id,tag_suffix), UNIQUE(physical_node_id,inbound_tag)
) STRICT;
CREATE TABLE IF NOT EXISTS agent_reports (
 report_id TEXT PRIMARY KEY, node_id INTEGER NOT NULL REFERENCES nodes ON DELETE CASCADE, received_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS agent_reports_date ON agent_reports(received_at);
CREATE TABLE IF NOT EXISTS traffic_hourly (
 hour_ts INTEGER NOT NULL, user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
 endpoint_id INTEGER NOT NULL REFERENCES endpoints ON DELETE CASCADE, up_bytes INTEGER NOT NULL, down_bytes INTEGER NOT NULL,
 PRIMARY KEY(hour_ts,user_id,endpoint_id)
) STRICT;
CREATE INDEX IF NOT EXISTS traffic_hourly_by_user ON traffic_hourly(user_id,hour_ts);
CREATE INDEX IF NOT EXISTS traffic_hourly_by_endpoint ON traffic_hourly(endpoint_id,hour_ts);
CREATE TABLE IF NOT EXISTS system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS user_mrs_configs (
 user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 enabled INTEGER NOT NULL DEFAULT 1,
 mode TEXT NOT NULL DEFAULT 'inherit',
 node_prefix TEXT NOT NULL DEFAULT 'SingPlane',
 config_json TEXT NOT NULL DEFAULT '{}',
 updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE TABLE IF NOT EXISTS user_sub_configs (
 user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 enabled INTEGER NOT NULL DEFAULT 1,
 mode TEXT NOT NULL DEFAULT 'inherit',
 node_prefix TEXT NOT NULL DEFAULT '',
 config_json TEXT NOT NULL DEFAULT '{}',
 updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE TABLE IF NOT EXISTS node_uptime_buckets (
 node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
 bucket_ts INTEGER NOT NULL,
 ok_checks INTEGER NOT NULL DEFAULT 0,
 fail_checks INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY (node_id, bucket_ts)
);
CREATE INDEX IF NOT EXISTS idx_node_uptime_bucket_ts ON node_uptime_buckets(bucket_ts);

CREATE TABLE IF NOT EXISTS config_snapshots (
 id INTEGER PRIMARY KEY,
 label TEXT NOT NULL,
 kind TEXT NOT NULL DEFAULT 'manual' CHECK(kind IN ('manual','auto_pre_restore','scheduled')),
 scope TEXT NOT NULL DEFAULT 'full' CHECK(scope IN ('full','mrs','sub')),
 sha256 TEXT NOT NULL,
 size_bytes INTEGER NOT NULL,
 stats_json TEXT NOT NULL DEFAULT '{}',
 payload_gz BLOB NOT NULL,
 created_by TEXT NOT NULL DEFAULT 'admin',
 created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS idx_config_snapshots_created ON config_snapshots(created_at DESC);

CREATE TABLE IF NOT EXISTS node_probe_results (
 node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
 service TEXT NOT NULL, status TEXT NOT NULL, region TEXT NOT NULL DEFAULT '',
 latency_ms INTEGER NOT NULL DEFAULT 0, detail TEXT NOT NULL DEFAULT '',
 checked_at INTEGER NOT NULL, PRIMARY KEY(node_id, service)
) STRICT;

CREATE TABLE IF NOT EXISTS subscription_access_logs (
 id INTEGER PRIMARY KEY,
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 kind TEXT NOT NULL CHECK(kind IN ('sub','mrs','legacy')),
 format TEXT NOT NULL DEFAULT 'mihomo',
 client_ip_hash TEXT NOT NULL, ip_masked TEXT NOT NULL, ip_prefix TEXT NOT NULL,
 user_agent TEXT NOT NULL DEFAULT '', client_family TEXT NOT NULL DEFAULT 'unknown',
 status_code INTEGER NOT NULL DEFAULT 200, anomaly_reason TEXT NOT NULL DEFAULT '',
 created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS idx_sub_access_user_time ON subscription_access_logs(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sub_access_time ON subscription_access_logs(created_at);

CREATE TABLE IF NOT EXISTS security_events (
 id INTEGER PRIMARY KEY,
 category TEXT NOT NULL,
 severity TEXT NOT NULL DEFAULT 'warn' CHECK(severity IN ('info','warn','high','critical')),
 ip_hash TEXT NOT NULL DEFAULT '', ip_masked TEXT NOT NULL DEFAULT '', ip_prefix TEXT NOT NULL DEFAULT '',
 user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
 node_id INTEGER REFERENCES nodes(id) ON DELETE SET NULL,
 path TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '', action_taken TEXT NOT NULL DEFAULT '',
 created_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE INDEX IF NOT EXISTS idx_sec_events_time ON security_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sec_events_ip_cat ON security_events(ip_hash, category, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sec_events_cat_time ON security_events(category, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sec_events_ip_time ON security_events(ip_hash, created_at DESC);
CREATE TRIGGER IF NOT EXISTS security_events_flood_cap BEFORE INSERT ON security_events
WHEN EXISTS(SELECT 1 FROM security_events WHERE created_at>NEW.created_at-60 LIMIT 1 OFFSET 1999)
 OR (NEW.ip_hash<>'' AND EXISTS(SELECT 1 FROM security_events WHERE ip_hash=NEW.ip_hash AND created_at>NEW.created_at-60 LIMIT 1 OFFSET 119))
BEGIN
 SELECT RAISE(IGNORE);
END;

CREATE TABLE IF NOT EXISTS ip_bans (
 id INTEGER PRIMARY KEY, ip_hash TEXT NOT NULL UNIQUE, ip_masked TEXT NOT NULL DEFAULT '',
 ip_prefix TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '',
 source TEXT NOT NULL DEFAULT 'auto' CHECK(source IN ('auto','manual')),
 hit_count INTEGER NOT NULL DEFAULT 1 CHECK(hit_count>=1), expires_at INTEGER NOT NULL DEFAULT 0,
 created_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE INDEX IF NOT EXISTS idx_ip_bans_expires ON ip_bans(expires_at);

CREATE TABLE IF NOT EXISTS user_active_sessions (
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
 tag_suffix TEXT NOT NULL DEFAULT 'direct',
 ip_prefix TEXT NOT NULL,
 ip_masked TEXT NOT NULL,
 ip_hash TEXT NOT NULL DEFAULT '',
 conn_count INTEGER NOT NULL DEFAULT 1 CHECK(conn_count>=1),
 last_seen_at INTEGER NOT NULL,
 PRIMARY KEY (user_id, node_id, tag_suffix, ip_prefix)
) STRICT;
CREATE INDEX IF NOT EXISTS idx_active_sessions_seen ON user_active_sessions(last_seen_at);
CREATE INDEX IF NOT EXISTS idx_active_sessions_user ON user_active_sessions(user_id, last_seen_at DESC);
