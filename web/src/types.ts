export type Tier = 'normal' | 'silver' | 'gold'
export type UserStatus = 'active' | 'disabled' | 'exceeded' | 'expired'
export type NodeStatus = 'active' | 'paused_quota' | 'disabled'
export interface AuthStatus {
  initialized: boolean
  authenticated: boolean
  admin: { id: number; username: string; display_name: string } | null
}
export type AnalyticsRange = '24h' | '7d' | '30d'
export interface TrafficBucket {
  hour_ts: number
  up_bytes: number
  down_bytes: number
}
interface PeriodTraffic {
  period_up_bytes: number
  period_down_bytes: number
  period_total_bytes: number
  peak_bucket_ts: number
  peak_bucket_bytes: number
}
interface AnalyticsPeriod {
  range: AnalyticsRange
  bucket_seconds: number
}
interface TrafficShare {
  total_bytes: number
  share_percent: number
}
interface DirectionalShare extends TrafficShare {
  up_bytes: number
  down_bytes: number
}
export interface DashboardUserRank extends Pick<User, 'id' | 'uid' | 'username' | 'tier' | 'status'> {
  used_bytes: number
  limit_bytes: number
  period_up_bytes: number
  period_down_bytes: number
  period_bytes: number
  share_percent: number
  active_endpoints_count: number
  top_endpoint_name: string
  top_endpoint_region: string
}
interface AnalyticsEndpoint {
  id: number
  name: string
  protocol: EndpointFields['protocol']
  region: string
  physical_node_code: string
  physical_node_name: string
  relay_node_name: string | null
  is_relay: boolean
  online: boolean
}
export interface HotEndpoint extends AnalyticsEndpoint, DirectionalShare {
  active_users: number
}
export interface HotNode extends Pick<NodeItem, 'id' | 'code' | 'name' | 'region' | 'cost_label' |
  'status' | 'online' | 'used_percent' | 'traffic_used_bytes' | 'traffic_quota_bytes' | 'endpoint_count'> {
  period_bytes: number
  share_percent: number
  active_users: number
}
export interface RegionBreakdown extends TrafficShare {
  region: string
  active_users: number
  endpoint_count: number
}
export interface ProtocolBreakdown extends TrafficShare {
  protocol: EndpointFields['protocol']
  endpoint_count: number
}
export interface RouteBreakdown extends TrafficShare {
  kind: 'direct' | 'relay'
  endpoint_count: number
}
export interface PeakHourItem {
  hour: number
  total_bytes: number
  avg_bytes: number
}
export interface UserAnalytics extends AnalyticsPeriod {
  user: User
  summary: PeriodTraffic & {
    share_of_fleet_percent: number
    active_endpoints_count: number
    avg_daily_bytes: number
    projected_cycle_bytes: number
    will_exceed_quota: boolean
    last_active_ts: number
  }
  series: TrafficBucket[]
  endpoints: (Omit<AnalyticsEndpoint, 'physical_node_code' | 'online'> & DirectionalShare & { last_active_ts: number })[]
  nodes: (Pick<NodeItem, 'id' | 'code' | 'name' | 'region'> & TrafficShare)[]
  regions: Omit<RegionBreakdown, 'active_users' | 'endpoint_count'>[]
  protocols: Omit<ProtocolBreakdown, 'endpoint_count'>[]
}
export interface EndpointAnalytics extends AnalyticsPeriod {
  endpoint: AnalyticsEndpoint & { rate_multiplier: number }
  summary: PeriodTraffic & { share_of_fleet_percent: number; active_users: number }
  series: TrafficBucket[]
  users: (Pick<User, 'id' | 'uid' | 'username' | 'tier'> & DirectionalShare & { last_active_ts: number })[]
}
export interface Dashboard extends AnalyticsPeriod {
  summary: PeriodTraffic & {
    total_users: number
    active_users: number
    total_nodes: number
    online_nodes: number
    paused_nodes: number
    total_tcp_conns?: number | null
    total_udp_conns?: number | null
    total_endpoints: number
    traffic_today_bytes: number
    traffic_month_bytes: number
    period_active_users: number
    period_active_endpoints: number
  }
  hourly_traffic: TrafficBucket[]
  top_users: DashboardUserRank[]
  hot_endpoints: HotEndpoint[]
  hot_nodes: HotNode[]
  region_breakdown: RegionBreakdown[]
  protocol_breakdown: ProtocolBreakdown[]
  route_breakdown: RouteBreakdown[]
  peak_hours: PeakHourItem[]
  node_alerts: { code: string; name: string; used_percent: number; status: NodeStatus }[]
}
export interface User {
  id: number
  uid: string
  username: string
  tier: Tier
  traffic_limit_bytes: number
  upload_bytes: number
  download_bytes: number
  reset_day: number
  expire_at: number
  status: UserStatus
  remark: string
}
export interface NodeItem {
  retiring_at?: number
  id: number
  sort_order?: number
  code: string
  name: string
  region: string
  arch: string
  os_type: string
  status: NodeStatus
  online: boolean
  used_percent: number
  endpoint_count: number
  traffic_quota_bytes: number
  traffic_used_bytes: number
  overhead_factor: number
  auto_pause_percent: number
  billing_reset_day: number
  traffic_reset_day: number
  billing_expire_at: number
  cost_label: string
  base_config_json: string
  last_seen_at: number
  last_error: string
  last_mem_rss_kb: number
  last_tcp_conns?: number | null
  last_udp_conns?: number | null
  core_alive: boolean
  agent_version: string
  core_version?: string
  desired_core_version?: string
  desired_agent_version?: string
  probe_requested_at?: number
  probes?: Partial<Record<ProbeService, ProbeResult>>
}
export type PhysicalNode = NodeItem
export type WireFlag = boolean | 0 | 1
export interface EndpointFields {
  name: string
  protocol: 'vless' | 'hysteria2' | 'anytls'
  physical_node_id: number
  relay_node_id: number | null
  relay_managed: boolean
  relay_listen_port: number
  relay_target_host: string
  relay_target_port: number
  inbound_tag: string
  tag_suffix: string
  listen_addr: string
  listen_port: number
  client_host: string
  client_port: number
  tls_sni: string
  tls_cert_pem: string
  tls_key_pem: string
  tls_alpn: string
  skip_cert_verify: WireFlag
  reality_public_key: string
  reality_private_key: string
  reality_short_id: string
  reality_handshake_server: string
  reality_handshake_port: number
  vless_flow: string
  hy2_obfs: string
  hy2_obfs_password: string
  hy2_up_mbps: number
  hy2_down_mbps: number
  anytls_padding_scheme?: string
  allow_normal: WireFlag
  allow_silver: WireFlag
  allow_gold: WireFlag
  rate_multiplier: number
  sort_order: number
  enabled: WireFlag
}
export type EndpointSecret = 'reality_private_key' | 'tls_key_pem' | 'hy2_obfs_password'
type OptionalEndpointFields = EndpointSecret | 'relay_listen_port' | 'relay_target_host' | 'relay_target_port'
export interface Endpoint extends Omit<EndpointFields, OptionalEndpointFields | 'relay_managed'>,
  Partial<Pick<EndpointFields, OptionalEndpointFields>> {
  relay_managed?: WireFlag
  has_reality_private_key?: boolean
  has_tls_key_pem?: boolean
  has_hy2_obfs_password?: boolean
  id: number
  physical_node_code: string
  physical_node_name: string
  relay_node_code: string | null
  relay_node_name: string | null
}
export interface Passkey {
  id: string
  name: string
  created_at: number
  last_used_at: number
}
export type Settings = Record<string, string>

export interface BackupStats {
  users: number
  nodes: number
  endpoints: number
  mrs_overrides?: number
  overrides?: number
  sub_overrides?: number
  settings: number
}

export interface BackupSnapshot {
  id: number
  label: string
  kind: 'manual' | 'auto_pre_restore' | 'scheduled'
  scope: 'full' | 'mrs' | 'sub'
  sha256: string
  size_bytes: number
  stats: BackupStats
  created_by: string
  created_at: number
}

export type BackupInspectResult = {
  valid: false
  encrypted: true
  needs_passphrase: true
  warnings: string[]
} | (Pick<BackupSnapshot, 'scope' | 'created_at' | 'sha256' | 'stats'> & {
  valid: boolean
  encrypted: boolean
  needs_passphrase?: false
  format_version: string
  warnings: string[]
})

export interface BackupRestoreResult {
  ok: true
  pre_restore_snapshot: BackupSnapshot
  restored_stats: BackupStats
}

export interface MemberStatus {
  authenticated: boolean
  user?: { uid: string; username: string }
  must_enroll_passkey?: boolean
}

export interface MemberEndpoint {
  name: string
  region: string
  protocol: EndpointFields['protocol']
  rate_multiplier: number
  online: boolean
  uptime_60h: number
  uptime_30d: number
  bars_60h: UptimeBar[]
  bars_30d: UptimeBar[]
}

export interface MemberProfile {
  sub_enabled?: boolean
  user: Pick<User, 'username' | 'tier' | 'upload_bytes' | 'download_bytes' |
    'traffic_limit_bytes' | 'reset_day' | 'expire_at'> & { uid?: string }
  sub_url: string
  sub_singbox_url?: string
  sub_base64_url?: string
  sub_uri_url?: string
  clash_import_url: string
  singbox_import_url?: string
  shadowrocket_import_url?: string
  mrs_enabled: boolean
  mrs_url: string
  mrs_clash_import_url: string
  status_summary: StatusSummary
  endpoints: MemberEndpoint[]
  passkeys: Passkey[]
}

export interface MRSDnsPolicy {
  key: string
  servers: string[]
}

export interface MRSHostEntry {
  domain: string
  value: string
}

export interface MRSBasicConfig {
  mixed_port: number
  log_level?: string
  ipv6: boolean
  allow_lan: boolean
  unified_delay: boolean
  tcp_concurrent: boolean
  geox_mmdb: string
  geox_geosite: string
  ntp_enable: boolean
  ntp_server: string
  ntp_port: number
  ntp_interval: number
  store_selected: boolean
  store_fake_ip: boolean
  sniffer_enable: boolean
  sniffer_skip_domains: string[]
}

export interface MRSDnsConfig {
  enable: boolean
  ipv6: boolean
  listen: string
  enhanced_mode: string
  fake_ip_range: string
  fake_ip_range6: string
  fake_ip_filter_mode: string
  fake_ip_filter: string[]
  default_nameserver: string[]
  proxy_server_nameserver: string[]
  nameserver_policy: MRSDnsPolicy[]
  nameserver: string[]
  direct_nameserver: string[]
  hosts: MRSHostEntry[]
  cache_algorithm?: string
  prefer_h3?: boolean
  respect_rules?: boolean
  use_hosts?: boolean
  use_system_hosts?: boolean
  rebind?: boolean
}

export interface MRSBuiltinProvider {
  enabled: boolean
  name: string
  prefix: string
  interval: number
  health_check_url: string
  health_check_interval: number
  proxy: string
}

export interface MRSProxyProvider {
  name: string
  enabled: boolean
  url: string
  interval: number
  health_check_enable: boolean
  health_check_url: string
  health_check_interval: number
  prefix: string
  proxy: string
}

export interface MRSCustomProxy {
  name: string
  enabled: boolean
  yaml: string
}

export interface MRSProxyGroup {
  name: string
  category: 'base' | 'region' | 'platform' | 'custom'
  enabled: boolean
  hidden?: boolean
  type: string
  proxies: string[]
  include_all: boolean
  use: string[]
  exclude_type: string
  filter: string
  exclude_filter: string
  url: string
  interval: number
  tolerance: number
}

export interface MRSRuleItem {
  enabled: boolean
  category: 'direct' | 'reject' | 'ai' | 'media' | 'custom' | 'fallback'
  rule: string
}

export interface MRSRuleProvider {
  name: string
  enabled: boolean
  behavior: string
  format: string
  interval: number
  url: string
}

export interface MRSConfig {
  basic: MRSBasicConfig
  dns: MRSDnsConfig
  builtin_provider: MRSBuiltinProvider
  proxy_providers: MRSProxyProvider[]
  custom_proxies: MRSCustomProxy[]
  proxy_groups: MRSProxyGroup[]
  rules: MRSRuleItem[]
  rule_providers: MRSRuleProvider[]
  cdn_mirror: '' | 'jsdelivr' | 'github'
}

export interface UserMRSOverride {
  proxy_providers: MRSProxyProvider[]
  disabled_providers: string[]
  custom_proxies: MRSCustomProxy[]
  disabled_custom_proxies: string[]
  custom_proxy_order: string[]
  extra_groups: MRSProxyGroup[]
  disabled_groups: string[]
  group_order: string[]
  extra_rules: MRSRuleItem[]
  disabled_rules: string[]
  extra_rule_providers: MRSRuleProvider[]
  disabled_rule_providers: string[]
  extra_fake_ip_filter: string[]
  extra_nameserver_policy: MRSDnsPolicy[]
  extra_hosts: MRSHostEntry[]
  custom_config: MRSConfig | null
}

export interface MRSUserDetailResponse {
  user_id: number
  uid: string
  username: string
  enabled: boolean
  mode: 'inherit' | 'custom'
  node_prefix: string
  override: UserMRSOverride
  updated_at: number
}

export interface UserMRSSummary extends Omit<MRSUserDetailResponse, 'override' | 'updated_at'> {
  tier: string
  status: string
  extra_providers_count: number
  extra_groups_count?: number
  extra_proxies_count: number
  extra_rules_count: number
}

export interface MRSGlobalResponse {
  updated_at: number
  config: MRSConfig
  panel_domain: string
  sub_domain?: string
  panel_proxy_group: string
  panel_node_filter: string
}

export interface MRSPreviewResponse {
  yaml: string
  warnings: string[]
  stats: {
    providers: number
    proxies: number
    groups: number
    rules: number
    rule_providers: number
  }
}

export interface UptimeBar {
  ts: number
  ok: number
  fail: number
  pct: number
  status: 'none' | 'up' | 'minor' | 'degraded' | 'down'
}

export interface StatusSummary {
  state: 'operational' | 'degraded' | 'outage'
  online_count: number
  total_count: number
  overall_uptime_60h: number
  overall_uptime_30d: number
}

export interface AdminStatusSummary extends StatusSummary {
  nodes_online: number
  nodes_total: number
}

export interface AdminStatusEndpoint extends MemberEndpoint {
  id: number
  enabled: number
  physical_node_code: string
  relay_node_code: string
  is_relay: boolean
}

export interface AdminStatusNode {
  id: number
  code: string
  name: string
  region: string
  status: string
  core_alive: number
  last_seen_at: number
  last_error: string
  last_tcp_conns?: number | null
  last_udp_conns?: number | null
  online: boolean
  uptime_60h: number
  uptime_30d: number
  bars_60h: UptimeBar[]
  bars_30d: UptimeBar[]
  probes?: Partial<Record<ProbeService, ProbeResult>>
  probe_requested_at?: number
}

export interface AdminStatusResponse {
  generated_at: number
  status_summary: AdminStatusSummary
  endpoints: AdminStatusEndpoint[]
  nodes: AdminStatusNode[]
}

export type ProbeService = 'openai' | 'claude' | 'gemini' | 'netflix' | 'youtube' | 'google'
export type ProbeStatus = 'ok' | 'restricted' | 'blocked' | 'error'

export interface ProbeResult {
  service: ProbeService
  status: ProbeStatus
  region: string
  latency_ms: number
  detail: string
  checked_at: number
}

export interface NodeProbeMatrixItem {
  node_id: number
  code: string
  name: string
  region: string
  status: string
  online: boolean
  probe_requested_at: number
  probes: Partial<Record<ProbeService, ProbeResult>>
}

export interface ProbeMatrixResponse {
  generated_at: number
  services: ProbeService[]
  summary: Record<ProbeService, { ok: number; restricted: number; blocked: number; error: number; pending: number }>
  nodes: NodeProbeMatrixItem[]
}

export interface SubAuditSummary {
  total_pulls: number
  unique_users: number
  unique_ip_prefixes: number
  anomaly_events: number
  suspected_users: number
}

export interface SubAuditUserRisk {
  user_id: number
  uid: string
  username: string
  tier: Tier
  pulls_window: number
  distinct_ips_window: number
  distinct_uas_window: number
  anomaly_count: number
  last_pull_at: number
  last_client_family: string
  last_ip_masked: string
  risk_level: 'normal' | 'watch' | 'high'
}

export interface SubAuditLogEntry {
  id: number
  user_id: number
  uid: string
  username: string
  kind: 'sub' | 'mrs' | 'legacy'
  format: string
  ip_masked: string
  client_family: string
  user_agent: string
  status_code: number
  anomaly_reason: string
  created_at: number
}

export interface SubAuditResponse {
  hours: number
  summary: SubAuditSummary
  users: SubAuditUserRisk[]
  logs: SubAuditLogEntry[]
}

export type SecuritySeverity = 'info' | 'warn' | 'high' | 'critical'

export interface SecurityEvent {
  id: number
  category: string
  severity: SecuritySeverity
  ip_masked: string
  ip_prefix: string
  user_id: number | null
  username: string
  node_id: number | null
  node_code: string
  path: string
  detail: string
  action_taken: string
  created_at: number
}

export interface IPBan {
  id: number
  version?: string
  ip_masked: string
  ip_prefix: string
  reason: string
  source: 'auto' | 'manual'
  hit_count: number
  expires_at: number
  created_at: number
}

export interface SecurityOverviewResponse {
  hours: number
  summary: {
    total_events: number
    high_events: number
    token_bruteforce_events: number
    auth_failure_events: number
    rate_limit_events: number
    active_bans: number
    sharing_alerts: number
  }
  by_category: { category: string; count: number }[]
  events: SecurityEvent[]
  bans: IPBan[]
}

export interface ActiveDeviceSession {
  node_code: string
  node_name: string
  tag_suffix: string
  ip_masked: string
  ip_prefix: string
  conn_count: number
  last_seen_at: number
}

export interface ActiveDeviceUser {
  user_id: number
  uid: string
  username: string
  tier: Tier
  active_prefixes: number
  active_nodes: number
  total_conns: number
  last_seen_at: number
  exceeded: boolean
  sessions: ActiveDeviceSession[]
}

export interface ActiveDevicesResponse {
  window_minutes: number
  ip_limit: number
  generated_at: number
  summary: {
    active_users: number
    total_prefixes: number
    flagged_users: number
  }
  users: ActiveDeviceUser[]
}
