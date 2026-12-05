import type { Endpoint, EndpointFields, PhysicalNode } from '../types'

export const DEFAULT_VLESS_SNI = 'www.cloudflare.com'

const protocols = {
  vless: { label: 'VLESS Reality', tone: 'violet' },
  hysteria2: { label: 'Hysteria 2', tone: 'blue' },
  anytls: { label: 'AnyTLS', tone: 'emerald' },
} as const
export const protocolLabel = (protocol: EndpointFields['protocol']) => protocols[protocol].label
export const protocolTone = (protocol: EndpointFields['protocol']) => protocols[protocol].tone
export const relayTransport = (protocol: EndpointFields['protocol']) => protocol === 'hysteria2' ? 'UDP' : 'TCP'

export function hostPort(host: string, port: number) {
  const name = host.trim()
  return (name.includes(':') && !name.startsWith('[') ? '[' + name + ']' : name || '…') + ':' + port
}

export function effectiveRelayListenPort({ relay_listen_port = 0, client_port }: Pick<Endpoint, 'relay_listen_port' | 'client_port'>) {
  return relay_listen_port > 0 ? relay_listen_port : client_port
}

export function inferNodeHost(node: Pick<PhysicalNode, 'id' | 'code'>,
  endpoints: Pick<Endpoint, 'physical_node_id' | 'relay_node_id' | 'client_host' | 'relay_target_host'>[]): string {
  const direct = endpoints.find(e => e.physical_node_id === node.id && e.relay_node_id == null && e.client_host.trim())
  if (direct) return direct.client_host.trim()
  const relay = endpoints.find(e => e.relay_node_id === node.id && e.client_host.trim())
  if (relay) return relay.client_host.trim()
  const target = endpoints.find(e => e.physical_node_id === node.id && e.relay_target_host?.trim())
  if (target?.relay_target_host) return target.relay_target_host.trim()
  for (const e of endpoints) {
    const host = e.client_host.trim().replace(/\.$/, '')
    if (!/^(?:[a-z\d-]+\.)+[a-z][a-z\d-]*$/i.test(host)) continue
    const labels = host.split('.')
    const domain = labels.length > 2 ? labels.slice(1).join('.') : host
    return node.code.toLowerCase() + '.' + domain
  }
  return ''
}

type ListenerEndpoint = Pick<Endpoint, 'physical_node_id' | 'relay_node_id' | 'relay_managed' |
  'relay_listen_port' | 'listen_port' | 'client_port' | 'protocol' | 'enabled'>

export function nodeListenerPorts(nodeId: number, protocol: EndpointFields['protocol'], endpoints: ListenerEndpoint[]) {
  const used = new Set<number>()
  const transport = relayTransport(protocol)
  for (const e of endpoints) {
    if (e.enabled === false || e.enabled === 0 || relayTransport(e.protocol) !== transport) continue
    if (e.physical_node_id === nodeId) used.add(e.listen_port)
    if (e.relay_node_id === nodeId && e.relay_managed) used.add(effectiveRelayListenPort(e))
  }
  return used
}

export function suggestFreePort(nodeId: number, protocol: EndpointFields['protocol'],
  endpoints: ListenerEndpoint[], preferred: number): number {
  const used = nodeListenerPorts(nodeId, protocol, endpoints)
  const start = Math.min(65000, Math.max(1024, Math.trunc(preferred) || 1024))
  let port = start
  do {
    if (!used.has(port)) return port
    port = port === 65000 ? 1024 : port + 1
  } while (port !== start)
  return 0 // All suggested ports are reserved. Let the operator enter a port explicitly.
}

export function suggestEndpointMeta(physicalNode: Pick<PhysicalNode, 'id' | 'code' | 'name'>,
  relayNode: Pick<PhysicalNode, 'id' | 'code' | 'name'> | null, _protocol: EndpointFields['protocol'],
  endpoints: Pick<Endpoint, 'name' | 'physical_node_id' | 'inbound_tag' | 'tag_suffix'>[]) {
  const base = (physicalNode.name || physicalNode.code.toUpperCase()) +
    (relayNode ? '中转(' + relayNode.code.toUpperCase() + ')' : '直连')
  const names = new Set(endpoints.map(e => e.name))
  let name = base
  for (let i = 2; names.has(name); i++) name = base + '-' + i
  const local = endpoints.filter(e => e.physical_node_id === physicalNode.id)
  const tags = new Set(local.map(e => e.inbound_tag))
  const suffixes = new Set(local.map(e => e.tag_suffix))
  const stem = relayNode?.code.toLowerCase() || 'direct'
  const prefix = 'in-' + physicalNode.code.toLowerCase() + '-'
  let suffix = stem
  for (let i = 2; tags.has(prefix + suffix) || suffixes.has(suffix); i++)
    suffix = stem + (relayNode ? '-' : '') + i
  return { name, inbound_tag: prefix + suffix, tag_suffix: suffix }
}

type RelayFields = Pick<Endpoint, 'relay_node_id' | 'relay_managed' | 'relay_listen_port' | 'relay_target_host' | 'relay_target_port'>
export function normalizedRelay(row: RelayFields) {
  if (row.relay_node_id == null)
    return { relay_managed: false, relay_listen_port: 0, relay_target_host: '', relay_target_port: 0 }
  return {
    relay_managed: Boolean(row.relay_managed),
    relay_listen_port: Number(row.relay_listen_port || 0),
    relay_target_host: (row.relay_target_host ?? '').trim(),
    relay_target_port: Number(row.relay_target_port || 0),
  }
}

export type PortChecklistEndpoint = Pick<Endpoint, 'name' | 'protocol' | 'physical_node_id' |
  'relay_node_id' | 'relay_managed' | 'relay_listen_port' | 'relay_target_host' | 'relay_target_port' | 'client_port' | 'listen_port'>

export function buildEndpointPortChecklist(endpoint: PortChecklistEndpoint, nodes: Pick<PhysicalNode, 'id' | 'name' | 'code'>[]) {
  const transport = relayTransport(endpoint.protocol)
  const portLabel = (port: number) => `${port || '待填写'}/${transport}`
  function nodeLabel(role: string, id: number) {
    const node = nodes.find(item => item.id === id)
    const label = node ? [node.code.toUpperCase(), node.name].filter(Boolean).join(' · ') : id ? '#' + id : '待选择'
    return role + ' · ' + label
  }

  const { relay_node_id, relay_managed, client_port, listen_port } = endpoint
  const steps: { node: string; action: string; detail: string }[] = []
  let publicPort = client_port
  if (relay_node_id) {
    publicPort = endpoint.relay_target_port || listen_port
    const relayPort = effectiveRelayListenPort(endpoint)
    const mapping = relayPort !== client_port
      ? `在入口网关设置映射：客户端入口 ${portLabel(client_port)} → 中转机本地 ${portLabel(relayPort)}。`
      : ''
    const forward = relay_managed
      ? 'sing-box 将在 1 分钟内自动监听并转发，无需安装 Realm。'
      : `配置 Realm 转发 ${transport}：0.0.0.0:${relayPort || '待填写'} → ${endpoint.relay_target_host ? hostPort(endpoint.relay_target_host, publicPort) : '落地IP:外网端口'}。请填入中转机可访问的落地地址和端口。`
    steps.push({
      node: nodeLabel('中转节点', relay_node_id),
      action: `在中转机防火墙放行入站 ${portLabel(relayPort)}。`,
      detail: mapping + forward,
    })
  }
  const local = portLabel(listen_port)
  const external = portLabel(publicPort)
  const natMapping = publicPort !== listen_port
    ? `在 NAT 网关放行 ${external}，并设置映射：外网 ${external} → 本机 ${local}。`
    : `如经过 NAT，将外网 ${external} 映射至本机 ${local}。`
  steps.push({
    node: nodeLabel('落地节点', endpoint.physical_node_id),
    action: `在落地机防火墙放行入站 ${local}。`,
    detail: relay_node_id && !relay_managed && !endpoint.relay_target_host
      ? `如经过 NAT，将 Realm 使用的落地外网端口映射至本机 ${local}。`
      : natMapping,
  })
  const name = endpoint.name
  const copyText = [
    [name, '防火墙 / NAT 端口放行指引'].filter(Boolean).join(' · '),
    ...steps.map((step, i) => `${i + 1}. ${step.node}\n${step.action}\n${step.detail}`),
  ].join('\n\n')
  return { name, steps, copyText }
}

export const recommendedAnyTLSPadding = [
  'stop=8',
  '0=30-30',
  '1=100-400',
  '2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000',
  '3=9-9,500-1000',
  '4=500-1000',
  '5=500-1000',
  '6=500-1000',
  '7=500-1000',
]

export const endpointDefaults = (): EndpointFields => ({
  name: '',
  protocol: 'vless',
  physical_node_id: 0,
  relay_node_id: null,
  ...normalizedRelay({ relay_node_id: null }),
  inbound_tag: '',
  tag_suffix: 'direct',
  listen_addr: '::',
  listen_port: 443,
  client_host: '',
  client_port: 443,
  tls_sni: DEFAULT_VLESS_SNI,
  tls_cert_pem: '',
  tls_key_pem: '',
  tls_alpn: '',
  anytls_padding_scheme: '',
  skip_cert_verify: false,
  reality_public_key: '',
  reality_private_key: '',
  reality_short_id: '',
  reality_handshake_server: DEFAULT_VLESS_SNI,
  reality_handshake_port: 443,
  vless_flow: 'xtls-rprx-vision',
  hy2_obfs: '',
  hy2_obfs_password: '',
  hy2_up_mbps: 0,
  hy2_down_mbps: 0,
  allow_normal: false,
  allow_silver: false,
  allow_gold: true,
  rate_multiplier: 1,
  sort_order: 100,
  enabled: true,
})
export function endpointBody(row: Omit<EndpointFields, keyof RelayFields> & RelayFields): EndpointFields {
  const allowed = Object.keys(endpointDefaults()) as (keyof EndpointFields)[]
  const body = Object.fromEntries(
    allowed.map((key) => [key, row[key]]),
  ) as unknown as EndpointFields
  for (const key of [
    'allow_normal',
    'allow_silver',
    'allow_gold',
    'skip_cert_verify',
    'enabled',
  ] as const) {
    body[key] = Boolean(body[key])
  }
  return Object.assign(body, normalizedRelay(row))
}
export function endpointSaveBody(row: EndpointFields) {
  const f = endpointBody(row)
  if (f.protocol !== 'vless')
    Object.assign(f, {
      reality_public_key: '',
      reality_private_key: '',
      reality_short_id: '',
      reality_handshake_server: '',
      vless_flow: '',
    })
  else
    Object.assign(f, {
      tls_cert_pem: '',
      tls_key_pem: '',
      tls_alpn: '',
      skip_cert_verify: false,
    })
  if (f.protocol !== 'hysteria2')
    Object.assign(f, {
      hy2_obfs: '',
      hy2_obfs_password: '',
      hy2_up_mbps: 0,
      hy2_down_mbps: 0,
    })
  if (f.protocol !== 'anytls') f.anytls_padding_scheme = ''
  return f
}

export const tierFields = [
  { key: 'allow_normal', label: '标准版' },
  { key: 'allow_silver', label: '进阶版' },
  { key: 'allow_gold', label: '旗舰版' },
] as const
