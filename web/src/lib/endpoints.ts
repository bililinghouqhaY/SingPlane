import type { EndpointFields } from '../types'
export const endpointDefaults = (): EndpointFields => ({
  name: '',
  protocol: 'vless',
  physical_node_id: 0,
  relay_node_id: null,
  inbound_tag: '',
  tag_suffix: 'direct',
  listen_addr: '::',
  listen_port: 443,
  client_host: '',
  client_port: 443,
  tls_sni: '',
  tls_cert_pem: '',
  tls_key_pem: '',
  tls_alpn: '',
  skip_cert_verify: false,
  reality_public_key: '',
  reality_private_key: '',
  reality_short_id: '',
  reality_handshake_server: '',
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
export function endpointBody(row: EndpointFields): EndpointFields {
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
  return body
}
export const tierFields = [
  { key: 'allow_normal', label: '标准版' },
  { key: 'allow_silver', label: '进阶版' },
  { key: 'allow_gold', label: '旗舰版' },
] as const
