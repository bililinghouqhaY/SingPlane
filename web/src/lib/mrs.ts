import { parse, stringify } from 'yaml'
import type { MRSConfig, MRSBuiltinProvider, MRSProxyProvider, MRSRuleProvider, UserMRSOverride } from '../types'

export function isHttpsProviderUrl(value: string) {
  if (typeof value !== 'string' || !/^https:\/\/[^/\\\s]/i.test(value) || /[\\\s\x00-\x1f\x7f]/.test(value)) return false
  try {
    const url = new URL(value)
    return url.protocol === 'https:' && !!url.hostname
  } catch {
    return false
  }
}

const mirrors = {
  github: 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/',
  jsdelivr: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/',
}
export function mirrorUrl(value: string, target: keyof typeof mirrors) {
  let url: URL
  try { url = new URL(value) } catch { return value }
  // Compare the complete URL as well, including empty query/fragment delimiters
  // and any userinfo or path segments normalized away by the URL constructor.
  if (url.protocol !== 'https:' || url.username || url.password || value !== url.origin + url.pathname) return value
  const source = mirrors[target === 'github' ? 'jsdelivr' : 'github']
  if (!value.startsWith(source)) return value
  const path = value.slice(source.length)
  return /^geo\/(?:geosite|geoip)\/[a-z\d_@-][a-z\d._@-]*\.mrs$/i.test(path) ? mirrors[target] + path : value
}

export function providerError(providers: MRSProxyProvider[], rules: MRSRuleProvider[], builtinProvider?: MRSBuiltinProvider) {
  if (providers.some(p => !isHttpsProviderUrl(p.url))) return '请在「订阅源与节点」中填写完整的 HTTPS 订阅地址。'
  if (rules.some(p => !isHttpsProviderUrl(p.url))) return '请在「MRS 规则集」中填写完整的 HTTPS 下载地址。'
  if ([...providers, builtinProvider].some(p => p?.health_check_url && !isHttpsProviderUrl(p.health_check_url)))
    return '订阅源健康检查地址必须使用 HTTPS。'
  return ''
}

// Materialize legacy preferences only for eligible public files. Persist the
// resulting URLs so a renderer cannot forward a private suffix to another CDN.
export function explicitRuleUrls(config: MRSConfig): MRSConfig {
  const mirror = config.cdn_mirror
  if (mirror !== 'github' && mirror !== 'jsdelivr') return config
  return { ...config, cdn_mirror: '', rule_providers: (config.rule_providers ?? []).map(item =>
    ({ ...item, url: mirrorUrl(item.url, mirror) })) }
}

export function templateProviderError(yaml: string) {
  try {
    if (yaml.length > 512 * 1024) return '模板超过大小限制。'
    const doc = parse(yaml, { maxAliasCount: 64, merge: true })
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return '请输入有效的 YAML 配置。'
    for (const key of ['proxy-providers', 'rule-providers']) {
      const entries = doc[key] ?? {}
      if (typeof entries !== 'object' || Array.isArray(entries)) return '订阅源和规则集必须使用映射格式。'
      for (const p of Object.values(entries) as Record<string, unknown>[]) {
        if (!p || typeof p !== 'object' || Array.isArray(p)) return '订阅源或规则集配置无效。'
        if (p.type === 'http' || 'url' in p) {
          if (typeof p.url !== 'string' || !isHttpsProviderUrl(p.url)) return '订阅源和规则集下载地址必须使用 HTTPS。'
        }
        const health = p['health-check']
        if (health && typeof health === 'object' && 'url' in health &&
          (typeof health.url !== 'string' || !isHttpsProviderUrl(health.url))) return '订阅源健康检查地址必须使用 HTTPS。'
      }
    }
    return ''
  } catch {
    return '无法验证 YAML 模板，请检查格式和引用。'
  }
}

export function mergeByName<T>(base: T[], extra: T[], key: (item: T) => string): T[] {
  const out: T[] = []
  const index = new Map<string, number>()
  for (const list of [base, extra]) {
    for (const item of list) {
      const name = key(item)
      const existing = index.get(name)
      if (existing !== undefined && name !== '') {
        out[existing] = item
      } else {
        if (name !== '') index.set(name, out.length)
        out.push(item)
      }
    }
  }
  return out
}

export function reorderByName<T>(items: T[], order: string[] | undefined, key: (item: T) => string): T[] {
  if (!order?.length || items.length <= 1) return items
  const byName = new Map<string, T>()
  for (const item of items) {
    const name = key(item)
    if (name !== '') byName.set(name, item)
  }
  const out: T[] = []
  const seen = new Set<string>()
  for (const name of order) {
    if (!name || seen.has(name)) continue
    const item = byName.get(name)
    if (item !== undefined) {
      out.push(item)
      seen.add(name)
    }
  }
  for (const item of items) {
    const name = key(item)
    if (name === '' || !seen.has(name)) out.push(item)
  }
  return out
}

export function normalizeOverride(override: UserMRSOverride) {
  for (const key of ['proxy_providers', 'disabled_providers', 'custom_proxies', 'disabled_custom_proxies',
    'custom_proxy_order', 'extra_groups', 'disabled_groups', 'group_order', 'extra_rules', 'disabled_rules',
    'extra_rule_providers', 'disabled_rule_providers', 'extra_fake_ip_filter',
    'extra_nameserver_policy', 'extra_hosts'] as const) {
    override[key] ??= []
  }
  if (override.custom_config) override.custom_config = explicitRuleUrls(override.custom_config)
  return override
}

const hidden = '<REDACTED>'
export function redactPreviewText(text: string) {
  return /(?:^|[^a-z\d+.-])[a-z][a-z\d+.-]{0,31}:\/\/|(?:^|\/)(?:mrs|sub)\/[^/\s]+/i.test(text) ? hidden : text
}
function redactValues(value: unknown): unknown {
  if (typeof value === 'string') return redactPreviewText(value)
  if (Array.isArray(value)) return value.map(redactValues)
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [
      redactPreviewText(key),
      /^(?:url|headers?|password|obfs-password|shadow-tls-password|restls-password|token|access-token|uuid|authorization|proxy-authorization|cookie|private-key|private_key|private-key-passphrase|psk|pre-shared-key|auth|auth-str|auth_str|api-key|x-api-key|secret|client-secret|authentication)$/i.test(key) ? hidden : redactValues(item),
    ]))
  }
  return value
}

// Older preview responses only redact the SingPlane token. Keep the displayed
// document and clipboard on the same sanitized representation.
export function redactPreviewYaml(yaml: string): string {
  try {
    const doc = parse(yaml, { maxAliasCount: 0 })
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) throw new Error()
    if (doc.proxies) {
      doc.proxies = doc.proxies.map((proxy: Record<string, unknown>) => ({
        name: typeof proxy.name === 'string' ? proxy.name : '<REDACTED>',
        type: typeof proxy.type === 'string' ? proxy.type : '<REDACTED>',
      }))
    }
    return stringify(redactValues(doc))
  } catch {
    throw new Error('预览脱敏失败，请重新生成预览')
  }
}
