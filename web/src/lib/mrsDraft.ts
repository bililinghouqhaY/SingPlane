import type { MRSUserDetailResponse, UserMRSOverride } from '../types'
import { api, ApiError } from './api'
import { normalizeOverride } from './mrs'

// Keep subscription links and other response-only fields out of editable drafts.
export async function fetchMrsDraft(id: number, expectedUid: string, variant: 'mrs' | 'sub' = 'mrs'): Promise<MRSUserDetailResponse> {
  if (!expectedUid) throw new Error('用户身份不可用，请刷新列表')
  const base = variant === 'sub' ? 'admin/sub-config' : 'admin/mrs'
  const detail = await api<MRSUserDetailResponse>(base + '/users/' + id + '?expected_uid=' + encodeURIComponent(expectedUid))
  if (detail.uid !== expectedUid || detail.user_id !== id) throw new ApiError(409, '用户已变更，请刷新列表')
  const { user_id, uid, username, enabled, mode, node_prefix, override, updated_at } = detail
  return { user_id, uid, username, enabled, mode, node_prefix, override: normalizeOverride(override), updated_at }
}

export const copySections = [
  { id: 'providers', label: '订阅源与禁用的全局订阅源', keys: ['proxy_providers', 'disabled_providers'] },
  { id: 'proxies', label: '自定义静态节点、禁用与顺序', keys: ['custom_proxies', 'disabled_custom_proxies', 'custom_proxy_order'] },
  { id: 'groups', label: '专属策略组、禁用与排序', keys: ['extra_groups', 'disabled_groups', 'group_order'] },
  { id: 'rules', label: '前置分流规则与禁用的全局规则', keys: ['extra_rules', 'disabled_rules'] },
  { id: 'ruleProviders', label: '专属 MRS 规则集与禁用的全局规则集', keys: ['extra_rule_providers', 'disabled_rule_providers'] },
  { id: 'network', label: 'DNS / Fake-IP / Hosts 覆写', keys: ['extra_nameserver_policy', 'extra_fake_ip_filter', 'extra_hosts'] },
] as const
export type SectionId = typeof copySections[number]['id']

export function copySource(profile: MRSUserDetailResponse): UserMRSOverride {
  if (profile.mode === 'inherit') return profile.override
  const config = profile.override.custom_config
  if (!config) throw new Error('来源用户缺少独立配置')
  return normalizeOverride({
    proxy_providers: config.proxy_providers,
    disabled_providers: [],
    custom_proxies: config.custom_proxies,
    disabled_custom_proxies: [],
    custom_proxy_order: config.custom_proxies.map(p => p.name).filter(Boolean),
    extra_groups: config.proxy_groups,
    group_order: config.proxy_groups.map(g => g.name).filter(Boolean),
    extra_rules: config.rules, extra_rule_providers: config.rule_providers,
    disabled_rule_providers: [],
    extra_nameserver_policy: config.dns?.nameserver_policy, extra_fake_ip_filter: config.dns?.fake_ip_filter,
    extra_hosts: config.dns?.hosts, disabled_groups: [], disabled_rules: [], custom_config: null,
  })
}

// JSON object member order is insignificant. Array order matters for rules and group members.
function itemKey(item: unknown) {
  return JSON.stringify(item, (_key, value) => value && typeof value === 'object' && !Array.isArray(value)
    ? Object.fromEntries(Object.keys(value).sort().map(key => [key, value[key]])) : value)
}

export function copyOverrides(target: UserMRSOverride, source: UserMRSOverride, selected: SectionId[], replace: boolean) {
  const result = { ...target }
  for (const section of copySections) {
    if (!selected.includes(section.id)) continue
    for (const key of section.keys) {
      const targetList = target[key] ?? []
      const sourceList = source[key] ?? []
      const rows: unknown[] = replace ? [] : [...targetList]
      const seen = new Set(rows.map(itemKey))
      for (const row of sourceList) {
        const signature = itemKey(row)
        if (replace || !seen.has(signature)) {
          rows.push(JSON.parse(JSON.stringify(row)))
          seen.add(signature)
        }
      }
      Object.assign(result, { [key]: rows })
    }
  }
  return result
}
