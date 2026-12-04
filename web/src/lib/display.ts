import type { Tier, UserStatus, NodeStatus } from '../types'
export const tiers: Record<Tier, string> = { normal: '标准版', silver: '进阶版', gold: '旗舰版' }
export const statuses: Record<UserStatus | NodeStatus, string> = {
  active: '正常',
  disabled: '已停用',
  exceeded: '已超额',
  expired: '已过期',
  paused_quota: '配额暂停',
}
export const GiB = 1024 ** 3
export function size(n: number) {
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
  const i = Math.min(units.length - 1, Math.floor(Math.log(Math.max(n || 0, 1)) / Math.log(1024)))
  return (
    (Math.max(n || 0, 0) / 1024 ** i).toLocaleString('zh-CN', {
      maximumFractionDigits: i ? 2 : 0,
    }) +
    ' ' +
    units[i]
  )
}
export function percent(used: number, limit: number) {
  return limit > 0 ? (used / limit) * 100 : 0
}
export function date(ts: number, time = false) {
  if (!ts) return '—'
  return new Date(ts * 1000).toLocaleString('zh-CN', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    ...(time ? { hour: '2-digit', minute: '2-digit', hour12: false } : {}),
  })
}
export function dateInput(ts: number) {
  if (!ts) return ''
  const d = new Date(ts * 1000)
  return [
    d.getFullYear(),
    String(d.getMonth() + 1).padStart(2, '0'),
    String(d.getDate()).padStart(2, '0'),
  ].join('-')
}
export function timestamp(day: string) {
  return day ? Math.floor(new Date(day + 'T00:00:00').getTime() / 1000) : 0
}
export function flag(region: string, code: string) {
  const iso = (/^[a-z]{2}$/i.test(region) ? region : code.slice(0, 2))
    .toUpperCase()
    .replace(/^UK$/, 'GB')
  return /^[A-Z]{2}$/.test(iso)
    ? String.fromCodePoint(...Array.from(iso, (c) => 127397 + c.charCodeAt(0)))
    : '◎'
}
