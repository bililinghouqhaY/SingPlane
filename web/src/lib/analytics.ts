import { ref, shallowRef, watch } from 'vue'
import { api } from './api'
import type { AnalyticsRange } from '../types'

export const rangeLabels: Record<AnalyticsRange, string> = {
  '24h': '近 24 小时', '7d': '近 7 天', '30d': '近 30 天',
}
export const protocolName = (protocol: string) =>
  protocol === 'anytls' ? 'AnyTLS' : protocol === 'hysteria2' ? 'HY2' : 'VLESS'
export const share = (value: number) => Number(value.toFixed(1)) + '%'
export const endpointName = (name: string) => name.replace(/^[\u{1F1E6}-\u{1F1FF}]{2}\s*/u, '') || name
export function bucketLabel(timestamp: number, range: AnalyticsRange) {
  const date = new Date(timestamp * 1000)
  const pad = (n: number) => String(n).padStart(2, '0')
  const time = pad(date.getHours()) + ':' + pad(date.getMinutes())
  const month = pad(date.getMonth() + 1), day = pad(date.getDate())
  if (range === '24h') return time
  return range === '7d' ? month + '/' + day + ' ' + time : month + '-' + day
}

// Invalidate earlier responses when switching range or moving between drill-downs.
export function useAnalytics<T>(path: () => string) {
  const data = shallowRef<T>(), loading = ref(true), error = ref('')
  const revision = ref(0)
  watch([path, revision], async ([url], previous, onCleanup) => {
    let current = true
    onCleanup(() => { current = false })
    if (url !== previous?.[0]) data.value = undefined
    loading.value = true
    error.value = ''
    try {
      const result = await api<T>(url)
      if (current) data.value = result
    } catch {
      if (current) error.value = '无法加载流量统计，请重新加载。'
    } finally {
      if (current) loading.value = false
    }
  }, { immediate: true })
  return { data, error, loading, load: () => { revision.value++ } }
}
