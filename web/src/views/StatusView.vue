<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, shallowRef } from 'vue'
import {
  Activity, CalendarDays, CheckCircle2, CircleAlert, CircleX, Clock3,
  Network, RotateCw, Server,
} from 'lucide-vue-next'
import LoadState from '../components/LoadState.vue'
import PageHead from '../components/PageHead.vue'
import StatusUptimeBar from '../components/StatusUptimeBar.vue'
import UnlockMatrixPanel from '../components/UnlockMatrixPanel.vue'
import { endpointName, protocolName } from '../lib/analytics'
import { api, errorText } from '../lib/api'
import { date, flag } from '../lib/display'
import type { AdminStatusResponse } from '../types'

const data = shallowRef<AdminStatusResponse>()
const probePanel = ref<InstanceType<typeof UnlockMatrixPanel> | null>(null)
const loading = ref(false)
const error = ref('')
const dimension = ref<'endpoints' | 'nodes'>('endpoints')
const granularity = ref<'hour' | 'day'>('hour')
const summary = computed(() => data.value?.status_summary)
const states = {
  operational: { title: '全部系统运行正常', icon: CheckCircle2 },
  degraded: { title: '部分服务存在波动', icon: CircleAlert },
  outage: { title: '服务出现异常', icon: CircleX },
}
const legend = [
  ['up', '正常运行 ≥99.5%'], ['minor', '轻微波动 95%–99.5%'], ['degraded', '服务降级 80%–95%'],
  ['down', '服务中断 <80%'], ['none', '暂无监测数据'],
]
const metrics = computed(() => {
  const s = summary.value
  return s ? [
    { label: '近 60 小时总可用率', value: s.overall_uptime_60h.toFixed(2) + '%', icon: Activity },
    { label: '近 30 天总可用率', value: s.overall_uptime_30d.toFixed(2) + '%', icon: CalendarDays },
    { label: '物理节点在线', value: s.nodes_online + ' / ' + s.nodes_total, icon: Server },
    { label: '代理线路在线', value: s.online_count + ' / ' + s.total_count, icon: Network },
  ] : []
})
const rows = computed(() => {
  const hourly = granularity.value === 'hour'
  return (data.value?.[dimension.value] ?? []).map(item => {
    const bars = hourly ? item.bars_60h : item.bars_30d
    const pct = hourly ? item.uptime_60h : item.uptime_30d
    const availability = bars.some(b => b.ok + b.fail > 0) ? pct.toFixed(2) + '%' : '暂无数据'
    return { item, bars, availability }
  })
})

function heartbeat(lastSeen: number, generatedAt: number) {
  if (!lastSeen) return '从未心跳'
  const seconds = Math.max(0, generatedAt - lastSeen)
  if (seconds < 60) return seconds + ' 秒前'
  if (seconds < 3600) return Math.floor(seconds / 60) + ' 分钟前'
  if (seconds < 86400) return Math.floor(seconds / 3600) + ' 小时前'
  return Math.floor(seconds / 86400) + ' 天前'
}

async function refresh() {
  if (loading.value) return
  loading.value = true
  error.value = ''
  try {
    data.value = await api<AdminStatusResponse>('admin/status')
    void probePanel.value?.refresh()
  } catch (e) {
    error.value = errorText(e)
  } finally {
    loading.value = false
  }
}
let timer: number
onMounted(() => {
  void refresh()
  timer = window.setInterval(refresh, 60_000)
})
onBeforeUnmount(() => window.clearInterval(timer))
</script>

<template>
  <div class="status-page">
    <PageHead title="服务状态" description="全网代理线路与物理节点的实时在线率及历史可用性监控。">
      <small v-if="data" class="updated" :title="date(data.generated_at, true)">
        更新于 {{ new Date(data.generated_at * 1000).toLocaleTimeString('zh-CN', { hour12: false }) }}
      </small>
      <button type="button" class="btn" :disabled="loading" @click="refresh">
        <RotateCw :size="15" :class="{ spin: loading }" />刷新
      </button>
    </PageHead>
    <LoadState v-if="!data" :loading="loading" :error="error" @retry="refresh" />
    <template v-if="data && summary">
      <p v-if="error" class="refresh-error" role="alert">刷新失败，当前显示上次更新的数据。{{ error }}</p>
      <section class="glass service-banner" :class="summary.state" aria-label="全网服务状态">
        <component :is="states[summary.state].icon" :size="36" aria-hidden="true" />
        <div>
          <h2>{{ states[summary.state].title }}</h2>
          <p>全部 {{ summary.total_count }} 条线路 · {{ summary.nodes_online }} / {{ summary.nodes_total }} 台节点在线 · 近 60 小时总可用率 {{ summary.overall_uptime_60h.toFixed(2) }}%</p>
        </div>
      </section>
      <dl class="glass summary-strip">
        <div v-for="metric in metrics" :key="metric.label">
          <dt><component :is="metric.icon" :size="15" />{{ metric.label }}</dt>
          <dd>{{ metric.value }}</dd>
        </div>
      </dl>
      <section class="glass panel" aria-label="历史可用性">
        <header class="status-controls">
          <div class="time-switch" role="group" aria-label="监测对象">
            <button :aria-pressed="dimension === 'endpoints'" @click="dimension = 'endpoints'">代理线路 ({{ data.endpoints.length }})</button>
            <button :aria-pressed="dimension === 'nodes'" @click="dimension = 'nodes'">物理节点 ({{ data.nodes.length }})</button>
          </div>
          <div class="time-switch" role="group" aria-label="可用性统计区间">
            <button :aria-pressed="granularity === 'hour'" @click="granularity = 'hour'">近 60 小时</button>
            <button :aria-pressed="granularity === 'day'" @click="granularity = 'day'">近 30 天</button>
          </div>
        </header>
        <LoadState :empty="!rows.length" :empty-text="dimension === 'endpoints' ? '暂无代理线路' : '暂无物理节点'">
          <ul class="member-lines">
            <li v-for="{ item, bars, availability } in rows" :key="dimension + item.id">
              <div class="reliability-line">
                <span :class="item.online ? 'online-icon' : 'offline-icon'" role="img" :aria-label="item.online ? '在线' : '离线'" :title="item.online ? '在线' : '离线'">
                  <component :is="item.online ? CheckCircle2 : CircleX" :size="16" aria-hidden="true" />
                </span>
                <span class="flag" :title="item.region">{{ flag(item.region, 'code' in item ? item.code : '') }}</span>
                <b>{{ endpointName(item.name) }}</b>
                <template v-if="'protocol' in item">
                  <span class="pill" :class="item.protocol === 'anytls' ? 'mint' : item.protocol === 'vless' ? 'violet' : 'blue'">{{ protocolName(item.protocol) }}</span>
                  <span class="pill neutral">{{ item.is_relay ? '中转 · ' + item.relay_node_code + ' → ' : '直连 · ' }}{{ item.physical_node_code }}</span>
                  <span class="pill neutral">{{ item.rate_multiplier }}×</span>
                </template>
                <template v-else>
                  <code class="pill neutral mono">{{ item.code }}</code>
                  <span class="pill blue mono" title="节点宿主机 TCP ESTABLISHED / UDP 活跃套接字数">TCP {{ item.online ? (item.last_tcp_conns ?? '-') : '-' }} · UDP {{ item.online ? (item.last_udp_conns ?? '-') : '-' }}</span>
                  <span class="seen" :title="date(item.last_seen_at, true)">
                    <Clock3 :size="13" aria-hidden="true" />{{ item.last_seen_at ? '心跳 ' : '' }}{{ heartbeat(item.last_seen_at, data.generated_at) }}
                  </span>
                  <span v-if="item.last_error" class="pill red">{{ item.last_error }}</span>
                </template>
                <small>可用率 <strong>{{ availability }}</strong></small>
              </div>
              <StatusUptimeBar :bars="bars" :granularity="granularity" />
            </li>
          </ul>
        </LoadState>
        <footer class="uptime-legend" aria-label="可用性图例">
          <span v-for="[status, label] in legend" :key="status"><i :class="status" />{{ label }}</span>
        </footer>
      </section>
      <UnlockMatrixPanel ref="probePanel" />
    </template>
  </div>
</template>

<style scoped>
.updated, .seen { color: var(--muted); font-size: 12px; }
.updated { margin-inline-end: 6px; }
.refresh-error { color: var(--red); margin-bottom: 12px; }
.summary-strip { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); margin: 0 0 18px; }
.summary-strip > div { padding: 18px clamp(12px, 2vw, 24px); }
.summary-strip > div + div { border-inline-start: 1px solid var(--line); }
.summary-strip dt, .seen { display: flex; align-items: center; gap: 6px; }
.summary-strip dt { color: var(--muted); font-size: 12px; }
.summary-strip dt svg { color: var(--accent); flex: none; }
.summary-strip dd { margin: 5px 0 0; font-size: clamp(24px, 2.3vw, 34px); line-height: 1.2; font-weight: 650; letter-spacing: -.04em; }
.status-controls { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; border-bottom: 1px solid var(--line); padding-bottom: 14px; }
.status-controls .time-switch { margin: 0; }
.reliability-line { overflow-wrap: anywhere; }
.reliability-line .flag { min-width: 28px; height: 28px; font-size: 17px; border-radius: 8px; }
.reliability-line .pill { max-width: 100%; white-space: normal; }
.reliability-line small { white-space: nowrap; }
.reliability-line small strong { color: var(--ink); }
@media (max-width: 680px) {
  .status-page :deep(.page-head) { flex-direction: column; align-items: flex-start; }
  .summary-strip { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .summary-strip > div { padding: 13px; }
  .summary-strip > div:nth-child(3) { border-inline-start: 0; }
  .summary-strip > div:nth-child(n+3) { border-top: 1px solid var(--line); }
}
</style>
