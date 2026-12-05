<script setup lang="ts">
import { computed, nextTick, ref } from 'vue'
import { Server, UsersRound, ArrowDownUp, CalendarDays, RotateCw, ChartNoAxesColumnIncreasing,
  ShieldCheck, CircleAlert, Activity, Workflow, Layers3 } from 'lucide-vue-next'
import PageHead from '../components/PageHead.vue'
import UsageBar from '../components/UsageBar.vue'
import TrafficChart from '../components/TrafficChart.vue'
import LoadState from '../components/LoadState.vue'
import Modal from '../components/Modal.vue'
import RangeSwitch from '../components/analytics/RangeSwitch.vue'
import AnalyticsRank from '../components/analytics/AnalyticsRank.vue'
import BreakdownCard from '../components/analytics/BreakdownCard.vue'
import PeakHoursCard from '../components/analytics/PeakHoursCard.vue'
import UserAnalyticsDrawer from '../components/analytics/UserAnalyticsDrawer.vue'
import EndpointAnalyticsDrawer from '../components/analytics/EndpointAnalyticsDrawer.vue'
import { flag, percent, size } from '../lib/display'
import { bucketLabel, endpointName, protocolName, share, useAnalytics } from '../lib/analytics'
import type { AnalyticsRange, Dashboard } from '../types'
import '../analytics.css'

const range = ref<AnalyticsRange>('24h')
const { data, loading, error, load } = useAnalytics<Dashboard>(() => 'admin/dashboard?range=' + range.value)
const cold = ref(false)
const endpoints = computed(() => [...(data.value?.hot_endpoints ?? [])].sort((a, b) =>
  cold.value ? a.total_bytes - b.total_bytes : b.total_bytes - a.total_bytes))
const nodes = computed(() => [...(data.value?.hot_nodes ?? [])].sort((a, b) =>
  cold.value ? a.period_bytes - b.period_bytes : b.period_bytes - a.period_bytes))
const cards = computed(() => {
  const s = data.value?.summary
  if (!s) return []
  const tcp = s.online_nodes > 0 ? s.total_tcp_conns : null
  const udp = s.online_nodes > 0 ? s.total_udp_conns : null
  return [
    { label: '在线节点', value: s.online_nodes, note: '共 ' + s.total_nodes + ' 个节点', icon: Server, tone: 'violet' },
    { label: '活跃用户', value: s.active_users, note: '区间用量用户 ' + s.period_active_users + ' 人', icon: UsersRound, tone: 'blue' },
    { label: '实时连接', value: tcp != null && udp != null ? tcp + udp : '-',
      note: 'TCP ' + (tcp ?? '-') + ' · UDP ' + (udp ?? '-'),
      title: '在线节点宿主机 TCP ESTABLISHED / UDP 活跃套接字数合计', icon: Workflow, tone: 'blue' },
    { label: '区间流量', value: size(s.period_total_bytes), note: '↑ ' + size(s.period_up_bytes) + ' · ↓ ' + size(s.period_down_bytes), icon: ArrowDownUp, tone: 'mint' },
    { label: range.value === '24h' ? '峰值小时流量' : range.value === '7d' ? '峰值 6 小时流量' : '峰值日流量',
      value: size(s.peak_bucket_bytes), note: s.peak_bucket_bytes ? bucketLabel(s.peak_bucket_ts, range.value) : '暂无流量峰值', icon: Activity, tone: 'violet' },
    { label: '本月总流量', value: size(s.traffic_month_bytes), note: '今日 ' + size(s.traffic_today_bytes), icon: CalendarDays, tone: 'amber' },
  ]
})
type DetailKind = 'user' | 'endpoint'
const selected = ref<{ kind: DetailKind; id: number; name: string }>()
const drawerRange = ref<AnalyticsRange>('24h')
const detailBody = ref<HTMLElement>()
async function openDetail(kind: DetailKind, id: number, name: string) {
  const switching = !!selected.value
  if (!switching) drawerRange.value = range.value
  selected.value = { kind, id, name }
  if (switching) {
    await nextTick()
    const dialog = detailBody.value?.closest('dialog')
    dialog?.scrollTo(0, 0)
    dialog?.querySelector<HTMLButtonElement>('header button')?.focus({ preventScroll: true })
  }
}
</script>
<template>
  <div class="analytics-dashboard">
    <PageHead title="仪表盘" description="查看网络运行状态与流量使用情况。">
      <RangeSwitch v-model="range" />
      <button class="btn" :disabled="loading" @click="load"><RotateCw :size="15" :class="{ spin: loading }" />刷新</button>
    </PageHead>
    <LoadState :loading="loading && !data" :error="error" @retry="load">
      <template v-if="data">
        <div class="analytics-kpis">
          <section v-for="c in cards" :key="c.label" :title="c.title" class="glass kpi">
            <div><span class="tile" :class="c.tone"><component :is="c.icon" :size="17" /></span>{{ c.label }}</div>
            <strong>{{ c.value }}</strong><small>{{ c.note }}</small>
          </section>
        </div>
        <div class="analytics-grid primary-grid">
          <TrafficChart :rows="data.hourly_traffic" :range="range" />
          <section class="glass panel">
            <header class="card-head"><div class="card-title"><ChartNoAxesColumnIncreasing :size="19" /><h2>用户用量排行</h2></div></header>
            <div class="analytics-list user-list">
              <AnalyticsRank v-for="(u, i) in data.top_users" :key="u.id" :rank="i + 1" clickable
                :name="u.username" :value="size(u.period_bytes)" title="查看个人曲线与线路偏好" @click="openDetail('user', u.id, u.username)">
                <span v-if="u.top_endpoint_name" class="favorite-endpoint"><span class="region-flag">{{ flag(u.top_endpoint_region, '') }}</span>
                  {{ endpointName(u.top_endpoint_name) }}</span>
                <UsageBar :value="percent(u.used_bytes, u.limit_bytes)" />
                <small>{{ u.limit_bytes ? '配额 ' + share(percent(u.used_bytes, u.limit_bytes)) : '配额不限量' }} · 已用 {{ size(u.used_bytes) }}</small>
              </AnalyticsRank>
              <p v-if="!data.top_users.length" class="analytics-empty">暂无用户流量记录</p>
            </div>
          </section>
        </div>
        <div class="analytics-grid">
          <section class="glass panel">
            <header class="card-head wrap"><div class="card-title"><Workflow :size="19" /><h2>线路用量排行</h2></div>
              <div class="segments analytics-switch" role="group" aria-label="线路与节点排序">
                <button :aria-pressed="!cold" @click="cold = false">热门排行</button>
                <button :aria-pressed="cold" @click="cold = true">冷门低用量</button>
              </div></header>
            <div class="analytics-list">
              <AnalyticsRank v-for="(e, i) in endpoints" :key="e.id" :rank="i + 1" clickable
                :flag="flag(e.region, e.physical_node_code)" :name="endpointName(e.name)" :value="size(e.total_bytes)" @click="openDetail('endpoint', e.id, e.name)">
                <span class="rank-meta"><span class="pill blue">{{ protocolName(e.protocol) }}</span>
                  <span class="pill neutral">{{ e.is_relay ? '中转' : '直连' }}</span><span class="pill neutral">{{ e.active_users }} 人使用</span>
                  <span class="rank-share">{{ share(e.share_percent) }}</span>
                  <span v-if="cold && !e.total_bytes" class="pill amber">闲置</span></span>
                <UsageBar :value="e.share_percent" />
              </AnalyticsRank>
              <p v-if="!endpoints.length" class="analytics-empty">暂无线路记录</p>
            </div>
          </section>
          <section class="glass panel">
            <header class="card-head"><div class="card-title"><Layers3 :size="19" /><h2>物理节点热度</h2></div>
              <span v-if="cold" class="count">低用量优先</span></header>
            <div class="analytics-list">
              <AnalyticsRank v-for="(n, i) in nodes" :key="n.id" :rank="i + 1" :flag="flag(n.region, n.code)" :name="n.name" :value="size(n.period_bytes)">
                <span class="rank-meta"><span>{{ n.active_users }} 人使用</span><span>{{ n.endpoint_count }} 条线路</span>
                  <span v-if="n.cost_label" class="pill neutral">{{ n.cost_label }}</span><span v-if="cold && !n.period_bytes" class="pill amber">闲置</span></span>
                <UsageBar :value="n.used_percent" :tone="n.used_percent >= 98 ? 'red' : n.used_percent >= 85 ? 'amber' : undefined" />
                <small>{{ n.traffic_quota_bytes ? '配额 ' + share(n.used_percent) + ' · ' + size(n.traffic_used_bytes) + ' / ' + size(n.traffic_quota_bytes) : '配额不限量' }}</small>
              </AnalyticsRank>
              <p v-if="!nodes.length" class="analytics-empty">暂无节点记录</p>
            </div>
          </section>
        </div>
        <div class="analytics-grid">
          <BreakdownCard :regions="data.region_breakdown" :protocols="data.protocol_breakdown" :routes="data.route_breakdown" />
          <div class="insight-stack">
            <PeakHoursCard :hours="data.peak_hours" />
            <section class="glass panel">
              <header class="card-head"><div class="card-title"><ShieldCheck :size="19" /><h2>节点配额告警</h2></div>
                <span class="count">{{ data.node_alerts.length }}</span></header>
              <div v-if="data.node_alerts.length" class="alert-list">
                <div v-for="n in data.node_alerts" :key="n.code">
                  <span class="tile" :class="n.used_percent >= 98 || n.status === 'paused_quota' ? 'red' : 'amber'"><CircleAlert :size="19" /></span>
                  <div><b>{{ n.name }}</b><small>{{ n.code.toUpperCase() }}</small></div>
                  <strong>{{ share(n.used_percent) }}</strong>
                  <span class="pill" :class="n.used_percent >= 98 || n.status === 'paused_quota' ? 'red' : 'amber'">
                    {{ n.status === 'paused_quota' ? '配额暂停' : n.used_percent >= 98 ? '配额临界' : '配额预警' }}</span>
                </div>
              </div>
              <div v-else class="healthy"><ShieldCheck :size="19" />当前没有节点配额告警</div>
            </section>
          </div>
        </div>
      </template>
    </LoadState>
    <Modal v-if="selected" :title="selected.kind === 'user' ? '用户用量详情' : '线路用量详情'" wide @close="selected = undefined">
      <div ref="detailBody">
        <UserAnalyticsDrawer v-if="selected.kind === 'user'" :id="selected.id" :name="selected.name" v-model:range="drawerRange"
          @endpoint="(id, name) => openDetail('endpoint', id, name)" />
        <EndpointAnalyticsDrawer v-else :id="selected.id" :name="selected.name" v-model:range="drawerRange"
          @user="(id, name) => openDetail('user', id, name)" />
      </div>
    </Modal>
  </div>
</template>
