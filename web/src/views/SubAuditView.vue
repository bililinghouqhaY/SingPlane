<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { ArrowDownToLine, KeyRound, Network, RefreshCw, ShieldAlert, UsersRound } from 'lucide-vue-next'
import { api, errorText, items, useAction } from '../lib/api'
import { date, tiers } from '../lib/display'
import type { SubAuditResponse, SubAuditUserRisk, User } from '../types'
import LoadState from '../components/LoadState.vue'
import PageHead from '../components/PageHead.vue'

const hours = ref(24), userID = ref(''), kind = ref(''), anomalyOnly = ref(false)
const members = ref<Pick<User, 'id' | 'username'>[]>([])
const report = ref<SubAuditResponse>(), loading = ref(true), error = ref('')
const { run, busy } = useAction()
let generation = 0

async function load() {
  const request = ++generation
  loading.value = true
  error.value = ''
  const query = new URLSearchParams({ hours: String(hours.value) })
  if (userID.value) query.set('user_id', userID.value)
  if (kind.value) query.set('kind', kind.value)
  if (anomalyOnly.value) query.set('anomaly_only', 'true')
  try {
    const [data, users] = await Promise.all([
      api<SubAuditResponse>('admin/sub-audit?' + query),
      items<User>('users'),
    ])
    if (request !== generation) return
    report.value = data
    members.value = users.map(({ id, username }) => ({ id, username }))
  } catch (e) {
    if (request === generation) error.value = errorText(e)
  } finally {
    if (request === generation) loading.value = false
  }
}
onMounted(load)
watch([hours, userID, kind, anomalyOnly], load)
onBeforeUnmount(() => { generation++ })

const cards = computed(() => [
  { label: '拉取总次数', value: report.value?.summary.total_pulls, icon: ArrowDownToLine, tone: 'violet' },
  { label: '活跃成员', value: report.value?.summary.unique_users, icon: UsersRound, tone: 'blue' },
  { label: '独立网段', value: report.value?.summary.unique_ip_prefixes, icon: Network, tone: 'mint' },
  { label: '疑似泄露风险', value: report.value?.summary.suspected_users, icon: ShieldAlert, tone: 'amber' },
])
const risks = {
  normal: { label: '正常', tone: 'mint' },
  watch: { label: '关注', tone: 'amber' },
  high: { label: '高风险', tone: 'red' },
}
function reasonLabel(reason: string) {
  const match = /^(distinct_ips|high_freq):(\d+)\/(\d+)m$/.exec(reason)
  if (!match) return reason
  return match[1] === 'distinct_ips' ? `${match[3]} 分钟内访问了 ${match[2]} 个网段` : `${match[3]} 分钟内拉取 ${match[2]} 次`
}
function rotate(u: SubAuditUserRisk) {
  if (!window.confirm(`轮换「${u.username}」的订阅链接？原标准订阅和 MRS 链接将立即失效。`)) return
  run(async () => {
    await api(`admin/users/${u.user_id}/rotate-token`, 'POST', { expected_uid: u.uid })
    await load()
  }, '订阅链接已轮换')
}
</script>

<template>
  <PageHead title="订阅访问审计" description="查看成员的订阅拉取记录，按访问网段与频率排查异常。" />
  <section class="glass panel audit-filters" aria-label="筛选访问记录">
    <label>时间范围<select v-model="hours"><option :value="24">24 小时</option><option :value="168">7 天</option><option :value="720">30 天</option></select></label>
    <label>成员<select v-model="userID"><option value="">全部成员</option><option v-for="m in members" :key="m.id" :value="String(m.id)">{{ m.username }}</option></select></label>
    <label>订阅类型<select v-model="kind"><option value="">全部</option><option>sub</option><option>mrs</option><option>legacy</option></select></label>
    <label class="check-row"><input v-model="anomalyOnly" type="checkbox" />仅看异常</label>
    <button class="btn" :disabled="loading" @click="load"><RefreshCw :size="15" />刷新</button>
  </section>
  <LoadState :loading="loading" :error="error" @retry="load">
    <div class="kpi-grid">
      <section v-for="c in cards" :key="c.label" class="glass kpi">
        <div><span class="tile" :class="c.tone"><component :is="c.icon" :size="17" /></span>{{ c.label }}</div>
        <strong>{{ c.value?.toLocaleString() }}</strong>
      </section>
    </div>
    <section v-if="report" class="glass panel audit-table">
      <header class="card-head"><h2>成员风险概览</h2><span class="count">{{ report.users.length }}</span></header>
      <LoadState :empty="!report.users.length" empty-text="所选范围内没有成员访问记录">
        <div class="table-scroll"><table>
          <thead><tr><th>成员</th><th>拉取次数</th><th>独立网段</th><th>异常次数</th><th>最近拉取</th><th>风险</th><th>操作</th></tr></thead>
          <tbody><tr v-for="u in report.users" :key="u.user_id">
            <td><b>{{ u.username }}</b><small>{{ tiers[u.tier] }}</small></td>
            <td>{{ u.pulls_window }}</td><td>{{ u.distinct_ips_window }}</td><td>{{ u.anomaly_count }}</td>
            <td>{{ date(u.last_pull_at, true) }}<small>{{ u.last_client_family }} · {{ u.last_ip_masked }}</small></td>
            <td><span class="pill" :class="risks[u.risk_level].tone">{{ risks[u.risk_level].label }}</span></td>
            <td><button class="btn mini" :disabled="busy || !u.uid" @click="rotate(u)"><KeyRound :size="14" />轮换订阅链接</button></td>
          </tr></tbody>
        </table></div>
      </LoadState>
    </section>
    <section v-if="report" class="glass panel audit-table">
      <header class="card-head"><h2>最近访问记录</h2><small>最近 {{ report.logs.length }} 条</small></header>
      <LoadState :empty="!report.logs.length" empty-text="没有符合筛选条件的访问记录">
        <div class="table-scroll"><table>
          <thead><tr><th>时间</th><th>成员</th><th>类型 / 格式</th><th>脱敏 IP</th><th>客户端</th><th>HTTP</th><th>异常原因</th></tr></thead>
          <tbody><tr v-for="log in report.logs" :key="log.id">
            <td>{{ date(log.created_at, true) }}</td><td>{{ log.username }}</td><td>{{ log.kind }} / {{ log.format }}</td>
            <td class="mono">{{ log.ip_masked }}</td><td><span class="pill blue" :title="log.user_agent">{{ log.client_family }}</span></td>
            <td>{{ log.status_code }}</td><td><span v-if="log.anomaly_reason" class="pill amber">{{ reasonLabel(log.anomaly_reason) }}</span><span v-else>—</span></td>
          </tr></tbody>
        </table></div>
      </LoadState>
    </section>
  </LoadState>
</template>

<style scoped>
.audit-filters { display: flex; flex-wrap: wrap; align-items: end; gap: 12px; margin-bottom: 18px; }
.audit-filters label:not(.check-row) { min-width: 7rem; max-width: 100%; }
.audit-filters .check-row { align-self: center; white-space: nowrap; }
.audit-table { margin-bottom: 18px; min-width: 0; }
.audit-table td { white-space: nowrap; }
.audit-table td small { display: block; color: var(--muted); }
@media (max-width: 600px) {
  .audit-filters label:not(.check-row) { flex: 1 1 8rem; }
}
</style>
