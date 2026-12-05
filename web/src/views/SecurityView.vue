<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { Activity, Ban, Gauge, KeyRound, LockKeyhole, Monitor, Network, RefreshCw, ShieldAlert, UsersRound } from 'lucide-vue-next'
import PageHead from '../components/PageHead.vue'
import LoadState from '../components/LoadState.vue'
import { api, ApiError, errorText, items, useAction } from '../lib/api'
import { date, tiers } from '../lib/display'
import type { ActiveDevicesResponse, ActiveDeviceUser, IPBan, SecurityOverviewResponse, SecuritySeverity, User } from '../types'

const tabs = [
  { id: 'active', label: '实时并发设备', icon: Monitor },
  { id: 'events', label: '攻击与风控事件', icon: ShieldAlert },
  { id: 'bans', label: '自动封禁与黑名单', icon: Ban },
] as const
const categories: Record<string, string> = {
  token_bruteforce: 'Token 穷举探测', auth_failure: '认证失败', agent_token_probe: '节点令牌探测',
  rate_limit: '请求频控', oversized_body: '请求体过大', origin_violation: '来源校验失败',
  concurrent_ip_sharing: '疑似多端共享', traffic_spike: '流量突增', auto_ban: '自动封禁',
}
const severities: Record<SecuritySeverity, { label: string; tone: string }> = {
  critical: { label: '严重', tone: 'red' }, high: { label: '高危', tone: 'red' },
  warn: { label: '警告', tone: 'amber' }, info: { label: '信息', tone: 'blue' },
}
const tab = ref<(typeof tabs)[number]['id']>('active')
const hours = ref(24), category = ref(''), severity = ref<SecuritySeverity | ''>('')
const active = ref<ActiveDevicesResponse>(), overview = ref<SecurityOverviewResponse>()
const loading = ref(true), error = ref('')
const now = ref(Math.floor(Date.now() / 1000))
const activeBans = computed(() => (overview.value?.bans ?? []).filter(b => !b.expires_at || b.expires_at > now.value))
const banForm = ref({ ip: '', reason: '', duration_minutes: 30 })
const { busy, run } = useAction()
let generation = 0, clock = 0, poll = 0, fetching = false

async function load(quiet = false) {
  const request = ++generation
  fetching = true
  loading.value = !quiet
  error.value = ''
  try {
    if (tab.value === 'active') {
      const result = await api<ActiveDevicesResponse>('admin/security/active-devices')
      if (request === generation) active.value = result
    } else {
      const query = new URLSearchParams()
      if (tab.value === 'events') {
        query.set('hours', String(hours.value))
        if (category.value) query.set('category', category.value)
        if (severity.value) query.set('severity', severity.value)
      }
      const result = await api<SecurityOverviewResponse>('admin/security/overview' + (query.size ? '?' + query : ''))
      if (request === generation) {
        overview.value = result
        now.value = Math.floor(Date.now() / 1000)
      }
    }
  } catch (e) {
    if (request === generation) error.value = errorText(e)
  } finally {
    if (request === generation) {
      fetching = false
      loading.value = false
    }
  }
}
watch([tab, hours, category, severity], () => load())
onMounted(() => {
  load()
  clock = window.setInterval(() => { now.value = Math.floor(Date.now() / 1000) }, 1000)
  poll = window.setInterval(() => {
    if (tab.value === 'active' && !document.hidden && !fetching && !busy.value) load(!!active.value)
  }, 30000)
})
onBeforeUnmount(() => {
  generation++
  window.clearInterval(clock)
  window.clearInterval(poll)
})

const cards = computed(() => {
  if (tab.value === 'active') {
    const s = active.value?.summary
    return [
      { label: '在线活跃成员', value: s?.active_users, icon: UsersRound, tone: 'mint' },
      { label: '全网活跃网段', value: s?.total_prefixes, icon: Network, tone: 'blue' },
      { label: '疑似多端共享成员', value: s?.flagged_users, icon: ShieldAlert, tone: 'red' },
    ]
  }
  const s = overview.value?.summary
  return [
    { label: '安全事件总数', value: s?.total_events, icon: Activity, tone: 'violet' },
    { label: '高危告警', value: s?.high_events, icon: ShieldAlert, tone: 'red' },
    { label: 'Token 穷举探测', value: s?.token_bruteforce_events, icon: KeyRound, tone: 'amber' },
    { label: '认证爆破', value: s?.auth_failure_events, icon: LockKeyhole, tone: 'amber' },
    { label: '频控触发', value: s?.rate_limit_events, icon: Gauge, tone: 'blue' },
    { label: '生效中封禁', value: s?.active_bans, icon: Ban, tone: 'violet' },
  ]
})
function changeTab(event: KeyboardEvent, index: number) {
  const next = { ArrowRight: (index + 1) % tabs.length, ArrowLeft: (index + tabs.length - 1) % tabs.length,
    Home: 0, End: tabs.length - 1 }[event.key]
  if (next === undefined) return
  event.preventDefault()
  tab.value = tabs[next].id
  document.getElementById('security-tab-' + tab.value)?.focus()
}
async function memberAction(u: ActiveDeviceUser, operation: 'rotate' | 'disable') {
  const rotate = operation === 'rotate'
  const prompt = rotate ? '轮换订阅凭证？旧的标准订阅和 MRS 链接将立即失效。' : '停用账户？该成员将失去节点访问权限。'
  if (!window.confirm('为「' + u.username + '」' + prompt)) return
  await run(async () => {
    if (!u.uid) throw new Error('成员身份不可用，请刷新后重试')
    const path = 'admin/users/' + u.user_id
    try {
      if (rotate) {
        await api(path + '/rotate-token', 'POST', { expected_uid: u.uid })
      } else {
        const users = await items<User>('users')
        if (!users.some(user => user.id === u.user_id && user.uid === u.uid))
          throw new ApiError(409, '成员身份已变化')
        await api(path + '?expected_uid=' + encodeURIComponent(u.uid), 'PUT', { status: 'disabled' })
      }
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 409)) throw e
      await load()
      throw new Error('成员身份已变化，请核对最新记录')
    }
    await load()
  }, rotate ? '订阅凭证已轮换' : '成员账户已停用')
}
function addBan() {
  const payload = { ...banForm.value }
  if (!payload.ip || !payload.reason) return
  return run(async () => {
    await api('admin/security/bans', 'POST', payload)
    banForm.value = { ip: '', reason: '', duration_minutes: 30 }
    await load()
  }, '已加入黑名单')
}
function removeBan(ban: IPBan) {
  if (!window.confirm('解除「' + (ban.ip_masked || ban.ip_prefix) + '」的封禁？')) return
  return run(async () => {
    const query = ban.version ? '?expected_version=' + encodeURIComponent(ban.version) : ''
    try {
      await api('admin/security/bans/' + ban.id + query, 'DELETE')
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 409)) throw e
      await load()
      if (error.value) throw new Error('封禁记录已变化，刷新失败，请重试')
      throw new Error('封禁记录已变化，已自动刷新，请核对最新记录')
    }
    await load()
  }, '已解除封禁')
}
function remaining(expiry: number) {
  if (!expiry) return '永久'
  const minutes = Math.ceil(Math.max(0, expiry - now.value) / 60)
  return minutes >= 60 ? Math.floor(minutes / 60) + ' 小时 ' + minutes % 60 + ' 分钟' : minutes + ' 分钟'
}
function eventPath(path: string) {
  return path?.split(/[?#]/, 1)[0].replace(/^(\/(?:sub|mrs))\/.*/i, '$1/…') || '—'
}
</script>

<template>
  <PageHead title="安全中心" description="查看活跃网段与风险事件，管理成员凭证和 IP 封禁。">
    <button class="btn" :disabled="loading || busy" @click="load()"><RefreshCw :size="15" />刷新</button>
  </PageHead>
  <div role="tablist" aria-label="安全中心视图" class="glass security-tabs">
    <button v-for="(item, index) in tabs" :id="'security-tab-' + item.id" :key="item.id" role="tab"
      aria-controls="security-panel" :aria-selected="tab === item.id" :tabindex="tab === item.id ? 0 : -1"
      @click="tab = item.id" @keydown="changeTab($event, index)">
      <component :is="item.icon" :size="16" />{{ item.label }}
    </button>
  </div>
  <div id="security-panel" role="tabpanel" :aria-labelledby="'security-tab-' + tab" class="security-panel">
    <div v-if="tab === 'events'" class="glass panel security-fields">
      <label>时间范围<select v-model="hours"><option :value="24">24 小时</option><option :value="168">7 天</option><option :value="720">30 天</option></select></label>
      <label>事件类别<select v-model="category"><option value="">全部类别</option><option v-for="(name, key) in categories" :key="key" :value="key">{{ name }}</option></select></label>
      <label>严重程度<select v-model="severity"><option value="">全部级别</option><option v-for="(s, key) in severities" :key="key" :value="key">{{ s.label }}</option></select></label>
    </div>
    <section v-if="tab === 'bans'" class="glass panel">
      <header class="card-head"><div class="card-title"><Ban :size="18" /><h2>手动封禁</h2></div></header>
      <form class="security-fields ban-form" @submit.prevent="addBan">
        <label>IP 或 CIDR<input v-model.trim="banForm.ip" placeholder="192.0.2.0/24" required spellcheck="false" autocomplete="off" :disabled="busy" /></label>
        <label>封禁原因<input v-model.trim="banForm.reason" placeholder="记录判定依据" required :disabled="busy" /></label>
        <label>封禁时长<select v-model="banForm.duration_minutes" :disabled="busy"><option :value="30">30 分钟</option><option :value="120">2 小时</option><option :value="1440">24 小时</option><option :value="0">永久</option></select></label>
        <button class="btn primary" :disabled="busy || !banForm.ip || !banForm.reason"><Ban :size="15" />加入黑名单</button>
      </form>
    </section>
    <LoadState :loading="loading" :error="error" @retry="load()">
      <div v-if="tab !== 'bans'" class="security-kpis">
        <section v-for="c in cards" :key="c.label" class="glass kpi">
          <div><span class="tile" :class="c.tone"><component :is="c.icon" :size="17" /></span>{{ c.label }}</div>
          <strong>{{ c.value?.toLocaleString() ?? '—' }}</strong>
        </section>
      </div>
      <section v-if="tab === 'active' && active" class="glass panel">
        <header class="card-head"><h2>活跃成员</h2><span class="muted">最近 {{ active.window_minutes }} 分钟 · 每人告警阈值 {{ active.ip_limit }} 个网段</span></header>
        <LoadState :empty="!active.users?.length" empty-text="当前检测窗口内没有活跃成员">
          <div class="table-scroll"><table aria-label="实时并发设备">
            <thead><tr><th>成员 / 等级</th><th>网段（/24 或 /48）</th><th>节点</th><th>连接数</th><th>最近活跃</th><th>会话明细</th><th>操作</th></tr></thead>
            <tbody><tr v-for="u in active.users" :key="u.uid">
              <td><b>{{ u.username }}</b><small><span class="pill" :class="u.tier">{{ tiers[u.tier] }}</span></small></td>
              <td><span class="pill" :class="u.exceeded ? 'red' : 'mint'">{{ u.active_prefixes }}{{ u.exceeded ? ' · 达到告警阈值' : '' }}</span></td>
              <td>{{ u.active_nodes }}</td><td>{{ u.total_conns }}</td><td class="nowrap">{{ date(u.last_seen_at, true) }}</td>
              <td><details v-if="u.sessions?.length"><summary>{{ u.sessions.length }} 个会话</summary>
                <div class="sessions"><span v-for="(s, i) in u.sessions" :key="i" class="pill neutral mono">{{ s.node_code }} · {{ s.ip_masked }} · {{ s.tag_suffix || '—' }}</span></div>
              </details><span v-else>—</span></td>
              <td><div class="member-actions"><button class="btn mini" :disabled="busy || !u.uid" @click="memberAction(u, 'rotate')"><KeyRound :size="13" />轮换凭证</button>
                <button class="btn mini danger-text" :disabled="busy || !u.uid" @click="memberAction(u, 'disable')">停用账户</button></div></td>
            </tr></tbody>
          </table></div>
        </LoadState>
      </section>
      <section v-if="tab === 'events' && overview" class="glass panel">
        <header class="card-head"><h2>风险事件记录</h2><span class="count">{{ overview.events?.length ?? 0 }}</span></header>
        <LoadState :empty="!overview.events?.length" empty-text="所选条件下没有风险事件">
          <div class="table-scroll"><table aria-label="风险事件记录">
            <thead><tr><th>时间</th><th>事件类别 / 级别</th><th>脱敏 IP</th><th>成员 / 节点</th><th>请求路径 / 详情</th><th>处置</th></tr></thead>
            <tbody><tr v-for="e in overview.events" :key="e.id">
              <td class="nowrap">{{ date(e.created_at, true) }}</td>
              <td>{{ categories[e.category] || e.category }}<small><span class="pill" :class="severities[e.severity]?.tone">{{ severities[e.severity]?.label || e.severity }}</span></small></td>
              <td class="mono">{{ e.ip_masked || '—' }}</td>
              <td><div class="badges"><span v-if="e.username || e.user_id" class="pill violet">{{ e.username || '成员 #' + e.user_id }}</span>
                <span v-if="e.node_code || e.node_id" class="pill blue">{{ e.node_code || '节点 #' + e.node_id }}</span>
                <span v-if="!e.username && !e.user_id && !e.node_code && !e.node_id">—</span></div></td>
              <td class="event-detail"><code>{{ eventPath(e.path) }}</code><small v-if="e.detail">{{ e.detail }}</small></td>
              <td><span v-if="e.action_taken === 'auto_banned'" class="pill red">自动封禁</span><span v-else>{{ e.action_taken || '—' }}</span></td>
            </tr></tbody>
          </table></div>
        </LoadState>
      </section>
      <section v-if="tab === 'bans' && overview" class="glass panel">
        <header class="card-head"><h2>生效中的封禁</h2><span class="count">{{ activeBans.length }}</span></header>
        <LoadState :empty="!activeBans.length" empty-text="当前没有生效中的 IP 封禁">
          <div class="table-scroll"><table aria-label="生效中的封禁">
            <thead><tr><th>脱敏 IP / 网段</th><th>来源</th><th>封禁原因</th><th>命中次数</th><th>剩余时长</th><th>操作</th></tr></thead>
            <tbody><tr v-for="b in activeBans" :key="b.id">
              <td class="mono">{{ b.ip_masked || b.ip_prefix }}<small v-if="b.ip_prefix && b.ip_prefix !== b.ip_masked">{{ b.ip_prefix }}</small></td>
              <td><span class="pill" :class="b.source === 'auto' ? 'amber' : 'violet'">{{ b.source === 'auto' ? '自动封禁' : '手动拉黑' }}</span></td>
              <td class="event-detail">{{ b.reason || '—' }}</td><td>{{ b.hit_count }}</td><td class="nowrap" :title="b.expires_at ? date(b.expires_at, true) : ''">{{ remaining(b.expires_at) }}</td>
              <td><button class="btn mini" :disabled="busy" @click="removeBan(b)">解除封禁</button></td>
            </tr></tbody>
          </table></div>
        </LoadState>
      </section>
    </LoadState>
  </div>
</template>

<style scoped>
.security-tabs { display: flex; gap: 4px; padding: 5px; width: fit-content; max-width: 100%; margin-bottom: 18px; border-radius: 14px; }
.security-tabs button { display: flex; align-items: center; justify-content: center; gap: 7px; padding: 9px 14px; border-radius: 10px; color: var(--muted); font-size: 13px; }
.security-tabs button[aria-selected='true'] { background: var(--accent-bg); color: var(--accent); font-weight: 650; }
.security-tabs button:hover { background: var(--hover); }
.security-panel { display: grid; gap: 16px; min-width: 0; }
.security-panel > .panel { min-width: 0; }
.security-kpis { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
.security-fields { display: flex; flex-wrap: wrap; align-items: end; gap: 12px; }
.security-fields label { flex: 1 1 9rem; min-width: 0; }
.ban-form label:first-child, .ban-form label:nth-child(2) { flex-grow: 2; }
.security-panel .card-head { flex-wrap: wrap; gap: 8px; }
.card-head .muted { font-size: 12px; }
td small { display: block; color: var(--muted); margin-top: 4px; }
.sessions, .member-actions { display: flex; align-items: flex-start; gap: 6px; }
.sessions { flex-direction: column; margin-top: 8px; }
summary { cursor: pointer; color: var(--accent); white-space: nowrap; }
.event-detail { min-width: 10rem; max-width: 28rem; overflow-wrap: anywhere; }
.nowrap, .member-actions, .sessions .pill { white-space: nowrap; }
@media (max-width: 680px) {
  .security-tabs { width: 100%; }
  .security-tabs button { flex: 1; flex-direction: column; padding: 7px 3px; font-size: 12px; }
  .security-kpis { grid-template-columns: repeat(auto-fit, minmax(min(135px, 100%), 1fr)); gap: 8px; }
  .security-kpis .kpi { padding: 12px; }
  .security-kpis .kpi > div { gap: 5px; font-size: 12px; }
}
</style>
