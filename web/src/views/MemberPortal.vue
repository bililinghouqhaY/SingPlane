<script setup lang="ts">
import { computed, onMounted, onBeforeUnmount, ref } from 'vue'
import {
  Activity,
  ArrowDownLeft,
  ArrowUpRight,
  CheckCircle2,
  CircleAlert,
  CircleX,
  Copy,
  Download,
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  Link2,
  Network,
  QrCode,
  RotateCw,
} from 'lucide-vue-next'
import { api, copyText, errorText, notify, useAction } from '../lib/api'
import { useSecretLifetime } from '../lib/secrets'
import { registerPasskey } from '../lib/passkeys'
import { date, flag, percent, size, tiers } from '../lib/display'
import type { MemberEndpoint, MemberProfile, MemberStatus, Passkey, StatusSummary } from '../types'
import LoadState from '../components/LoadState.vue'
import StatusUptimeBar from '../components/StatusUptimeBar.vue'
import UsageBar from '../components/UsageBar.vue'
import MeshSurface from '../components/MeshSurface.vue'
import QrCodeModal from '../components/QrCodeModal.vue'

const props = defineProps<{ uid: string }>()
type SubscriptionLinks = Omit<MemberProfile, 'user' | 'passkeys' | 'endpoints' | 'status_summary'>
const data = ref<MemberProfile | null>(null)
function isSubEnabled(profile: MemberProfile | null | undefined) {
  return profile?.sub_enabled !== false
}
const loading = ref(true)
const error = ref('')
let ended = false
let profileRequest = 0
async function load() {
  if (ended || document.hidden) return
  const request = ++profileRequest
  loading.value = true
  error.value = ''
  try {
    const profile = await api<MemberProfile>('portal/me?expected_uid=' + encodeURIComponent(props.uid))
    if (request === profileRequest) {
      if (profile.user.uid && profile.user.uid !== props.uid) throw new Error('成员账户已变更，请刷新页面')
      if (data.value && (data.value.sub_url !== profile.sub_url || data.value.sub_enabled !== profile.sub_enabled ||
        data.value.mrs_url !== profile.mrs_url || data.value.mrs_enabled !== profile.mrs_enabled)) invalidate()
      data.value = profile
    }
  } catch (e) {
    if (request === profileRequest) {
      data.value = null
      invalidate()
      error.value = errorText(e)
    }
  } finally {
    if (request === profileRequest) loading.value = false
  }
}
const keys = computed(() => data.value?.passkeys || [])
const account = computed(() => data.value?.user)
const used = computed(
  () => (account.value?.upload_bytes || 0) + (account.value?.download_bytes || 0),
)
const device = ref('')
type Subscription = 'sub' | 'mrs'
const formats = {
  mihomo: { label: 'Mihomo / Clash', field: 'sub_url', importField: 'clash_import_url', scheme: 'clash:', client: 'Clash / Mihomo' },
  singbox: { label: 'sing-box', field: 'sub_singbox_url', importField: 'singbox_import_url', scheme: 'sing-box:', client: 'sing-box' },
  base64: { label: '通用 Base64', field: 'sub_base64_url', importField: 'shadowrocket_import_url', scheme: 'sub:', client: 'Shadowrocket' },
  uri: { label: '节点链接', field: 'sub_uri_url', importField: 'shadowrocket_import_url', scheme: 'sub:', client: 'Shadowrocket（Base64）' },
} as const
type Format = keyof typeof formats
const format = ref<Format>('mihomo')
type QrTarget = { id: string; label: string; url: string }
const qrModal = ref<{ targets: QrTarget[]; initial: string }>()
const revealed = ref<{ kind: Subscription; url: string }>()
let revealTimer: number | undefined
const { guard, invalidate } = useSecretLifetime(() => {
  window.clearTimeout(revealTimer)
  revealed.value = undefined
  qrModal.value = undefined
})
const granularity = ref<'hour' | 'day'>('hour')
const summary = computed(() => data.value?.status_summary)
const states = {
  operational: { title: '一切运行正常', icon: CheckCircle2 },
  degraded: { title: '部分线路存在波动', icon: CircleAlert },
  outage: { title: '服务异常', icon: CircleX },
} satisfies Record<StatusSummary['state'], { title: string, icon: typeof CheckCircle2 }>
const legend = [
  ['up', '正常 ≥99.5%'], ['minor', '轻微波动'], ['degraded', '降级'],
  ['down', '中断'], ['none', '暂无数据'],
]
const subscriptions = computed(() => {
  const profile = data.value
  if (!profile) return []
  const list: {
    id: Subscription
    title: string
    disabled?: boolean
    rotateLabel: string
    copyLabel: string
    importLabel: string
  }[] = [{
    id: 'sub',
    title: '标准节点订阅 (/sub/)',
    disabled: !isSubEnabled(profile),
    rotateLabel: '轮换标准订阅链接',
    copyLabel: '复制链接',
    importLabel: '一键导入 ' + formats[format.value].client,
  }]
  if (profile.mrs_enabled && profile.mrs_url) {
    list.push({
      id: 'mrs',
      title: 'MRS 聚合订阅 (/mrs/)',
      rotateLabel: '轮换 MRS 订阅链接',
      copyLabel: '复制 MRS 链接',
      importLabel: '一键导入 MRS 配置',
    })
  }
  return list
})
function availability(line: MemberEndpoint) {
  const hourly = granularity.value === 'hour'
  const bars = hourly ? line.bars_60h : line.bars_30d
  const pct = hourly ? line.uptime_60h : line.uptime_30d
  return bars?.some((b) => b.ok + b.fail > 0) && Number.isFinite(pct)
    ? pct.toFixed(2) + '% 可用性' : '暂无数据'
}
const { run, busy } = useAction()
let timer: number
function clearProfile() {
  ++profileRequest
  data.value = null
  invalidate()
  device.value = ''
  loading.value = false
}
function endSession() {
  ended = true
  clearProfile()
}
function revalidate() {
  if (document.hidden) {
    invalidate()
  } else if (!ended) {
    void load()
  }
}
function restorePage(event: PageTransitionEvent) {
  if (event.persisted) {
    clearProfile()
    if (!document.hidden) void load()
  }
}
onMounted(() => {
  window.addEventListener('singplane-session-ended', endSession)
  document.addEventListener('visibilitychange', revalidate)
  window.addEventListener('pagehide', clearProfile)
  window.addEventListener('pageshow', restorePage)
  void load()
  timer = window.setInterval(() => {
    if (document.visibilityState === 'visible' && !loading.value && !busy.value) void load()
  }, 60000)
})
onBeforeUnmount(() => {
  endSession()
  window.clearInterval(timer)
  window.removeEventListener('singplane-session-ended', endSession)
  document.removeEventListener('visibilitychange', revalidate)
  window.removeEventListener('pagehide', clearProfile)
  window.removeEventListener('pageshow', restorePage)
})

async function verifyMember() {
  const status = await api<MemberStatus>('user-auth/status')
  if (!props.uid || !status.authenticated || status.must_enroll_passkey || status.user?.uid !== props.uid)
    throw new Error('成员会话已变更，请刷新页面')
}
function rotate(scope: Subscription) {
  if (scope === 'sub' && !isSubEnabled(data.value)) return
  const message = scope === 'sub'
    ? '仅轮换标准节点订阅链接（MRS 链接保持不变，刷新后自动同步新节点源）'
    : '仅轮换 MRS 聚合订阅链接（标准订阅链接保持不变）'
  if (!window.confirm(message)) return
  return run(async () => {
    if (revealed.value?.kind === scope || qrModal.value) invalidate()
    const expectedUID = props.uid
    await verifyMember()
    if (ended || props.uid !== expectedUID) return
    const links = await api<SubscriptionLinks>('portal/rotate-token', 'POST', { expected_uid: expectedUID, scope })
    if (ended || props.uid !== expectedUID) return
    if (revealed.value?.kind === scope || qrModal.value) invalidate()
    if (data.value) Object.assign(data.value, links)
    notify(scope === 'sub' ? '标准订阅链接已轮换' : 'MRS 订阅链接已轮换')
  })
}
function addKey() {
  run(async () => {
    await registerPasskey(device.value.trim(), 'user-auth')
    device.value = ''
    await load()
  }, '备用安全密钥已添加')
}
function removeKey(key: Passkey) {
  if (keys.value.length <= 1 || !confirm('移除安全密钥「' + key.name + '」？')) return
  run(async () => {
    await api('portal/passkeys/' + encodeURIComponent(key.id), 'DELETE')
    await load()
  }, '安全密钥已移除')
}
function usableLink(raw: string | undefined, scheme: string) {
  if (!raw) return false
  try { return new URL(raw).protocol === scheme }
  catch { return false }
}
function qrTargets(profile: MemberProfile) {
  const targets: QrTarget[] = []
  function add(id: string, label: string, raw: string | undefined, scheme = 'https:') {
    if (raw && usableLink(raw, scheme)) targets.push({ id, label, url: raw })
  }
  if (isSubEnabled(profile)) add('mihomo', formats.mihomo.label, profile.sub_url)
  if (profile.mrs_enabled) add('mrs', 'MRS 聚合', profile.mrs_url)
  if (isSubEnabled(profile)) {
    add('singbox', formats.singbox.label, profile.sub_singbox_url)
    add('shadowrocket', 'Shadowrocket 一键导入', profile.shadowrocket_import_url, 'sub:')
    add('base64', formats.base64.label, profile.sub_base64_url)
    add('uri', formats.uri.label, profile.sub_uri_url)
  }
  return targets
}
function copyQrTarget(url: string) {
  if (document.hidden || !qrModal.value?.targets.some(target => target.url === url)) return
  const current = guard()
  run(async () => {
    await copyText(url)
    if (current()) notify('订阅链接已复制')
  })
}
function subscriptionAction(kind: Subscription, action: 'reveal' | 'copy' | 'import' | 'qr') {
  if (action === 'reveal' && revealed.value?.kind === kind) return invalidate()
  run(async () => {
    invalidate()
    const current = guard()
    const profile = await api<MemberProfile>('portal/me?expected_uid=' + encodeURIComponent(props.uid))
    if (!current()) return
    if (profile.user.username !== account.value?.username || (profile.user.uid && profile.user.uid !== props.uid))
      throw new Error('成员账户已变更，请刷新页面')
    if (!profile.user.uid) await verifyMember()
    if (!current()) return
    if (kind === 'sub' && !isSubEnabled(profile)) {
      data.value = profile
      throw new Error('标准订阅已由管理员停用')
    }
    const entry = formats[format.value]
    const url = kind === 'sub' ? profile[entry.field] : profile.mrs_enabled && profile.mrs_url
    if (!url || !usableLink(url, 'https:')) throw new Error('订阅链接暂不可用')
    if (action === 'copy') {
      await copyText(url)
      if (current()) notify('订阅链接已复制')
    } else if (action === 'import') {
      const importUrl = kind === 'sub' ? profile[entry.importField] : profile.mrs_clash_import_url
      if (!importUrl || !usableLink(importUrl, kind === 'sub' ? entry.scheme : 'clash:'))
        throw new Error('导入链接暂不可用')
      window.location.assign(importUrl)
    } else if (action === 'qr') {
      qrModal.value = { targets: qrTargets(profile), initial: kind === 'mrs' ? 'mrs' : format.value }
      revealTimer = window.setTimeout(invalidate, 60_000)
    } else {
      revealed.value = { kind, url }
      revealTimer = window.setTimeout(() => { revealed.value = undefined }, 30_000)
    }
  })
}
</script>

<template>
  <main class="member-main">
    <LoadState :loading="loading && !data" :error="error" @retry="load">
      <template v-if="data && account">
        <header class="member-greeting">
          <h1>你好，{{ account.username }}</h1>
          <span class="pill" :class="account.tier">{{ tiers[account.tier] }}</span>
        </header>
        <section v-if="summary" class="glass service-banner" :class="summary.state" aria-label="服务状态">
          <component :is="summary.total_count ? states[summary.state].icon : Network" :size="32" aria-hidden="true" />
          <div>
            <h2>{{ summary.total_count ? states[summary.state].title : '暂无可用线路' }}</h2>
            <p v-if="!summary.total_count">当前等级尚未分配线路。</p>
            <p v-else-if="summary.state === 'operational'">全部 {{ summary.total_count }} 条可用线路运行正常 · 近 60 小时可用性 {{ summary.overall_uptime_60h.toFixed(2) }}%</p>
            <p v-else>当前 {{ summary.online_count }} / {{ summary.total_count }} 条线路在线</p>
          </div>
        </section>
        <div class="member-grid">
          <section class="traffic-card member-traffic">
            <MeshSurface />
            <header class="card-head">
              <div class="card-title">
                <Activity :size="19" />
                <h2>本期流量</h2>
              </div>
            </header>
            <p class="member-total">
              <small>总计已用</small><strong>{{ size(used) }}</strong>
            </p>
            <UsageBar :value="percent(used, account.traffic_limit_bytes)" />
            <p class="quota-left">
              剩余额度
              {{
                account.traffic_limit_bytes > 0
                  ? size(Math.max(0, account.traffic_limit_bytes - used))
                  : '不限量'
              }}
            </p>
            <div class="member-directions">
              <span><ArrowUpRight :size="15" />上传 {{ size(account.upload_bytes) }}</span>
              <span><ArrowDownLeft :size="15" />下载 {{ size(account.download_bytes) }}</span>
            </div>
            <footer>
              每月 {{ account.reset_day }} 日重置 <span>·</span>
              {{ account.expire_at ? date(account.expire_at) + ' 到期' : '永不过期' }}
            </footer>
          </section>
          <section class="glass panel member-subscription">
            <header class="card-head">
              <div class="card-title">
                <Link2 :size="19" />
                <h2>我的订阅</h2>
              </div>
            </header>
            <article v-for="sub in subscriptions" :key="sub.id" class="subscription-type">
              <header>
                <h3>{{ sub.title }}</h3>
                <span v-if="sub.disabled" class="pill amber">已停用</span>
              </header>
              <p v-if="sub.disabled" class="sub-disabled-notice" role="status">
                <CircleAlert :size="16" aria-hidden="true" />
                <span>标准订阅已由管理员停用，如需恢复请联系管理员。</span>
              </p>
              <template v-else>
                <div v-if="sub.id === 'sub'" class="time-switch format-select" role="group" aria-label="标准订阅格式">
                  <button v-for="(entry, key) in formats" :key="key" type="button" :aria-pressed="format === key"
                    :disabled="busy || loading" @click="invalidate(); format = key">{{ entry.label }}</button>
                </div>
                <div class="subscription-field">
                  <span class="mono">{{ revealed?.kind === sub.id ? revealed.url : '•••• •••• •••• ••••' }}</span>
                  <button class="icon" :disabled="busy || loading" :aria-label="(revealed?.kind === sub.id ? '隐藏' : '显示') + sub.title + '链接'"
                    :aria-pressed="revealed?.kind === sub.id" @click="subscriptionAction(sub.id, 'reveal')">
                    <component :is="revealed?.kind === sub.id ? EyeOff : Eye" />
                  </button>
                </div>
                <div class="subscription-actions">
                  <button class="btn" :disabled="busy || loading" @click="subscriptionAction(sub.id, 'copy')">
                    <Copy :size="15" />{{ sub.copyLabel }}
                  </button>
                  <button class="btn" :disabled="busy || loading" @click="subscriptionAction(sub.id, 'import')">
                    <Download :size="15" />{{ sub.importLabel }}
                  </button>
                  <button class="btn" :disabled="busy || loading" @click="subscriptionAction(sub.id, 'qr')">
                    <QrCode :size="15" />二维码
                  </button>
                </div>
                <button class="link rotate-link" :disabled="busy || loading" @click="rotate(sub.id)">
                  <RotateCw :size="14" />{{ sub.rotateLabel }}
                </button>
              </template>
            </article>
          </section>
          <section class="glass panel member-reliability">
            <header class="card-head reliability-head">
              <div class="card-title"><Network :size="19" /><h2>服务可靠性与节点状态</h2></div>
              <span v-if="summary" class="pill" :class="summary.state === 'operational' ? 'mint' : summary.state === 'degraded' ? 'amber' : 'red'">
                {{ summary.online_count }} / {{ summary.total_count }} 在线
              </span>
              <div class="time-switch" role="group" aria-label="可用性统计区间">
                <button :aria-pressed="granularity === 'hour'" @click="granularity = 'hour'">近 60 小时</button>
                <button :aria-pressed="granularity === 'day'" @click="granularity = 'day'">近 30 天</button>
              </div>
            </header>
            <p v-if="!data.endpoints.length" class="muted">当前等级暂无可用线路。</p>
            <ul class="member-lines">
              <li v-for="(line, i) in data.endpoints" :key="line.name + ':' + i">
                <div class="reliability-line">
                  <span :class="line.online ? 'online-icon' : 'offline-icon'" :aria-label="line.online ? '在线' : '离线'" role="img">
                    <component :is="line.online ? CheckCircle2 : CircleX" :size="16" aria-hidden="true" />
                  </span>
                  <span class="flag" :title="line.region">{{ flag(line.region, '') }}</span>
                  <b>{{ line.name.replace(/^\p{Regional_Indicator}{2}\s*/u, '') }}</b>
                  <span class="pill" :class="line.protocol === 'vless' ? 'violet' : 'blue'">
                    {{ line.protocol === 'vless' ? 'VLESS' : line.protocol === 'hysteria2' ? 'HY2' : 'AnyTLS' }}
                  </span>
                  <span class="pill neutral">{{ line.rate_multiplier }}×</span>
                  <small>{{ availability(line) }}</small>
                </div>
                <StatusUptimeBar :bars="(granularity === 'hour' ? line.bars_60h : line.bars_30d) || []" :granularity="granularity" />
              </li>
            </ul>
            <footer class="uptime-legend" aria-label="可用性图例">
              <span v-for="[status, label] in legend" :key="status"><i :class="status" />{{ label }}</span>
            </footer>
          </section>
          <section class="glass panel">
            <header class="card-head">
              <div class="card-title">
                <Fingerprint :size="19" />
                <h2>我的 Passkey / FIDO2 安全密钥</h2>
              </div>
            </header>
            <div v-for="key in keys" :key="key.id" class="device-row member-device">
              <span class="tile violet"><KeyRound :size="17" /></span>
              <div>
                <b>{{ key.name }}</b
                ><small>创建于 {{ date(key.created_at) }}</small
                ><small
                  >上次使用
                  {{ key.last_used_at ? date(key.last_used_at, true) : '尚未使用' }}</small
                >
              </div>
              <span :title="keys.length <= 1 ? '必须保留至少一把安全密钥' : undefined">
                <button
                  class="btn mini danger-text"
                  :disabled="keys.length <= 1 || busy || loading"
                  @click="removeKey(key)"
                >
                  移除
                </button>
              </span>
            </div>
            <p v-if="keys.length === 1" class="fine key-hint">添加备用密钥后，即可移除现有密钥。</p>
            <form class="member-key-form" @submit.prevent="addKey">
              <label
                >设备名称<input
                  v-model.trim="device"
                  required
                  maxlength="80"
                  autocomplete="off"
                  placeholder="例如 YubiKey"
              /></label>
              <button class="btn" :disabled="!device || busy || loading">
                <Fingerprint :size="16" />添加备用 Passkey / FIDO2
              </button>
            </form>
          </section>
        </div>
      </template>
    </LoadState>
    <QrCodeModal v-if="qrModal" :targets="qrModal.targets" :initial="qrModal.initial" @copy="copyQrTarget" @close="invalidate" />
  </main>
</template>

<style scoped>
.format-select { width: fit-content; max-width: 100%; flex-wrap: wrap; margin: 0 0 10px; }
.sub-disabled-notice {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 11px 14px;
  border-radius: 12px;
  background: var(--amber-bg);
  color: var(--amber);
  font-size: 13px;
  line-height: 1.5;
}
</style>
