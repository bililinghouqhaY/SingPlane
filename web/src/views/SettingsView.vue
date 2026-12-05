<script setup lang="ts">
import { computed, ref, onMounted } from 'vue'
import {
  Send,
  Fingerprint,
  Trash2,
  KeyRound,
  SlidersHorizontal,
  Layers,
  Save,
  FileCode2,
  Cpu,
  ShieldAlert,
  ShieldCheck,
  Radar,
} from 'lucide-vue-next'
import { api, errorText, upgradeAllNodes, useAction, useResource } from '../lib/api'
import { registerPasskey } from '../lib/passkeys'
import { isHttpsProviderUrl, templateProviderError } from '../lib/mrs'
import { useSecretLifetime } from '../lib/secrets'
import { date } from '../lib/display'
import type { Settings, Passkey } from '../types'
import PageHead from '../components/PageHead.vue'
import LoadState from '../components/LoadState.vue'
const defaults: Settings = {
  tg_bot_token: '',
  tg_chat_id: '',
  tg_enabled: 'false',
  sub_base_url: 'https://sub.example.com',
  panel_base_url: 'https://panel.example.com',
  panel_domain: '',
  sub_domain: '',
  panel_proxy_group: 'SingPlane 面板专线',
  panel_node_filter: '(?i)panel|control|edge-1',
  panel_group_hidden: 'true',
  sub_enable_ipv6: 'false',
  sub_enable_fakeip: 'false',
  sub_audit_enabled: 'true',
  sub_leak_window_minutes: '60',
  sub_leak_ip_threshold: '5',
  sub_leak_req_threshold: '30',
  sec_block_private_egress: 'true',
  sec_block_smtp_egress: 'true',
  sec_block_bt_egress: 'true',
  sec_track_active_ips: 'true',
  active_ip_window_minutes: '10',
  active_ip_limit: '4',
  token_bruteforce_window_minutes: '10',
  token_bruteforce_threshold: '25',
  auto_ban_minutes: '30',
  hourly_traffic_spike_gb: '30',
  probe_enabled: 'true',
  probe_interval_minutes: '360',
  probe_timeout_secs: '6',
  clash_template_yaml: '',
}
const form = ref<Settings>({ ...defaults }),
  initial = ref<Settings>({ ...defaults }),
  loading = ref(true),
  error = ref(''),
  device = ref(''),
  tokenHint = ref(false)
const { busy, run } = useAction(),
  passkeyAction = useAction()
const templateVisible = ref(false)
useSecretLifetime(() => {
  templateVisible.value = false
  form.value.tg_bot_token = ''
})
const ota = ref({
  singbox_target_version: '',
  singbox_release_base: '',
  singbox_sha256_amd64: '',
  singbox_sha256_arm64: '',
})
async function load(loadOta = true) {
  loading.value = true
  error.value = ''
  try {
    const values = await api<Settings>('admin/settings')
    if (loadOta) {
      ota.value = {
        singbox_target_version: values.singbox_target_version || '',
        singbox_release_base: values.singbox_release_base ?? 'https://sub.example.com/downloads',
        singbox_sha256_amd64: values.singbox_sha256_amd64 || '',
        singbox_sha256_arm64: values.singbox_sha256_arm64 || '',
      }
    }
    const next = Object.fromEntries(Object.keys(defaults).map((k) => [k, values[k] ?? defaults[k]]))
    tokenHint.value = String(values.tg_bot_token_configured) === 'true' || !!next.tg_bot_token
    next.tg_bot_token = ''
    form.value = next
    initial.value = { ...next }
  } catch (e) {
    error.value = errorText(e)
  } finally {
    loading.value = false
  }
}
onMounted(load)
const {
  data: devices,
  loading: keysLoading,
  error: keysError,
  load: loadKeys,
} = useResource(async () => {
  const result = await api<Passkey[] | { items: Passkey[] }>('admin/passkeys')
  return Array.isArray(result) ? result : result.items || []
}, [])
const changes = computed(() =>
  Object.fromEntries(Object.entries(form.value).filter(([k, v]) =>
    initial.value[k] !== v && (k !== 'tg_bot_token' || !!v.trim()))),
)
const auditFields = [
  { key: 'sub_leak_window_minutes', label: '检测窗口（分钟）', min: 5, max: 1440 },
  { key: 'sub_leak_ip_threshold', label: '独立网段阈值', min: 2, max: 100 },
  { key: 'sub_leak_req_threshold', label: '拉取次数阈值', min: 5, max: 1000 },
]
const probePresets = [
  { label: '30 分钟', value: '30' },
  { label: '1 小时', value: '60' },
  { label: '6 小时', value: '360' },
  { label: '12 小时', value: '720' },
  { label: '24 小时', value: '1440' },
]
const defenseSwitches = [
  { key: 'sec_block_private_egress', label: '阻断代理访问内网与云元数据', hint: '防止 SSRF 与机房内网扫描，自动放行 DE2 隐身面板。' },
  { key: 'sec_block_smtp_egress', label: '阻断 SMTP 邮件端口出站', hint: '拦截 25、465、587 和 2525 端口，减少垃圾邮件滥用导致的节点封禁。' },
  { key: 'sec_block_bt_egress', label: '阻断 BitTorrent / P2P 协议出站', hint: '降低节点收到 DMCA 版权投诉的风险。' },
  { key: 'sec_track_active_ips', label: '观测节点活跃源 IP 与并发设备', hint: '按活跃网段识别可能直接共享 UUID 或密码的成员。' },
]
const defenseFields = [
  { key: 'active_ip_window_minutes', label: '并发设备检测窗口（分钟）', min: 1, max: 120 },
  { key: 'active_ip_limit', label: '单用户活跃网段上限', min: 2, max: 50 },
  { key: 'token_bruteforce_window_minutes', label: 'Token 穷举检测窗口（分钟）', min: 1, max: 120 },
  { key: 'token_bruteforce_threshold', label: '穷举触发自动封禁阈值（次）', min: 3, max: 200 },
  { key: 'auto_ban_minutes', label: '自动封禁基础时长（分钟）', min: 5, max: 1440, hint: '重复触发时自动延长' },
  { key: 'hourly_traffic_spike_gb', label: '单用户小时流量突增告警（GB）', min: 0, max: 10000, hint: '设为 0 关闭告警' },
]
const templateError = computed(() => 'clash_template_yaml' in changes.value
  ? templateProviderError(form.value.clash_template_yaml) : '')
const releaseError = computed(() => !!ota.value.singbox_release_base && !isHttpsProviderUrl(ota.value.singbox_release_base))
const intSettingKeys = new Set([
  ...defenseFields.map(field => field.key),
  'sub_leak_window_minutes',
  'sub_leak_ip_threshold',
  'sub_leak_req_threshold',
  'probe_interval_minutes',
  'probe_timeout_secs',
])
function save() {
  if (templateError.value) return
  run(async () => {
    const payload = Object.fromEntries(
      Object.entries(changes.value).map(([k, v]) => {
        if (intSettingKeys.has(k) && v !== '' && Number.isFinite(Number(v))) {
          return [k, String(Math.trunc(Number(v)))]
        }
        return [k, v]
      }),
    )
    await api('admin/settings', 'PUT', payload)
    await load(false)
  }, '系统设置已保存')
}
function pushUpgrade() {
  if (releaseError.value) return
  const payload = {
    version: ota.value.singbox_target_version.trim(),
    release_base: ota.value.singbox_release_base.trim(),
    sha256_amd64: ota.value.singbox_sha256_amd64.trim(),
    sha256_arm64: ota.value.singbox_sha256_arm64.trim(),
  }
  if (confirm(`将全网节点升级至 sing-box ${payload.version}？各节点将验证 SHA-256 并运行 sing-box check，通过后才会替换核心程序。`))
    run(async () => {
      await upgradeAllNodes(payload)
    }, '全网 OTA 升级已推送')
}
function testTelegram() {
  run(async () => {
    const res = await api<{ ok: boolean; error: string }>('admin/settings/test-telegram', 'POST')
    if (!res.ok) throw new Error(res.error || 'Telegram 测试失败')
  }, '测试消息已发送')
}
function register() {
  passkeyAction.run(async () => {
    await registerPasskey(device.value.trim())
    device.value = ''
    await loadKeys()
  }, '通行密钥已注册')
}
function remove(k: Passkey) {
  if (devices.value.length <= 1) return
  if (confirm('移除设备「' + k.name + '」的通行密钥？'))
    passkeyAction.run(async () => {
      await api('admin/passkeys/' + encodeURIComponent(k.id), 'DELETE')
      await loadKeys()
    }, '通行密钥已移除')
}
</script>
<template>
  <PageHead title="系统设置" description="配置通知、订阅生成规则与管理员通行密钥。" />
  <section class="glass panel settings-panel">
    <header class="card-head">
      <div class="card-title">
        <Fingerprint :size="19" />
        <h2>通行密钥</h2>
      </div>
      <span class="count">{{ devices.length }}</span>
    </header>
    <LoadState :loading="keysLoading" :error="keysError" @retry="loadKeys"
      ><div v-if="!devices.length" class="help-box">
        尚未绑定设备。输入设备名称并注册通行密钥，即可使用设备解锁登录。
      </div>
      <div v-for="k in devices" :key="k.id" class="device-row">
        <span class="tile violet"><KeyRound :size="17" /></span>
        <div>
          <b>{{ k.name }}</b
          ><small
            >创建于 {{ date(k.created_at) }} · 上次使用 {{ date(k.last_used_at, true) }}</small
          >
        </div>
        <button
          class="icon danger-text"
          :disabled="passkeyAction.busy.value || devices.length <= 1"
          :title="devices.length <= 1 ? '必须保留至少一把管理员通行密钥' : '移除设备'"
          aria-label="移除设备"
          @click="remove(k)"
        >
          <Trash2 />
        </button>
      </div>
      <form class="device-form" @submit.prevent="register">
        <label
          >设备名称<input
            v-model="device"
            placeholder="例如：我的 MacBook"
            required
            autocomplete="off" /></label
        ><button class="btn" :disabled="passkeyAction.busy.value || !device.trim()">
          <Fingerprint :size="16" />注册通行密钥
        </button>
      </form></LoadState
    >
  </section>
  <LoadState :loading="loading" :error="error" @retry="load()">
    <form class="glass panel settings-panel" @submit.prevent="pushUpgrade">
      <header class="card-head">
        <div class="card-title"><Cpu :size="19" /><h2>sing-box 核心版本 OTA 管理</h2></div>
      </header>
      <div class="form-grid">
        <label>目标版本号<input v-model.trim="ota.singbox_target_version" placeholder="1.14.3" required /></label>
        <label>下载源地址（HTTPS）<input v-model.trim="ota.singbox_release_base" type="url" :aria-invalid="releaseError" placeholder="https://sub.example.com/downloads" /></label>
        <small v-if="releaseError" class="danger-text" role="alert">下载源必须使用完整的 HTTPS 地址。</small>
        <label>linux/amd64 SHA-256<input v-model.trim="ota.singbox_sha256_amd64" class="mono"
          pattern="[a-fA-F0-9]{64}" required spellcheck="false" title="64 位十六进制 SHA-256" /></label>
        <label>linux/arm64 SHA-256<input v-model.trim="ota.singbox_sha256_arm64" class="mono"
          pattern="[a-fA-F0-9]{64}" required spellcheck="false" title="64 位十六进制 SHA-256" /></label>
      </div>
      <footer class="form-actions">
        <button class="btn primary" :disabled="busy || releaseError"><Send :size="16" />保存并推送全网 OTA 升级</button>
      </footer>
    </form>
    <form @submit.prevent="save">
      <section class="glass panel settings-panel">
        <header class="card-head">
          <div class="card-title"><ShieldCheck :size="19" /><h2>节点出站防护与主动风控</h2></div>
        </header>
        <div class="form-grid defense-switches">
          <label v-for="option in defenseSwitches" :key="option.key" class="check-row">
            <input v-model="form[option.key]" type="checkbox" true-value="true" false-value="false" />
            <span>{{ option.label }}<small>{{ option.hint }}</small></span>
          </label>
        </div>
        <div class="form-grid">
          <label v-for="field in defenseFields" :key="field.key">{{ field.label }}
            <input type="number" required step="1" :min="field.min" :max="field.max" :value="form[field.key]"
              @input="form[field.key] = ($event.target as HTMLInputElement).value" />
            <small>{{ field.min }}–{{ field.max }}<template v-if="field.hint"> · {{ field.hint }}</template></small>
          </label>
        </div>
      </section>
      <section class="glass panel settings-panel">
        <header class="card-head"><div class="card-title"><Radar :size="19" /><h2>AI 与流媒体解锁巡检</h2></div></header>
        <label class="check-row"><input type="checkbox" v-model="form.probe_enabled" true-value="true" false-value="false" />启用全网定时出站解锁巡检</label>
        <p class="muted">保存后随下次节点心跳（60 秒内）动态下发至全部节点生效，默认每 6 小时（360 分钟）巡检一次。</p>
        <div class="form-grid">
          <label>巡检间隔（分钟）
            <input type="number" required step="1" min="5" max="1440" :value="form.probe_interval_minutes"
              @input="form.probe_interval_minutes = ($event.target as HTMLInputElement).value" />
            <small>5–1440 分钟（最长 24 小时）</small>
          </label>
          <label>单目标超时（秒）
            <input type="number" required step="1" min="2" max="15" :value="form.probe_timeout_secs"
              @input="form.probe_timeout_secs = ($event.target as HTMLInputElement).value" />
            <small>2–15 秒</small>
          </label>
        </div>
        <div class="checks" style="margin-top: 8px; gap: 8px; flex-wrap: wrap;">
          <button
            v-for="p in probePresets"
            :key="p.value"
            type="button"
            class="btn mini"
            :class="{ primary: form.probe_interval_minutes === p.value }"
            @click="form.probe_interval_minutes = p.value"
          >{{ p.label }}</button>
        </div>
      </section>
      <section class="glass panel settings-panel">
        <header class="card-head"><div class="card-title"><ShieldAlert :size="19" /><h2>订阅审计与防泄露</h2></div></header>
        <label class="check-row"><input type="checkbox" v-model="form.sub_audit_enabled" true-value="true" false-value="false" />记录订阅访问并检测异常</label>
        <p class="muted">同一成员在检测窗口内达到任一阈值时，系统会标记此次拉取。访问记录保留 30 天。</p>
        <div class="form-grid">
          <label v-for="field in auditFields" :key="field.key">{{ field.label }}
            <input type="number" required step="1" :min="field.min" :max="field.max" :value="form[field.key]"
              @input="form[field.key] = ($event.target as HTMLInputElement).value" />
            <small>{{ field.min }}–{{ field.max }}</small>
          </label>
        </div>
      </section>
      <section class="glass panel settings-panel">
        <header class="card-head">
          <div class="card-title"><Layers :size="19" /><h2>隐身面板与订阅域名</h2></div>
        </header>
        <div class="form-grid">
          <label>隐身面板域名<input v-model.trim="form.panel_domain" placeholder="dash.example.com" /></label>
          <label>订阅域名<input v-model.trim="form.sub_domain" placeholder="sub.example.com" /></label>
          <label>面板专线分组名<input v-model.trim="form.panel_proxy_group" placeholder="SingPlane 面板专线" /></label>
          <label>面板专线节点正则<input v-model="form.panel_node_filter" class="mono" spellcheck="false" placeholder="(?i)panel|control|edge-1" /></label>
        </div>
        <label class="check-row" style="margin-top: 8px;">
          <input type="checkbox" v-model="form.panel_group_hidden" true-value="true" false-value="false" />
          在客户端面板隐藏面板专线策略组（<code>hidden: true</code>，关闭后将在客户端可见）
        </label>
        <p>标准节点订阅 <code>https://{{ form.sub_domain || '{sub_domain}' }}/sub/{token}</code><br>
          MRS 聚合订阅 <code>https://{{ form.sub_domain || '{sub_domain}' }}/mrs/{token}</code></p>
        <a class="link" href="#mrs">管理 MRS 配置</a>
      </section>
      <section class="glass panel settings-panel">
        <header class="card-head">
          <div class="card-title">
            <Send :size="19" />
            <h2>Telegram 通知</h2>
            <span v-if="tokenHint" class="pill mint">Bot Token 已配置</span>
          </div>
        </header>
        <div class="form-grid">
          <label
            >Bot Token<input
              type="password"
              v-model="form.tg_bot_token"
              :placeholder="tokenHint ? '已配置，输入新令牌可替换' : '输入 Bot Token'"
              autocomplete="new-password" /></label
          ><label>Chat ID<input v-model="form.tg_chat_id" /></label>
        </div>
        <div class="setting-line">
          <label class="check-row"
            ><input
              type="checkbox"
              v-model="form.tg_enabled"
              true-value="true"
              false-value="false"
            />启用 Telegram 通知</label
          ><button
            type="button"
            class="btn mini"
            :disabled="
              busy || ['tg_bot_token', 'tg_chat_id', 'tg_enabled'].some((k) => k in changes)
            "
            title="使用已保存的配置发送"
            @click="testTelegram"
          >
            <Send :size="14" />发送测试消息
          </button>
        </div>
      </section>
      <section class="glass panel settings-panel">
        <header class="card-head">
          <div class="card-title">
            <SlidersHorizontal :size="19" />
            <h2>订阅设置</h2>
          </div>
        </header>
        <div class="form-grid">
          <label>订阅基础地址<input type="url" v-model="form.sub_base_url" required /></label
          ><label>控台基础地址<input type="url" v-model="form.panel_base_url" required /></label>
        </div>
        <div class="checks">
          <label
            ><input
              type="checkbox"
              v-model="form.sub_enable_ipv6"
              true-value="true"
              false-value="false"
            />启用 IPv6</label
          ><label
            ><input
              type="checkbox"
              v-model="form.sub_enable_fakeip"
              true-value="true"
              false-value="false"
            />启用 Fake-IP</label
          >
        </div>
      </section>
      <section class="glass panel settings-panel">
        <header class="card-head">
          <div class="card-title">
            <FileCode2 :size="19" />
            <h2>订阅模板与兼容性</h2>
          </div>
        </header>
        <button type="button" class="btn mini" :aria-expanded="templateVisible" @click="templateVisible = !templateVisible">
          {{ templateVisible ? '隐藏模板' : '显示和编辑模板' }}
        </button>
        <p class="muted">{{ templateVisible ? '原始模板可能包含私有订阅地址和凭证。' : '原始模板已隐藏。' }}</p>
        <label v-if="templateVisible"
          >Clash / Mihomo 模板（YAML）<textarea
            v-model="form.clash_template_yaml"
            class="mono"
            rows="9"
            spellcheck="false"
          />
        </label>
        <p v-if="templateError" class="danger-text" role="alert">{{ templateError }}</p>
      </section>
      <div class="save-settings">
        <button class="btn primary" :disabled="busy || !!templateError || !Object.keys(changes).length">
          <Save :size="16" />{{ busy ? '保存中…' : '保存设置' }}
        </button>
      </div>
    </form></LoadState
  >
</template>

<style scoped>
.defense-switches { margin-bottom: 16px; padding-bottom: 16px; border-bottom: 1px solid var(--line); }
.defense-switches label { align-items: flex-start; }
.defense-switches input { flex: 0 0 auto; margin-top: 3px; }
.defense-switches small { display: block; margin-top: 4px; color: var(--muted); font-weight: normal; }
</style>
