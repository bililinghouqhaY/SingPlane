<script setup lang="ts">
import { computed, reactive, ref, shallowRef, watch } from 'vue'
import { ArrowLeft, ArrowRight, Check, CheckCircle2, Copy, KeyRound, LoaderCircle, Network, Server } from 'lucide-vue-next'
import type { Endpoint, EndpointFields, PhysicalNode } from '../types'
import { api, copyText, generateHy2Cert, generateReality, useAction } from '../lib/api'
import { useSecretLifetime } from '../lib/secrets'
import {
  buildEndpointPortChecklist, DEFAULT_VLESS_SNI, effectiveRelayListenPort, endpointDefaults,
  endpointSaveBody, hostPort, inferNodeHost, nodeListenerPorts, protocolLabel, recommendedAnyTLSPadding,
  relayTransport, suggestEndpointMeta, suggestFreePort, tierFields, type PortChecklistEndpoint,
} from '../lib/endpoints'
import Modal from './Modal.vue'

const props = defineProps<{
  nodes: PhysicalNode[]
  endpoints: Endpoint[]
  initialRelayNodeId?: number | null
  initialPhysicalNodeId?: number | null
}>()
type Checklist = ReturnType<typeof buildEndpointPortChecklist>
const emit = defineEmits<{ close: []; saved: [checklist: Checklist] }>()
const steps = ['选路线与节点', '选协议', '端口与权限', '激活与放行']
const protocols = [
  { id: 'vless', title: 'VLESS Reality', subtitle: '推荐 · 免证书', badge: 'SNI 默认 ' + DEFAULT_VLESS_SNI + ' · 密钥自动生成' },
  { id: 'hysteria2', title: 'Hysteria 2', subtitle: 'UDP 高速', badge: '自动签发证书 · 支持原生 UDP 自动中转' },
  { id: 'anytls', title: 'AnyTLS', subtitle: '抗识别', badge: '自动签发证书与推荐填充策略' },
] as const
const { busy, run } = useAction()
const step = ref(1)
const heading = ref<HTMLElement>()
const saved = ref<Checklist | null>(null)
watch([step, saved], () => heading.value?.focus(), { flush: 'post' })

const form = reactive(endpointDefaults())
form.physical_node_id = props.initialPhysicalNodeId ?? props.nodes[0]?.id ?? 0
const physical = computed(() => props.nodes.find(n => n.id === form.physical_node_id))
const isRelay = ref(false)
const relay = computed(() => props.nodes.find(n => n.id === form.relay_node_id) ?? null)
const landingId = computed({
  get: () => form.physical_node_id,
  set: (id: number) => {
    if (id === form.relay_node_id) form.relay_node_id = form.physical_node_id
    form.physical_node_id = id
  },
})
const managed = ref(true)
const directNat = ref(false)
const relayNat = ref(false)
const landingNat = ref(false)
function selectMode(useRelay: boolean) {
  isRelay.value = useRelay
  const candidates = props.nodes.filter(n => n.id !== form.physical_node_id)
  const preferred = candidates.find(n => n.id === props.initialRelayNodeId) ?? candidates[0]
  form.relay_node_id = useRelay ? preferred?.id ?? null : null
}
selectMode(props.initialRelayNodeId != null && props.initialRelayNodeId !== form.physical_node_id)
const preselected = computed(() => physical.value && physical.value.id === props.initialPhysicalNodeId &&
  form.relay_node_id === (props.initialRelayNodeId ?? null))
const validRoute = computed(() => !!physical.value && (!isRelay.value ||
  (!!relay.value && relay.value.id !== physical.value.id)))
const meta = computed(() => physical.value
  ? suggestEndpointMeta(physical.value, relay.value, form.protocol, props.endpoints)
  : { name: '', inbound_tag: '', tag_suffix: '' })

// An explicit edit takes precedence over suggestions as the user revisits earlier steps.
function editable<T extends string | number>(suggestion: () => T) {
  const override = shallowRef<T>()
  return computed({ get: () => override.value ?? suggestion(), set: (value: T) => { override.value = value } })
}
const name = editable(() => meta.value.name)
const clientHost = editable(() => {
  const entry = isRelay.value ? relay.value : physical.value
  return entry ? inferNodeHost(entry, props.endpoints) : ''
})
const targetHost = editable(() => physical.value ? inferNodeHost(physical.value, props.endpoints) : '')
const listenPort = editable(() => suggestFreePort(form.physical_node_id, form.protocol, props.endpoints, 8443))
const suggestedRelayPort = computed(() => suggestFreePort(form.relay_node_id ?? 0, form.protocol, props.endpoints, 8447))
const clientPort = editable(() => isRelay.value ? suggestedRelayPort.value : listenPort.value)
const relayListenPort = editable(() => suggestedRelayPort.value)
const targetPort = editable(() => listenPort.value)
const vlessSni = ref(DEFAULT_VLESS_SNI)
const certSni = ref('example.com')
const sni = computed({
  get: () => form.protocol === 'vless' ? vlessSni.value : certSni.value,
  set: (value: string) => {
    if (form.protocol === 'vless') vlessSni.value = value
    else certSni.value = value
  },
})
const keys = shallowRef<Awaited<ReturnType<typeof generateReality>>>()
const cert = shallowRef<Awaited<ReturnType<typeof generateHy2Cert>>>()
const secretLifetime = useSecretLifetime(() => {
  keys.value = undefined
  cert.value = undefined
  form.hy2_obfs_password = ''
})
const draft = computed(() => endpointSaveBody({
  ...form, ...meta.value, name: name.value.trim(), client_host: clientHost.value.trim(),
  listen_port: listenPort.value, client_port: isRelay.value || directNat.value ? clientPort.value : listenPort.value,
  relay_managed: isRelay.value && managed.value,
  relay_listen_port: isRelay.value && relayNat.value ? relayListenPort.value : 0,
  relay_target_host: isRelay.value ? targetHost.value.trim() : '',
  relay_target_port: isRelay.value && landingNat.value ? targetPort.value : 0,
  tls_sni: sni.value.trim() || (form.protocol === 'vless' ? DEFAULT_VLESS_SNI : 'example.com'),
  reality_handshake_server: form.reality_handshake_server.trim() || DEFAULT_VLESS_SNI,
  tls_alpn: form.protocol === 'hysteria2' ? 'h3' : '',
  anytls_padding_scheme: form.protocol === 'anytls' ? JSON.stringify(recommendedAnyTLSPadding) : '',
  hy2_obfs_password: form.hy2_obfs ? form.hy2_obfs_password : '',
}))
const preview = computed(() => saved.value ?? buildEndpointPortChecklist(draft.value, props.nodes))
const chain = computed(() => {
  const d = draft.value
  const hops = ['客户端', hostPort(d.client_host, d.client_port)]
  if (relay.value) hops.push(
    '中转机 ' + hostPort(relay.value.code.toUpperCase(), effectiveRelayListenPort(d)),
    hostPort(d.relay_target_host, d.relay_target_port || d.listen_port),
  )
  hops.push('落地机 ' + hostPort(physical.value?.code.toUpperCase() || '', d.listen_port))
  return hops
})
const credentialStatus = computed(() => {
  if (form.protocol === 'vless') return keys.value ? 'Reality 密钥已生成' : '创建时自动生成 Reality 密钥'
  return cert.value?.sni === draft.value.tls_sni ? 'TLS 证书已签发' : '创建时自动签发 TLS 证书'
})
const configError = computed(() => {
  if (!validRoute.value) return '请选择有效且不同的落地节点与中转节点。'
  const d = draft.value
  if (!d.client_host || (isRelay.value && !d.relay_target_host)) return '请填写可连接的线路地址。'
  if (!d.name) return '请填写线路名称。'
  if (props.endpoints.some(e => e.name === d.name)) return '线路名称已被使用，请更换名称。'
  const transport = relayTransport(d.protocol)
  const listeners = [[d.physical_node_id, d.listen_port]]
  if (d.relay_node_id != null) listeners.push([d.relay_node_id, effectiveRelayListenPort(d)])
  for (const [id, port] of listeners) {
    if (nodeListenerPorts(id, d.protocol, props.endpoints).has(port))
      return '节点监听端口 ' + port + '/' + transport + ' 已被占用，请更换端口。'
  }
  return ''
})
function activate() {
  if (saved.value) return
  return run(async () => {
    if (configError.value) throw new Error(configError.value)
    const current = secretLifetime.guard()
    const body = { ...draft.value }
    if (body.protocol === 'vless') {
      const generated = keys.value ?? await generateReality()
      if (!current()) return
      keys.value = generated
      body.reality_public_key = generated.public_key
      body.reality_private_key = generated.private_key
      body.reality_short_id = generated.short_id
    } else {
      const generated = cert.value?.sni === body.tls_sni ? cert.value : await generateHy2Cert(body.tls_sni)
      if (!current()) return
      cert.value = generated
      body.tls_sni = generated.sni
      body.tls_cert_pem = generated.tls_cert_pem
      body.tls_key_pem = generated.tls_key_pem
    }
    const result = await api<PortChecklistEndpoint>('admin/endpoints', 'POST', body)
    if (!current()) return
    saved.value = buildEndpointPortChecklist(result, props.nodes)
    keys.value = undefined
    cert.value = undefined
    form.hy2_obfs_password = ''
    emit('saved', saved.value)
  })
}
function advance() {
  if (busy.value || saved.value || !validRoute.value) return
  if (step.value === 3 && configError.value) return
  if (step.value === 4) return activate()
  step.value++
}
</script>

<template>
  <Modal title="线路配置向导" wide :busy="busy" @close="emit('close')">
    <div v-if="saved" class="wizard-page">
      <h3 ref="heading" tabindex="-1" class="success">✅ 线路创建成功 · 请按以下清单放行端口</h3>
      <p>{{ saved.name }} · {{ protocolLabel(form.protocol) }}</p>
    </div>
    <ol v-else class="steps" aria-label="配置进度">
      <li v-for="(label, i) in steps" :key="label" :aria-current="step === i + 1 ? 'step' : undefined"
        :class="{ reached: step >= i + 1 }">
        <span><Check v-if="step > i + 1" :size="14" /><template v-else>{{ i + 1 }}</template></span>{{ label }}
      </li>
    </ol>
    <form @submit.prevent="advance">
      <h3 v-if="!saved" ref="heading" class="step-title" tabindex="-1">{{ steps[step - 1] }}</h3>
      <section v-if="step === 1 && !saved" class="wizard-page">
        <p v-if="preselected" class="hint">已按拓扑连线自动预选：客户端 → {{ relay ? relay.code.toUpperCase() + ' → ' : '' }}{{ physical?.code.toUpperCase() }}</p>
        <div class="choices modes">
          <button type="button" class="choice" :aria-pressed="!isRelay" @click="selectMode(false)">
            <Server :size="20" /><strong>直连线路</strong>
            <span>客户端 → 落地节点</span><small>适合本身线路优秀的节点</small>
          </button>
          <button type="button" class="choice" :aria-pressed="isRelay" :disabled="nodes.length < 2" @click="!isRelay && selectMode(true)">
            <Network :size="20" /><strong>中转加速线路（推荐 NAT / 绕路机）</strong>
            <span>客户端 → 中转节点（自动转发）→ 落地节点</span><small>默认开启 sing-box 原生自动转发，无需安装 Realm！</small>
          </button>
        </div>
        <div class="form-grid">
          <label>落地节点<select v-model="landingId" required>
            <option v-for="n in nodes" :key="n.id" :value="n.id">{{ n.code.toUpperCase() }} · {{ n.name }}</option>
          </select></label>
          <label v-if="isRelay">中转节点<select v-model="form.relay_node_id" required>
            <option v-for="n in nodes" :key="n.id" :value="n.id" :disabled="n.id === form.physical_node_id">{{ n.code.toUpperCase() }} · {{ n.name }}</option>
          </select></label>
        </div>
        <p v-if="!nodes.length" class="fine">请先添加一台物理节点。</p>
        <p v-else-if="nodes.length === 1" class="fine">添加第二台节点后即可使用中转加速线路。</p>
      </section>

      <section v-if="step === 2" class="wizard-page">
        <div class="choices protocols">
          <button v-for="p in protocols" :key="p.id" type="button" class="choice" :aria-pressed="form.protocol === p.id" @click="form.protocol = p.id">
            <strong>{{ p.title }}</strong><span>{{ p.subtitle }}</span><small class="protocol-badge">{{ p.badge }}</small>
          </button>
        </div>
        <details class="box">
          <summary>高级协议参数（通常保持默认即可）</summary>
          <div class="form-grid advanced">
            <label>TLS SNI<input v-model="sni" /></label>
            <label v-if="form.protocol === 'vless'">Reality 握手服务器<input v-model="form.reality_handshake_server" /></label>
            <template v-if="form.protocol === 'hysteria2'">
              <label>上行带宽（Mbps）<input type="number" v-model.number="form.hy2_up_mbps" min="0" required /></label>
              <label>下行带宽（Mbps）<input type="number" v-model.number="form.hy2_down_mbps" min="0" required /></label>
              <label>混淆<select v-model="form.hy2_obfs"><option value="">关闭</option><option value="salamander">salamander</option></select></label>
              <label v-if="form.hy2_obfs">混淆密码<input type="password" v-model="form.hy2_obfs_password" autocomplete="new-password" required /></label>
            </template>
          </div>
        </details>
      </section>

      <section v-if="step === 3" class="wizard-page">
        <section v-if="!isRelay" class="box form-grid">
          <label>落地地址<input v-model="clientHost" required placeholder="域名或 IP 地址" /></label>
          <label>服务端口<input type="number" v-model.number="listenPort" min="1" max="65535" required /></label>
          <label class="full check-row"><input type="checkbox" v-model="directNat" />这台机器是 NAT 机（外网端口 ≠ 内网监听端口）</label>
          <label v-if="directNat">外网映射端口<input type="number" v-model.number="clientPort" min="1" max="65535" required /></label>
        </section>
        <template v-else>
          <label class="check-row"><input type="checkbox" v-model="managed" />由中转机 sing-box 自动转发（推荐，无需 Realm）</label>
          <section class="box form-grid">
            <h3 class="full">中转入口机 · {{ relay?.code.toUpperCase() }}</h3>
            <label>入口域名或 IP<input v-model="clientHost" required placeholder="sub.example.com" /></label>
            <label>中转机对外端口<input type="number" v-model.number="clientPort" min="1" max="65535" required /></label>
            <label class="full check-row"><input type="checkbox" v-model="relayNat" />中转机本身经过 NAT / 入口转发</label>
            <label v-if="relayNat">中转机本地监听端口<input type="number" v-model.number="relayListenPort" min="1" max="65535" required /></label>
          </section>
          <section class="box form-grid">
            <h3 class="full">落地机 · {{ physical?.code.toUpperCase() }}</h3>
            <label>落地目标地址<input v-model="targetHost" required placeholder="example.com" /><small>动态 IP 机器请填固定前置 IP 或 DDNS 域名</small></label>
            <label>落地服务端口<input type="number" v-model.number="listenPort" min="1" max="65535" required /></label>
            <label class="full check-row"><input type="checkbox" v-model="landingNat" />落地机外网 NAT 端口与内网监听端口不同</label>
            <label v-if="landingNat">落地外网 NAT 端口<input type="number" v-model.number="targetPort" min="1" max="65535" required /></label>
          </section>
        </template>
        <div class="form-grid">
          <label>线路名称<input v-model="name" required /></label>
          <label>流量倍率<input type="number" v-model.number="form.rate_multiplier" min="0.01" step="any" required /></label>
          <fieldset class="full"><legend>套餐权限</legend>
            <div class="checks"><label v-for="tier in tierFields" :key="tier.key"><input type="checkbox" v-model="form[tier.key]" />{{ tier.label }}</label></div>
          </fieldset>
        </div>
        <p v-if="configError" class="fine" role="status">{{ configError }}</p>
      </section>

      <section v-if="step === 4 || saved" class="wizard-page">
        <template v-if="!saved">
          <div class="box summary">
            <strong>{{ draft.name }}</strong>
            <ol class="chain" aria-label="完整链路">
              <li v-for="(hop, i) in chain" :key="i"><ArrowRight v-if="i" :size="13" aria-hidden="true" />{{ hop }}</li>
            </ol>
            <span v-if="isRelay" class="fine">{{ managed ? 'sing-box 自动转发' : '手动转发' }} · {{ relayTransport(form.protocol) }}</span>
            <div class="badges"><span class="pill violet">{{ protocolLabel(form.protocol) }}</span><span class="credential"><KeyRound :size="14" />{{ credentialStatus }}</span></div>
          </div>
          <h3>端口放行预览</h3>
        </template>
        <ol class="port-list">
          <li v-for="item in preview.steps" :key="item.node">
            <CheckCircle2 :size="18" /><div><strong>{{ item.node }}</strong><p>{{ item.action }}</p><small>{{ item.detail }}</small></div>
          </li>
        </ol>
        <p v-if="!saved && configError" role="status">{{ configError }}</p>
      </section>
      <footer class="form-actions">
        <template v-if="saved">
          <button type="button" class="btn" :disabled="busy" @click="run(() => copyText(preview.copyText), '放行清单已复制')"><Copy :size="16" />一键复制放行清单</button>
          <button type="button" class="btn primary" :disabled="busy" @click="emit('close')">完成</button>
        </template>
        <template v-else>
          <button v-if="step > 1" type="button" class="btn" :disabled="busy" @click="step--"><ArrowLeft :size="15" />上一步</button>
          <button type="submit" class="btn primary" :disabled="busy || !validRoute || (step >= 3 && !!configError)">
            <LoaderCircle v-if="busy" class="spin" :size="15" />
            {{ step === 4 ? (busy ? '正在创建线路…' : '一键生成密钥并创建线路') : '下一步' }}
            <ArrowRight v-if="step < 4" :size="15" />
          </button>
        </template>
      </footer>
    </form>
  </Modal>
</template>

<style scoped>
.steps, .choices, .wizard-page, .summary, .port-list { display: grid; gap: 12px; }
.steps { grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 5px; margin-bottom: 20px; }
.steps li { display: flex; align-items: center; gap: 7px; padding: 8px 0; color: var(--muted); font-size: 12px; border-bottom: 2px solid var(--line); }
.steps li.reached { border-color: var(--accent); color: var(--accent); }
.steps li span { display: grid; place-items: center; min-width: 21px; height: 21px; border-radius: 50%; background: var(--hover); }
.steps [aria-current='step'] span { background: var(--accent); color: var(--solid); }
.step-title, .success { margin-bottom: 12px; }
.modes { grid-template-columns: repeat(2, minmax(0, 1fr)); }
.protocols { grid-template-columns: repeat(3, minmax(0, 1fr)); }
.box, .choice, .port-list { padding: 15px; border: 1px solid var(--line); border-radius: 14px; background: var(--card); }
.choice { display: flex; flex-direction: column; align-items: flex-start; gap: 6px; text-align: left; color: var(--ink); }
.choice svg, .credential { color: var(--accent); }
.choice[aria-pressed='true'] { background: var(--accent-bg); border-color: var(--accent); }
.choice span, .credential { font-size: 12px; }
.protocol-badge { margin-top: auto; padding: 4px 7px; background: var(--field); border-radius: 6px; overflow-wrap: anywhere; }
.hint, .success { padding: 10px 14px; border-radius: 10px; color: var(--green); background: var(--green-bg); }
.box summary { font-weight: 600; cursor: pointer; }
.advanced, .success + p { margin-top: 10px; }
fieldset { min-width: 0; }
legend { font-size: 12px; color: var(--muted); margin-bottom: 6px; }
.chain, .chain li, .credential { display: flex; align-items: center; flex-wrap: wrap; gap: 5px; overflow-wrap: anywhere; }
.port-list li { display: flex; align-items: flex-start; gap: 10px; overflow-wrap: anywhere; }
.port-list svg { color: var(--green); margin-top: 2px; }
.port-list li + li { border-top: 1px solid var(--line); padding-top: 12px; }
@media (max-width: 600px) {
  .choices { grid-template-columns: 1fr; }
  .steps li { flex-direction: column; gap: 3px; font-size: 11px; text-align: center; }
}
</style>
