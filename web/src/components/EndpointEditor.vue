<script setup lang="ts">
import { computed, ref, watch, watchEffect } from 'vue'
import type { Endpoint, EndpointFields, PhysicalNode } from '../types'
import { buildEndpointPortChecklist, DEFAULT_VLESS_SNI, effectiveRelayListenPort, endpointBody, endpointDefaults, endpointSaveBody, hostPort, normalizedRelay, protocolLabel, recommendedAnyTLSPadding, relayTransport, tierFields, type PortChecklistEndpoint } from '../lib/endpoints'
import { api, generateHy2Cert, generateReality, items, useAction } from '../lib/api'
import { KeyRound } from 'lucide-vue-next'
import Modal from './Modal.vue'
import FormActions from './FormActions.vue'
const props = defineProps<{ row: Endpoint | null; nodes: PhysicalNode[] }>()
const emit = defineEmits<{ close: []; saved: [checklist: ReturnType<typeof buildEndpointPortChecklist>] }>()
const original =
  props.row
    ? endpointBody({ ...props.row, reality_private_key: '', tls_key_pem: '', hy2_obfs_password: '' })
    : { ...endpointDefaults(), physical_node_id: props.nodes[0]?.id || 0 }
const form = ref<EndpointFields>({ ...original })
const portPreview = computed(() => buildEndpointPortChecklist(form.value, props.nodes))
const { run, busy } = useAction()
const stored = '已安全存储（留空则保持不变）'
const targetInput = ref<HTMLInputElement | null>(null)
const missingTarget = '启用自动转发时，请填写落地目标地址'
watchEffect(() => {
  targetInput.value?.setCustomValidity(form.value.relay_target_host.trim() ? '' : missingTarget)
})
watch(() => form.value.relay_node_id, id => {
  if (id == null) Object.assign(form.value, normalizedRelay(form.value))
})
function nodeCode(id: number | null) {
  return props.nodes.find(node => node.id === id)?.code.toUpperCase() || '…'
}
watch(() => form.value.protocol, (protocol, previous) => {
  const f = form.value
  if (protocol === 'vless') {
    if (!f.tls_sni.trim()) f.tls_sni = DEFAULT_VLESS_SNI
    if (!f.reality_handshake_server.trim()) f.reality_handshake_server = DEFAULT_VLESS_SNI
  } else if (previous === 'vless') {
    f.reality_handshake_server = ''
    if (f.tls_sni === DEFAULT_VLESS_SNI) f.tls_sni = ''
  }
  if (protocol !== 'anytls' && previous !== 'anytls') return
  const anytls = protocol === 'anytls'
  const previousPort = anytls ? 443 : 8443
  if (!f.inbound_tag || (!anytls && f.inbound_tag === 'in-anytls')) f.inbound_tag = anytls ? 'in-anytls' : ''
  if (f.tag_suffix === (anytls ? 'direct' : 'anytls')) f.tag_suffix = anytls ? 'anytls' : 'direct'
  if (f.listen_port === previousPort) f.listen_port = anytls ? 8443 : 443
  if (f.client_port === previousPort) f.client_port = anytls ? 8443 : 443
  if (previous === 'hysteria2' && f.tls_alpn === 'h3') f.tls_alpn = ''
})
function generate() {
  const f = form.value
  if (f.protocol === 'vless') {
    run(async () => {
      const keys = await generateReality()
      f.reality_public_key = keys.public_key
      f.reality_private_key = keys.private_key
      f.reality_short_id = keys.short_id
    }, 'Reality 密钥对与 Short ID 已填入')
  } else {
    run(async () => {
      const cert = await generateHy2Cert(f.tls_sni.trim() || 'example.com')
      f.tls_sni = cert.sni
      f.tls_cert_pem = cert.tls_cert_pem
      f.tls_key_pem = cert.tls_key_pem
      if (f.protocol === 'hysteria2') f.tls_alpn = 'h3'
      f.skip_cert_verify = false
    }, '自签证书与私钥已填入')
  }
}
function save() {
  run(async () => {
    const f = endpointSaveBody(form.value)
    if (!f.physical_node_id || f.relay_node_id === f.physical_node_id)
      throw new Error('请选择落地节点，并将中转节点设置为另一台服务器或直连')
    if (f.relay_managed && !f.relay_target_host) throw new Error(missingTarget)
    const payload: Partial<EndpointFields> = { ...f }
    if (props.row) {
      for (const key of ['reality_private_key', 'tls_key_pem', 'hy2_obfs_password'] as const) {
        if (!f[key].trim()) delete payload[key]
      }
      for (const key of Object.keys(payload) as (keyof EndpointFields)[]) {
        if (f[key] === original[key]) delete payload[key]
      }
      const changed = Object.keys(payload) as (keyof EndpointFields)[]
      if (!changed.length) {
        emit('close')
        return
      }
      const row = (await items<Endpoint>('endpoints')).find(item => item.id === props.row?.id)
      if (!row) throw new Error('线路已变更，请重新加载')
      const live = endpointBody({ ...row, reality_private_key: '', tls_key_pem: '', hy2_obfs_password: '' })
      if (changed.some(key => live[key] !== original[key])) throw new Error('线路配置已更新，请重新加载后再编辑')
    }
    const saved = await api<PortChecklistEndpoint>(
      props.row ? 'admin/endpoints/' + props.row.id : 'admin/endpoints',
      props.row ? 'PUT' : 'POST',
      payload,
    )
    emit('saved', buildEndpointPortChecklist(saved, props.nodes))
  }, '订阅线路已保存')
}
</script>
<template>
  <Modal :title="row ? '编辑订阅线路' : '创建订阅线路'" wide :busy="busy" @close="emit('close')"
    ><form @submit.prevent="save">
      <div class="form-grid">
        <label>显示名称<input required v-model="form.name" /></label
        ><label
          >代理协议<select v-model="form.protocol" :disabled="busy">
            <option value="vless">VLESS Reality</option>
            <option value="hysteria2">Hysteria 2</option>
            <option value="anytls">AnyTLS (sing-box)</option>
          </select></label
        >
        <label
          >物理落地节点<select required v-model="form.physical_node_id">
            <option v-for="n in nodes" :key="n.id" :value="n.id">
              {{ n.code.toUpperCase() }} · {{ n.name }}
            </option>
          </select></label
        ><label
          >中转节点<select v-model="form.relay_node_id">
            <option :value="null">直连</option>
            <option
              v-for="n in nodes.filter((n) => n.id !== form.physical_node_id)"
              :key="n.id"
              :value="n.id"
            >
              {{ n.code.toUpperCase() }} · {{ n.name }}
            </option>
          </select></label
        >
        <label
          >入站标签<input v-model="form.inbound_tag" required placeholder="in-edge-1-direct" /></label
        ><label>统计后缀<input v-model="form.tag_suffix" required placeholder="direct" /></label>
        <label>内部监听地址<input v-model="form.listen_addr" required /></label
        ><label
          >内部监听端口<input
            v-model.number="form.listen_port"
            type="number"
            min="1"
            max="65535"
            required
        /></label>
        <label>客户端主机（NAT）<input v-model="form.client_host" placeholder="node-1.example.com" required /></label
        ><label
          >客户端端口（NAT）<input
            v-model.number="form.client_port"
            type="number"
            min="1"
            max="65535"
            required
        /></label>
        <section v-if="form.relay_node_id != null" class="full relay-settings" aria-labelledby="relay-heading">
          <h3 id="relay-heading">中转节点自动转发（sing-box 原生转发）</h3>
          <label class="check-row">
            <input v-model="form.relay_managed" type="checkbox" aria-describedby="relay-help" />
            启用由中转节点 sing-box 自动转发
          </label>
          <p id="relay-help" class="fine">开启后，中转节点无需安装 Realm，将在 1 分钟内自动监听本地端口并透明转发至下方落地地址（VLESS/AnyTLS 走 TCP，Hysteria2 走 UDP）。关闭则保留手工 Realm 模式，避免端口冲突。</p>
          <template v-if="form.relay_managed">
            <div class="form-grid">
              <label class="full">中转机本地监听端口（0 则同客户端端口）
                <input v-model.number="form.relay_listen_port" type="number" min="0" max="65535" placeholder="0 = 与客户端端口一致" />
              </label>
              <label>落地目标地址（中转机连接用）
                <input ref="targetInput" v-model="form.relay_target_host" required placeholder="example.com 或 NAT 公网 IP" />
              </label>
              <label>落地目标端口（NAT 外网端口，0 则同落地监听端口）
                <input v-model.number="form.relay_target_port" type="number" min="0" max="65535" placeholder="0 = 与落地监听端口一致" />
              </label>
            </div>
            <p class="relay-chain">转发链路：客户端 → {{ hostPort(form.client_host, form.client_port) }} → {{ hostPort(nodeCode(form.relay_node_id), effectiveRelayListenPort(form)) }}（自动转发 {{ relayTransport(form.protocol) }}）→ {{ hostPort(form.relay_target_host, form.relay_target_port || form.listen_port) }} → {{ hostPort(nodeCode(form.physical_node_id), form.listen_port) }}</p>
          </template>
        </section>
        <h3 class="full form-section">
          {{ protocolLabel(form.protocol) }} 参数
        </h3>
        <label class="full">TLS SNI<input v-model="form.tls_sni" :disabled="busy" :placeholder="form.protocol === 'vless' ? 'www.cloudflare.com' : 'node-1.example.com'" /></label>
        <div class="full">
          <button class="btn mini" type="button" :disabled="busy" @click="generate">
            <KeyRound :size="15" />
            {{ form.protocol === 'vless' ? '一键生成 Reality 密钥对' : '生成自签证书' }}
          </button>
        </div>
        <template v-if="form.protocol === 'vless'"
          ><label
            >Reality 公钥<input
              class="mono"
              v-model="form.reality_public_key"
              autocomplete="off" /></label
          ><label
            >Reality 私钥<input
              class="mono"
              type="password"
              v-model="form.reality_private_key"
              :placeholder="row?.has_reality_private_key || row?.reality_private_key ? stored : ''"
              autocomplete="new-password" /></label
          ><label>Short ID<input class="mono" v-model="form.reality_short_id" /></label
          ><label>Flow<input v-model="form.vless_flow" /></label
          ><label>握手服务器<input v-model="form.reality_handshake_server" placeholder="www.cloudflare.com" /></label
          ><label
            >握手端口<input
              type="number"
              v-model.number="form.reality_handshake_port"
              min="1"
              max="65535"
              required /></label
        ></template>
        <template v-else
          ><label class="full"
            >TLS 证书（PEM）<textarea
              class="mono"
              v-model="form.tls_cert_pem"
              rows="4"
              spellcheck="false"
            /></label
          ><label class="full"
            >TLS 私钥（PEM）<textarea
              class="mono"
              v-model="form.tls_key_pem"
              :placeholder="row?.has_tls_key_pem || row?.tls_key_pem ? stored : ''"
              rows="4"
              spellcheck="false"
              autocomplete="off"
            /></label
          ><label>ALPN<input v-model="form.tls_alpn" :placeholder="form.protocol === 'anytls' ? 'h2,http/1.1' : 'h3'" /></label
          ><label class="check-row"
            ><input type="checkbox" v-model="form.skip_cert_verify" />跳过证书验证（有效证书优先）</label
          ><p v-if="form.tls_cert_pem.trim()" class="fine full">{{
            form.protocol === 'anytls'
              ? '证书指纹/证书固定在 Mihomo 与 sing-box 订阅中生效；启用证书固定后，不支持证书固定的通用 URI / Base64 订阅会自动省略该线路以避免降级为跳过验证。'
              : '订阅将自动注入证书 SHA-256 指纹固定验证'
          }}</p
          >
        </template>
        <template v-if="form.protocol === 'anytls'">
          <label class="full">填充方案（JSON 数组，可选）
            <textarea class="mono" v-model="form.anytls_padding_scheme" rows="5" spellcheck="false" placeholder='["stop=8", "0=30-30"]' />
          </label>
          <div class="full">
            <button type="button" class="btn mini" :disabled="busy" @click="form.anytls_padding_scheme = JSON.stringify(recommendedAnyTLSPadding, null, 2)">
              填入推荐填充方案
            </button>
          </div>
        </template>
        <template v-if="form.protocol === 'hysteria2'">
          <label>混淆类型<input v-model="form.hy2_obfs" placeholder="salamander" /></label
          ><label
            >混淆密码<input
              type="password"
              v-model="form.hy2_obfs_password"
              :placeholder="row?.has_hy2_obfs_password || row?.hy2_obfs_password ? stored : ''"
              autocomplete="new-password" /></label
          ><label
            >上行带宽（Mbps）<input
              type="number"
              v-model.number="form.hy2_up_mbps"
              min="0"
              required /></label
          ><label
            >下行带宽（Mbps）<input
              type="number"
              v-model.number="form.hy2_down_mbps"
              min="0"
              required /></label
        ></template>
        <h3 class="full form-section">计费与权限</h3>
        <label
          >流量倍率<input
            type="number"
            v-model.number="form.rate_multiplier"
            min=".01"
            step="any"
            required /></label
        ><label>显示顺序<input v-model.number="form.sort_order" type="number" required /></label>
        <div class="full checks">
          <label v-for="t in tierFields" :key="t.key"
            ><input type="checkbox" v-model="form[t.key]" />{{ t.label }}</label
          ><label><input type="checkbox" v-model="form.enabled" />启用线路</label>
        </div>
        <section class="full relay-settings" aria-labelledby="port-preview-heading">
          <h3 id="port-preview-heading">端口放行预览</h3>
          <div v-for="step in portPreview.steps" :key="step.node">
            <strong>{{ step.node }}</strong>
            <p>{{ step.action }}</p>
            <p class="fine">{{ step.detail }}</p>
          </div>
        </section>
      </div>
      <FormActions :busy="busy" @cancel="emit('close')" /></form
  ></Modal>
</template>

<style scoped>
.relay-settings {
  display: grid;
  gap: 12px;
  padding: 16px;
  border: 1px solid var(--line);
  border-radius: 14px;
  background: var(--card);
}
.relay-settings h3, .relay-settings p {
  margin: 0;
}
.relay-chain {
  padding: 8px 12px;
  border-radius: 8px;
  background: var(--accent-bg);
  color: var(--ink);
  font-size: 13px;
  overflow-wrap: anywhere;
}
</style>
