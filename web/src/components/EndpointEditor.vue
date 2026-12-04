<script setup lang="ts">
import { ref } from 'vue'
import type { Endpoint, EndpointFields, PhysicalNode } from '../types'
import { endpointBody, endpointDefaults, tierFields } from '../lib/endpoints'
import { api, generateHy2Cert, generateReality, items, useAction } from '../lib/api'
import { KeyRound } from 'lucide-vue-next'
import Modal from './Modal.vue'
import FormActions from './FormActions.vue'
const props = defineProps<{ row: Endpoint | null; nodes: PhysicalNode[] }>()
const emit = defineEmits<{ close: []; saved: [] }>()
const original =
  props.row
    ? endpointBody({ ...props.row, reality_private_key: '', tls_key_pem: '', hy2_obfs_password: '' })
    : { ...endpointDefaults(), physical_node_id: props.nodes[0]?.id || 0 }
const form = ref<EndpointFields>({ ...original })
const { run, busy } = useAction()
const stored = '已安全存储（留空则保持不变）'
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
      f.tls_alpn = 'h3'
      f.skip_cert_verify = false
    }, '自签证书与私钥已填入')
  }
}
function save() {
  run(async () => {
    const f = endpointBody(form.value)
    if (!f.physical_node_id || f.relay_node_id === f.physical_node_id)
      throw new Error('请选择落地节点，并将中转节点设置为另一台服务器或直连')
    if (f.protocol === 'hysteria2')
      Object.assign(f, {
        reality_public_key: '',
        reality_private_key: '',
        reality_short_id: '',
        reality_handshake_server: '',
        vless_flow: '',
      })
    else
      Object.assign(f, {
        tls_cert_pem: '',
        tls_key_pem: '',
        tls_alpn: '',
        skip_cert_verify: false,
        hy2_obfs: '',
        hy2_obfs_password: '',
        hy2_up_mbps: 0,
        hy2_down_mbps: 0,
      })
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
    await api(
      props.row ? 'admin/endpoints/' + props.row.id : 'admin/endpoints',
      props.row ? 'PUT' : 'POST',
      payload,
    )
    emit('saved')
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
        <h3 class="full form-section">
          {{ form.protocol === 'vless' ? 'VLESS Reality' : 'Hysteria 2' }} 参数
        </h3>
        <label class="full">TLS SNI<input v-model="form.tls_sni" :disabled="busy" :placeholder="form.protocol === 'vless' ? 'www.cloudflare.com' : 'node-1.example.com'" /></label>
        <div class="full">
          <button class="btn mini" type="button" :disabled="busy" @click="generate">
            <KeyRound :size="15" />
            {{ form.protocol === 'vless' ? '一键生成 Reality 密钥对' : '一键生成自签 PEM 证书' }}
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
          ><label>ALPN<input v-model="form.tls_alpn" placeholder="h3" /></label
          ><label class="check-row"
            ><input type="checkbox" v-model="form.skip_cert_verify" />跳过证书验证</label
          ><p v-if="form.tls_cert_pem && !form.skip_cert_verify" class="fine full">订阅将自动注入证书 SHA-256 指纹固定验证</p
          ><label>混淆类型<input v-model="form.hy2_obfs" placeholder="salamander" /></label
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
      </div>
      <FormActions :busy="busy" @cancel="emit('close')" /></form
  ></Modal>
</template>
