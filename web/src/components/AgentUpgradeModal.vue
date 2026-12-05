<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api, useAction } from '../lib/api'
import type { PhysicalNode } from '../types'
import Modal from './Modal.vue'

const props = defineProps<{ open: boolean; node: PhysicalNode | null; busy?: boolean }>()
const emit = defineEmits<{ close: []; done: [] }>()
const { busy: submitting, run } = useAction()
const busy = computed(() => Boolean(props.busy || submitting.value))
const architectures = ['amd64', 'arm64'] as const
const version = ref('')
const releaseBase = ref('')
const digest = ref({ amd64: '', arm64: '' })
const signature = ref({ amd64: '', arm64: '' })

watch(() => [props.open, props.node?.id] as const, () => {
  version.value = props.node?.desired_agent_version || ''
  releaseBase.value = ''
  digest.value = { amd64: '', arm64: '' }
  signature.value = { amd64: '', arm64: '' }
}, { immediate: true })

function submit() {
  if (busy.value) return
  const node = props.node
  const body: Record<string, string> = { version: version.value }
  for (const arch of architectures) {
    if (digest.value[arch]) body[`sha256_${arch}`] = digest.value[arch]
    if (signature.value[arch]) body[`signature_${arch}`] = signature.value[arch]
  }
  if (!node && releaseBase.value) body.release_base = releaseBase.value
  void run(async () => {
    await api(node ? `admin/nodes/${node.id}/upgrade-agent` : 'admin/nodes/upgrade-agent-all', 'POST', body)
    emit('done')
    emit('close')
  }, '代理升级目标已保存')
}
</script>

<template>
  <Modal v-if="open" :title="(node?.name || '全部节点') + ' · singplane-agent 升级'" :busy="busy" @close="emit('close')">
    <form @submit.prevent="submit">
      <label>目标版本<input v-model.trim="version" placeholder="0.3.0" :required="!node" :disabled="busy" /></label>
      <p class="muted">{{ node ? '版本留空可让此节点跟随全局目标。' : '提交后，所有节点将跟随此版本，已有的单节点目标将清除。' }}</p>
      <template v-for="arch in architectures" :key="arch">
        <label>SHA-256 · {{ arch.toUpperCase() }}
          <input v-model.trim="digest[arch]" pattern="[A-Fa-f0-9]{64}" spellcheck="false" :disabled="busy" />
        </label>
        <label>Ed25519 签名 · {{ arch.toUpperCase() }}
          <input v-model.trim="signature[arch]" spellcheck="false" :disabled="busy" />
        </label>
      </template>
      <p class="muted">下载目录中的升级文件必须命名为 <code>singplane-agent-&lt;版本号&gt;-linux-&lt;架构&gt;</code>，例如 <code>singplane-agent-1.1.0-linux-amd64</code>。</p>
      <p class="muted">已有签名记录可留空。签名内容依次为 <code>singplane-agent-ota-v1</code>、架构、无 v 前缀的版本号和小写 SHA-256，每行（含末行）以 LF 结束。</p>
      <label v-if="!node">发布目录 URL（可选）
        <input v-model.trim="releaseBase" type="url" placeholder="https://sub.example.com/downloads" :disabled="busy" />
        <small>下载地址须与节点配置的面板地址同源。</small>
      </label>
      <footer class="form-actions">
        <button type="button" class="btn" :disabled="busy" @click="emit('close')">取消</button>
        <button type="submit" class="btn primary" :disabled="busy">{{ busy ? '提交中…' : '保存升级目标' }}</button>
      </footer>
    </form>
  </Modal>
</template>
