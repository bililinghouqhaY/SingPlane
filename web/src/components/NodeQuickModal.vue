<script setup lang="ts">
import { computed, onUnmounted, ref } from 'vue'
import { Copy, Terminal, Server, CheckCircle2 } from 'lucide-vue-next'
import { api, copyText, getNodeInstallCmd, nodeInstallCommand, useAction } from '../lib/api'
import { useSecretLifetime } from '../lib/secrets'
import { GiB, dateInput, timestamp } from '../lib/display'
import type { NodeStatus, PhysicalNode } from '../types'
import Modal from './Modal.vue'
import FormActions from './FormActions.vue'

const props = defineProps<{
  node: PhysicalNode | null
  installOnly?: boolean
}>()
const emit = defineEmits<{
  close: []
  saved: []
}>()

const { run, busy } = useAction()
const mode = ref<'form' | 'install'>(props.installOnly && props.node ? 'install' : 'form')
const installNode = ref<Pick<PhysicalNode, 'id' | 'code' | 'name'> | null>(
  props.node ? { id: props.node.id, code: props.node.code, name: props.node.name } : null,
)
const installCmd = ref('')
const installToken = ref('')
const withRealm = ref(false)
const createdJustNow = ref(false)
const secrets = useSecretLifetime(() => {
  installCmd.value = ''
  installToken.value = ''
})

const blank = () => ({
  code: '',
  name: '',
  region: '',
  arch: 'amd64',
  os_type: 'alpine',
  quota: 0,
  overhead_factor: 1.08,
  billing_reset_day: 1,
  expiry: '',
  cost_label: '',
  status: 'active' as NodeStatus,
  auto_pause_percent: 98,
  base_config_json: '{}',
})

const form = ref(
  props.node
    ? {
        code: props.node.code,
        name: props.node.name,
        region: props.node.region,
        arch: props.node.arch || 'amd64',
        os_type: props.node.os_type || 'alpine',
        quota: props.node.traffic_quota_bytes / GiB,
        overhead_factor: props.node.overhead_factor || 1.08,
        billing_reset_day: props.node.billing_reset_day || 1,
        expiry: dateInput(props.node.billing_expire_at),
        cost_label: props.node.cost_label || '',
        status: props.node.status,
        auto_pause_percent: props.node.auto_pause_percent || 98,
        base_config_json: props.node.base_config_json || '{}',
      }
    : blank(),
)

const title = computed(() => {
  if (mode.value === 'install') {
    const label = installNode.value ? `${installNode.value.code.toUpperCase()} · ${installNode.value.name}` : '节点安装'
    return createdJustNow.value ? `节点已创建 · ${label}` : `一键装机命令 · ${label}`
  }
  return props.node ? `编辑节点 · ${props.node.code.toUpperCase()}` : '在工作台新建物理节点'
})

async function loadInstallCmd() {
  const target = installNode.value
  if (!target) return
  const isAlive = secrets.guard()
  await run(async () => {
    const res = await getNodeInstallCmd(target, withRealm.value)
    const safe = nodeInstallCommand(res.command, res.node_token)
    if (!isAlive()) return
    installCmd.value = safe
    installToken.value = res.node_token
  })
}

if (mode.value === 'install') {
  loadInstallCmd()
}

onUnmounted(() => secrets.invalidate())

function save() {
  run(async () => {
    const f = form.value
    const n = props.node
    const parsed = JSON.parse(f.base_config_json || '{}')
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('基础配置必须为合法 JSON 对象')
    }
    const common = {
      name: f.name.trim(),
      region: f.region.trim(),
      arch: f.arch,
      os_type: f.os_type,
      traffic_quota_bytes: Math.round(Math.max(0, Number(f.quota) || 0) * GiB),
      overhead_factor: Number(f.overhead_factor) || 1.08,
      billing_reset_day: Math.min(31, Math.max(1, Math.round(Number(f.billing_reset_day) || 1))),
      billing_expire_at: n && f.expiry === dateInput(n.billing_expire_at) ? n.billing_expire_at : timestamp(f.expiry),
      cost_label: f.cost_label.trim(),
      ...(n?.status !== f.status && { status: f.status }),
      auto_pause_percent: Number(f.auto_pause_percent) || 98,
      base_config_json: f.base_config_json.trim() || '{}',
    }
    if (n) {
      await api('admin/nodes/' + n.id, 'PUT', common)
      emit('saved')
      emit('close')
      return
    }
    const code = f.code.trim().toLowerCase()
    if (!code) throw new Error('请填写节点标识代码（如 edge-1、edge-2）')
    if (!common.name) throw new Error('请填写节点名称（如 节点一）')
    const created = await api<PhysicalNode>('admin/nodes', 'POST', {
      ...common,
      code,
      core_type: 'singbox',
    })
    installNode.value = { id: created.id, code: created.code, name: created.name }
    createdJustNow.value = true
    mode.value = 'install'
    emit('saved')
    await loadInstallCmd()
  }, props.node ? '节点配置已更新' : '节点已创建')
}

function copyCmd() {
  if (!installCmd.value) return
  run(() => copyText(installCmd.value), '已复制安装命令（不含令牌）')
}

function copyToken() {
  if (!installToken.value) return
  run(() => copyText(installToken.value), '已复制节点令牌，请先 export SINGPLANE_NODE_TOKEN')
}
</script>

<template>
  <Modal :title="title" @close="emit('close')">
    <form v-if="mode === 'form'" class="form-grid" @submit.prevent="save">
      <div class="node-hero-note">
        <Server :size="16" />
        <span>
          {{ props.node
            ? '修改状态或配置后会立即反映在拓扑工作台中。'
            : '创建完成后将直接弹出安全装机命令，安装成功即可在拓扑图上拖线建路由。' }}
        </span>
      </div>

      <label>
        节点代码 (code)
        <input
          v-model="form.code"
          :disabled="Boolean(props.node)"
          required
          placeholder="如 edge-1 / edge-2"
          autocomplete="off"
        />
      </label>
      <label>
        显示名称
        <input v-model="form.name" required placeholder="如 节点一 / 节点二" />
      </label>

      <label>
        地区代码
        <input v-model="form.region" placeholder="如 TW / HK / JP / US" />
      </label>
      <label>
        系统架构
        <select v-model="form.arch">
          <option value="amd64">amd64 (x86_64)</option>
          <option value="arm64">arm64 (aarch64)</option>
        </select>
      </label>

      <label>
        操作系统
        <select v-model="form.os_type">
          <option value="alpine">Alpine Linux (OpenRC)</option>
          <option value="debian">Debian / Ubuntu (systemd)</option>
        </select>
      </label>
      <label>
        节点状态
        <select v-model="form.status">
          <option value="active">启用 (active)</option>
          <option value="paused_quota">超额暂停 (paused_quota)</option>
          <option value="disabled">停用 (disabled)</option>
        </select>
      </label>

      <label>
        月流量配额 (GiB，0 为不限)
        <input v-model.number="form.quota" type="number" min="0" step="10" />
      </label>
      <label>
        账单重置日 (1-31)
        <input v-model.number="form.billing_reset_day" type="number" min="1" max="31" />
      </label>

      <details class="full adv-box">
        <summary>高级参数（计费损耗、到期日与基础 JSON 配置）</summary>
        <div class="form-grid adv-grid">
          <label>
            损耗系数
            <input v-model.number="form.overhead_factor" type="number" min="0.5" max="3" step="0.01" />
          </label>
          <label>
            自动暂停阈值 (%)
            <input v-model.number="form.auto_pause_percent" type="number" min="1" max="100" />
          </label>
          <label>
            到期日期
            <input v-model="form.expiry" type="date" />
          </label>
          <label>
            费用备注
            <input v-model="form.cost_label" placeholder="如 $3/月" />
          </label>
          <label class="full">
            基础 sing-box JSON（合并至节点配置）
            <textarea v-model="form.base_config_json" rows="3" class="mono" spellcheck="false" />
          </label>
        </div>
      </details>

      <FormActions
        :busy="busy"
        :label="props.node ? '保存节点' : '创建并获取装机命令'"
        @cancel="emit('close')"
      />
    </form>

    <div v-else class="install-box">
      <div v-if="createdJustNow" class="created-banner">
        <CheckCircle2 :size="18" />
        <span>节点已添加到工作台！在目标 VPS 执行下面两步即可自动上线（支持原生 sing-box 中转，默认无需 Realm）。</span>
      </div>

      <label class="realm-opt">
        <input v-model="withRealm" type="checkbox" :disabled="busy" @change="loadInstallCmd" />
        <span>附加旧版 Realm 中转组件（通常无需勾选，v1.2.1+ 已支持 sing-box 原生自动转发）</span>
      </label>

      <div class="cmd-step">
        <div class="cmd-head">
          <span><strong>第 1 步：</strong>设置节点令牌环境变量（避免令牌写入命令历史）</span>
          <button type="button" class="btn ghost small" :disabled="!installToken || busy" @click="copyToken">
            <Copy :size="14" />复制令牌
          </button>
        </div>
        <pre class="code-line">export SINGPLANE_NODE_TOKEN='&lt;点击右上角复制令牌粘贴到此处&gt;'</pre>
      </div>

      <div class="cmd-step">
        <div class="cmd-head">
          <span><strong>第 2 步：</strong>执行一键安装命令</span>
          <button type="button" class="btn primary small" :disabled="!installCmd || busy" @click="copyCmd">
            <Terminal :size="14" />复制安装命令
          </button>
        </div>
        <pre class="code-line">{{ installCmd || '正在生成安全安装命令...' }}</pre>
      </div>

      <div class="install-foot">
        <button type="button" class="btn ghost" @click="emit('close')">完成并返回工作台</button>
      </div>
    </div>
  </Modal>
</template>

<style scoped>
.node-hero-note {
  grid-column: 1 / -1;
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 12px;
  border-radius: 12px;
  background: color-mix(in srgb, var(--accent, #2563eb) 10%, transparent);
  color: var(--ink);
  font-size: 13px;
}
.adv-box {
  grid-column: 1 / -1;
  border: 1px dashed var(--line);
  border-radius: 12px;
  padding: 10px 12px;
}
.adv-box summary {
  cursor: pointer;
  font-size: 13px;
  font-weight: 600;
  color: var(--muted);
}
.adv-grid {
  margin-top: 12px;
}
.install-box {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.created-banner {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 12px;
  border-radius: 12px;
  background: rgba(16, 185, 129, 0.14);
  color: #059669;
  font-size: 13px;
  font-weight: 600;
}
.realm-opt {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
  color: var(--muted);
  cursor: pointer;
}
.cmd-step {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.cmd-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 13px;
}
.code-line {
  margin: 0;
  padding: 10px 12px;
  border-radius: 10px;
  background: rgba(15, 23, 42, 0.06);
  border: 1px solid var(--line);
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12px;
  white-space: pre-wrap;
  word-break: break-all;
}
.install-foot {
  display: flex;
  justify-content: flex-end;
  padding-top: 4px;
}
</style>
