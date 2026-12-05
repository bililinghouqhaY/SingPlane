<script setup lang="ts">
import { ref, computed, nextTick, onMounted, onUnmounted } from 'vue'
import {
  Plus,
  Cpu,
  Terminal,
  Pencil,
  RotateCw,
  Trash2,
  Copy,
  Clock3,
  CircleAlert,
  Search,
  HardDrive,
  Activity,
  SlidersHorizontal,
  ArrowUpCircle,
  GripVertical,
  ArrowUp,
  ArrowDown,
  Radar,
} from 'lucide-vue-next'
import { api, ApiError, items, useResource, useAction, copyText, getNodeInstallCmd, nodeInstallCommand, notify, reorderNodes, upgradeNodeCore } from '../lib/api'
import { useSecretLifetime } from '../lib/secrets'
import { size, GiB, statuses, date, dateInput, timestamp, flag } from '../lib/display'
import type { PhysicalNode, NodeStatus, ProbeResult, ProbeService, Settings } from '../types'
import Modal from '../components/Modal.vue'
import AgentUpgradeModal from '../components/AgentUpgradeModal.vue'
import PageHead from '../components/PageHead.vue'
import LoadState from '../components/LoadState.vue'
import UsageBar from '../components/UsageBar.vue'
import FormActions from '../components/FormActions.vue'
interface DeleteNodeResult {
  ok?: boolean
  deleted?: boolean
  retiring?: boolean
  forced?: boolean
}
function isRetiring(n: PhysicalNode) {
  return (n.retiring_at || 0) > 0
}
const globalVersion = ref('')
const globalAgentVersion = ref('')
const { data, loading, error, load } = useResource(async () => {
  const [nodes, settings] = await Promise.all([
    items<PhysicalNode>('nodes'),
    api<Settings>('admin/settings?fields=singbox_target_version,agent_target_version'),
  ])
  globalVersion.value = settings.singbox_target_version || ''
  globalAgentVersion.value = settings.agent_target_version || ''
  return nodes
}, [])
const { busy, run } = useAction()
const query = ref(''),
  editing = ref<PhysicalNode | null>(null),
  open = ref(false)
const retireBanner = ref('')
const forceRetireNode = ref<PhysicalNode | null>(null)
const forceRetireConfirmed = ref(false)
const visible = computed(() =>
  data.value.filter((n) =>
    (n.code + ' ' + n.name + ' ' + n.region)
      .toLowerCase()
      .includes(query.value.trim().toLowerCase()),
  ),
)
const draggingId = ref<number | null>(null)
const dropTarget = ref<number | null>(null)
const moveControls = ref<number | null>(null)
const canReorder = computed(() => !query.value && !loading.value && !busy.value && data.value.length > 1)

function startDrag(event: DragEvent, id: number) {
  if (!canReorder.value || !event.dataTransfer) {
    event.preventDefault()
    return
  }
  moveControls.value = null
  draggingId.value = id
  event.dataTransfer.effectAllowed = 'move'
  event.dataTransfer.setData('text/plain', String(id))
  const card = (event.currentTarget as HTMLElement).closest('article')
  if (card) {
    const bounds = card.getBoundingClientRect()
    event.dataTransfer.setDragImage(card, event.clientX - bounds.left, event.clientY - bounds.top)
  }
}
function endDrag() {
  draggingId.value = null
  dropTarget.value = null
}
function overCard(event: DragEvent, id: number) {
  if (draggingId.value === null || !canReorder.value) return
  event.preventDefault()
  if (event.dataTransfer) event.dataTransfer.dropEffect = 'move'
  dropTarget.value = id === draggingId.value ? null : id
}
function leaveCard(event: DragEvent) {
  if (!(event.relatedTarget instanceof Node && (event.currentTarget as HTMLElement).contains(event.relatedTarget)))
    dropTarget.value = null
}
function moveNode(id: number, to: number, handle?: HTMLElement) {
  const previous = data.value
  const from = previous.findIndex(node => node.id === id)
  if (!canReorder.value || from < 0 || to < 0 || to >= previous.length || from === to) return
  const next = [...previous]
  next.splice(from, 1)
  next.splice(to, 0, previous[from])
  run(async () => {
    data.value = next
    if (handle) await nextTick(() => handle.focus())
    try {
      await reorderNodes(next.map(node => node.id))
    } catch (e) {
      data.value = previous
      if (e instanceof ApiError && e.status === 409) {
        await load()
        throw new Error(error.value ? '节点列表已变化，刷新失败，请重试' : '节点列表已变化，已自动刷新，请重新拖动排序')
      }
      throw e
    }
  }, '节点顺序已保存')
}
function dropCard(event: DragEvent, index: number) {
  const id = draggingId.value
  if (id === null) return
  event.preventDefault()
  endDrag()
  moveNode(id, index)
}
function handleSortKey(event: KeyboardEvent, id: number, index: number) {
  const earlier = event.key === 'ArrowLeft' || event.key === 'ArrowUp'
  if (!earlier && event.key !== 'ArrowRight' && event.key !== 'ArrowDown') return
  event.preventDefault()
  moveNode(id, index + (earlier ? -1 : 1), event.currentTarget as HTMLElement)
}
const install = ref<{ command: string; panel_url: string; node: PhysicalNode } | null>(null)
const installLifetime = useSecretLifetime(() => { install.value = null })
function wrapCurlBootstrap(cmd: string) {
  if (!cmd) return ''
  // Leading space avoids shell history when HISTCONTROL=ignorespace; compatible with Alpine ash & bash.
  return ` if ! command -v curl >/dev/null; then
  if command -v apk >/dev/null; then apk add --no-cache curl
  else apt-get update && apt-get install -y --no-install-recommends curl
  fi
fi &&
${cmd}`
}
const installCommand = computed(() => wrapCurlBootstrap(install.value?.command || ''))
const withRealm = ref(false)
const upgrade = ref<PhysicalNode | null>(null)
const version = ref('')
const agentUpgradeOpen = ref(false)
const agentUpgradeNode = ref<PhysicalNode | null>(null)
const bareVersion = (v?: string) => (v || '').replace(/^v/, '')
function pending(n: PhysicalNode) {
  const live = bareVersion(n.core_version)
  const effective = bareVersion(n.desired_core_version || globalVersion.value)
  return !!effective && effective !== live
}
function agentPending(n: PhysicalNode) {
  const live = bareVersion(n.agent_version)
  const effective = bareVersion(n.desired_agent_version || globalAgentVersion.value)
  return !!effective && effective !== live
}
function openAgentUpgrade(n: PhysicalNode | null = null) {
  agentUpgradeNode.value = n
  agentUpgradeOpen.value = true
}
const probeBadges: { key: ProbeService; label: string }[] = [
  { key: 'openai', label: 'AI' },
  { key: 'claude', label: 'Claude' },
  { key: 'gemini', label: 'Gemini' },
  { key: 'netflix', label: 'NF' },
  { key: 'youtube', label: 'YT' },
  { key: 'google', label: 'GG' },
]
function nodeProbeList(n: PhysicalNode): { key: ProbeService; label: string; result: ProbeResult }[] {
  if (!n.probes) return []
  return probeBadges
    .filter((b) => n.probes?.[b.key])
    .map((b) => ({ ...b, result: n.probes![b.key]! }))
}
function probeNode(n: PhysicalNode) {
  run(async () => {
    await api(`admin/nodes/${n.id}/probe`, 'POST')
    await load()
  }, `已向 ${n.name} 下发解锁巡检指令`)
}
let refreshTimer: number
onMounted(() => {
  refreshTimer = window.setInterval(() => {
    if (document.visibilityState === 'visible' && draggingId.value === null && !loading.value && !busy.value &&
        !open.value && !upgrade.value && !install.value && !forceRetireNode.value) void load()
  }, 15000)
})
onUnmounted(() => window.clearInterval(refreshTimer))
const blank = () => ({
  name: '',
  code: '',
  region: '',
  arch: 'amd64',
  os_type: 'alpine',
  quota: 0,
  overhead_factor: 1.08,
  billing_reset_day: 1,
  custom_traffic_reset: false,
  traffic_reset_day: 1,
  expiry: '',
  cost_label: '',
  status: 'active' as NodeStatus,
  auto_pause_percent: 98,
  base_config_json: '{}',
})
const form = ref(blank())
const calibrationOnly = ref(false)
const usedBytes = ref(0)
const usageEdited = ref(false)
const unlimitedMax = ref(1000)
const usedGB = computed(() => usedBytes.value / GiB)
const percentage = computed(() => form.value.quota > 0 ? 100 * usedGB.value / form.value.quota : 0)
const sliderMax = computed(() => form.value.quota || unlimitedMax.value)
function setUsage(gb: number, resize = false) {
  if (!Number.isFinite(gb) || gb < 0) return
  usedBytes.value = Math.round(gb * GiB)
  usageEdited.value = true
  if (resize) unlimitedMax.value = Math.max(1000, gb * 2)
}
function edit(n: PhysicalNode | null = null, calibration = false) {
  editing.value = n
  calibrationOnly.value = calibration
  usedBytes.value = n?.traffic_used_bytes ?? 0
  usageEdited.value = false
  unlimitedMax.value = Math.max(1000, 2 * usedGB.value)
  form.value = n
    ? {
        name: n.name,
        code: n.code,
        region: n.region,
        arch: n.arch,
        os_type: n.os_type,
        quota: n.traffic_quota_bytes / GiB,
        overhead_factor: n.overhead_factor,
        billing_reset_day: n.billing_reset_day,
        custom_traffic_reset: (n.traffic_reset_day || 0) > 0 && n.traffic_reset_day !== n.billing_reset_day,
        traffic_reset_day: (n.traffic_reset_day || 0) > 0 ? n.traffic_reset_day : n.billing_reset_day,
        expiry: dateInput(n.billing_expire_at),
        cost_label: n.cost_label,
        status: n.status,
        auto_pause_percent: n.auto_pause_percent,
        base_config_json: n.base_config_json || '{}',
      }
    : blank()
  open.value = true
}
function save() {
  if (calibrationOnly.value && !usageEdited.value) {
    open.value = false
    return
  }
  run(async () => {
    const f = form.value,
      n = editing.value
    if (!calibrationOnly.value) {
      const config = JSON.parse(f.base_config_json)
      if (!config || typeof config !== 'object' || Array.isArray(config))
        throw new Error('基础配置必须为 JSON 对象')
    }
    const body = calibrationOnly.value ? {} : {
      traffic_quota_bytes: Math.round(f.quota * GiB),
      overhead_factor: f.overhead_factor,
      billing_reset_day: f.billing_reset_day,
      traffic_reset_day: f.custom_traffic_reset ? f.traffic_reset_day : 0,
      billing_expire_at:
        n && f.expiry === dateInput(n.billing_expire_at)
          ? n.billing_expire_at
          : timestamp(f.expiry),
      cost_label: f.cost_label,
      ...(n?.status !== f.status && { status: f.status }),
      auto_pause_percent: f.auto_pause_percent,
      base_config_json: f.base_config_json,
    }
    const traffic = usageEdited.value ? { traffic_used_bytes: usedBytes.value } : {}
    await api(
      n ? 'admin/nodes/' + n.id : 'admin/nodes',
      n ? 'PUT' : 'POST',
      n
        ? { ...body, ...traffic }
        : {
            ...body,
            ...traffic,
            code: f.code.trim(),
            name: f.name.trim(),
            region: f.region.trim(),
            arch: f.arch,
            os_type: f.os_type,
            core_type: 'singbox',
          },
    )
    open.value = false
    await load()
  }, '节点已保存')
}
async function fetchInstallCommand(node: PhysicalNode, realm: boolean) {
  try {
    return await getNodeInstallCmd(node, realm)
  } catch (e) {
    if (!(e instanceof ApiError && e.status === 409)) throw e
    installLifetime.invalidate()
    await load()
    throw new Error(error.value ? '节点列表已变化，刷新失败，请重试' : '节点列表已变化，已自动刷新，请重新选择节点')
  }
}
async function loadCommand(node: PhysicalNode, realm: boolean) {
  const current = installLifetime.guard()
  const result = await fetchInstallCommand(node, realm)
  if (current()) {
    install.value = { node, panel_url: result.panel_url, command: nodeInstallCommand(result.command, result.node_token) }
    withRealm.value = realm
  }
}
function command(n: PhysicalNode) {
  run(() => loadCommand(n, false))
}
function toggleRealm() {
  const current = install.value
  if (!current) return
  const checked = withRealm.value
  run(async () => {
    try {
      await loadCommand(current.node, checked)
    } catch (e) {
      withRealm.value = !checked
      throw e
    }
  })
}
function copyNodeToken() {
  const value = install.value
  if (!value) return
  run(async () => {
    const current = installLifetime.guard()
    const { node_token } = await fetchInstallCommand(value.node, withRealm.value)
    if (current() && install.value === value && node_token) {
      await copyText(node_token)
      notify('节点令牌已复制')
    }
  })
}
function copyFullInstallCommand() {
  const value = install.value
  if (!value) return
  run(async () => {
    const current = installLifetime.guard()
    const result = await fetchInstallCommand(value.node, withRealm.value)
    if (current() && install.value === value && result.command && result.node_token) {
      // Validate server returned safe env-var form (never CLI --token flag).
      nodeInstallCommand(result.command, result.node_token)
      await copyText(wrapCurlBootstrap(result.command))
      notify('完整一条龙安装命令已复制（含令牌，直接粘贴执行即可）')
    }
  })
}
function openUpgrade(n: PhysicalNode) {
  upgrade.value = n
  version.value = bareVersion(globalVersion.value || n.desired_core_version)
}
function submitUpgrade() {
  const n = upgrade.value
  if (!n || !version.value.trim()) return
  run(async () => {
    await upgradeNodeCore(n.id, version.value.trim())
    upgrade.value = null
    await load()
  }, '核心升级已下发，版本将在节点上报后更新')
}
function act(n: PhysicalNode, remove = false) {
  if (remove) {
    if (!confirm('删除节点「' + n.name + '」？\n\n已连接过的节点将先进入安全退役状态，待 Agent 拉取并应用空配置后自动删除。')) return
    run(async () => {
      const res = await api<DeleteNodeResult>('admin/nodes/' + n.id, 'DELETE')
      await load()
      if (res?.retiring && !res?.deleted) {
        const message = '节点已进入安全退役状态，将在 Agent 拉取并应用空配置后自动删除；若主机已彻底失联，可使用「强制退役」。'
        retireBanner.value = `「${n.name}」：${message}`
        notify(message)
      } else {
        notify('节点已删除')
      }
    })
    return
  }
  if (confirm('清零节点流量「' + n.name + '」？')) {
    run(async () => {
      await api('admin/nodes/' + n.id + '/reset-traffic', 'POST')
      await load()
    }, '操作已完成')
  }
}
function openForceRetire(n: PhysicalNode) {
  forceRetireNode.value = n
  forceRetireConfirmed.value = false
}
function closeForceRetire() {
  forceRetireNode.value = null
  forceRetireConfirmed.value = false
}
function submitForceRetire() {
  const n = forceRetireNode.value
  if (!n || !forceRetireConfirmed.value) return
  run(async () => {
    await api<DeleteNodeResult>('admin/nodes/' + n.id + '?force=1', 'DELETE')
    closeForceRetire()
    retireBanner.value = ''
    await load()
  }, '节点已强制退役并删除，请确保宿主机已手动停止 singplane-agent / sing-box')
}
function cancelRetire(n: PhysicalNode) {
  run(async () => {
    await api('admin/nodes/' + n.id + '/cancel-retire', 'POST')
    retireBanner.value = ''
    await load()
  }, `已取消节点「${n.name}」的退役状态`)
}
</script>
<template>
  <PageHead title="物理节点" description="监测物理服务器、代理核心与 VPS 账单配额。">
    <button class="btn" :disabled="busy || !data.length" @click="openAgentUpgrade(null)">
      <ArrowUpCircle :size="16" />全量升级 Agent
    </button>
    <button class="btn primary" @click="edit()"><Plus :size="17" />添加节点</button>
  </PageHead>
  <div class="toolbar">
    <div>
      <strong>全部节点 <span class="count">{{ data.length }}</span></strong>
      <small id="node-sort-hint">{{ query ? '清空搜索后可拖动排序' : '拖动卡片可调整顺序' }}</small>
    </div>
    <label class="search"
      ><Search :size="16" /><input
        v-model="query"
        aria-label="搜索节点"
        placeholder="搜索节点或地区"
    /></label>
  </div>
  <div v-if="retireBanner" class="retire-notice" role="status">
    <CircleAlert :size="16" aria-hidden="true" />
    <span>{{ retireBanner }}</span>
    <button type="button" class="link" @click="retireBanner = ''">知道了</button>
  </div>
  <LoadState
    :loading="loading && !data.length"
    :error="error"
    :empty="!visible.length"
    :empty-text="data.length ? '没有匹配的节点' : '暂无物理节点'"
    @retry="load"
    ><div class="node-grid">
      <article v-for="(n, index) in visible" :key="n.id" class="glass node-card"
        :class="{ dragging: draggingId === n.id, 'drop-target': dropTarget === n.id, retiring: isRetiring(n) }"
        @dragover="overCard($event, n.id)" @dragleave="leaveCard" @drop="dropCard($event, index)">
        <header class="card-head">
          <div class="identity">
            <span class="flag">{{ flag(n.region, n.code) }}</span>
            <div>
              <h2>{{ n.name }}</h2>
              <small>{{ n.code.toUpperCase() }} · {{ n.region }}</small>
            </div>
          </div>
          <span class="pill" :class="isRetiring(n) ? 'amber' : n.status !== 'active' ? 'red' : n.online ? 'mint' : 'neutral'"
            ><i class="status-dot" />{{
              isRetiring(n) ? '退役中 · 等待清空配置' : n.status !== 'active' ? statuses[n.status] : n.online ? '在线' : '离线'
            }}</span
          >
          <button type="button" class="icon node-grip" :draggable="canReorder"
            :disabled="!!query || data.length < 2" :aria-disabled="!canReorder"
            :aria-label="'调整' + n.name + '的顺序'" aria-describedby="node-sort-hint"
            aria-keyshortcuts="ArrowLeft ArrowUp ArrowRight ArrowDown" :aria-expanded="moveControls === n.id && !query"
            title="拖动或用方向键排序，点击显示移动按钮" @mousedown.stop
            @click="canReorder && (moveControls = moveControls === n.id ? null : n.id)"
            @keydown="handleSortKey($event, n.id, index)" @dragstart="startDrag($event, n.id)" @dragend="endDrag">
            <GripVertical aria-hidden="true" />
          </button>
        </header>
        <div v-if="moveControls === n.id && !query" class="node-move-controls">
          <button class="btn mini" type="button" :disabled="!canReorder || index === 0"
            @click="moveNode(n.id, index - 1)"><ArrowUp :size="14" />前移</button>
          <button class="btn mini" type="button" :disabled="!canReorder || index === data.length - 1"
            @click="moveNode(n.id, index + 1)"><ArrowDown :size="14" />后移</button>
        </div>
        <div class="node-specs">
          <span><Cpu />{{ n.arch }}</span
          ><span><HardDrive />{{ n.os_type }}</span
          ><span><Activity />{{ n.endpoint_count }} 条线路</span
          ><span title="节点宿主机 TCP ESTABLISHED / UDP 活跃套接字数">TCP {{ n.online ? (n.last_tcp_conns ?? '-') : '-' }} · UDP {{ n.online ? (n.last_udp_conns ?? '-') : '-' }}</span>
        </div>
        <dl class="node-dl">
          <div>
            <dt>Agent 内存</dt>
            <dd>{{ (n.last_mem_rss_kb / 1024).toFixed(2) }} MB
              <span v-if="n.agent_version" class="pill" :class="agentPending(n) ? 'amber' : 'neutral'"
                :title="'Agent 目标 ' + (n.desired_agent_version || '跟随全网') + ' · 全网目标 ' + (globalAgentVersion || '未设置')">
                v{{ bareVersion(n.agent_version) }}
              </span>
            </dd>
          </div>
          <div>
            <dt>sing-box 核心</dt>
            <dd>{{ n.core_alive ? '运行中' : '未运行' }}
              <span class="pill" :class="pending(n) ? 'amber' : n.core_version ? 'blue' : 'neutral'"
                :title="'节点目标 ' + (n.desired_core_version || '跟随全网') + ' · 全网目标 ' + (globalVersion || '未设置')">
                {{ n.core_version ? 'sing-box v' + bareVersion(n.core_version) : '待上报' }}
              </span>
            </dd>
          </div>
          <div>
            <dt>费用</dt>
            <dd>{{ n.cost_label || '—' }}</dd>
          </div>
          <div>
            <dt>自动暂停</dt>
            <dd>{{ n.auto_pause_percent }}%</dd>
          </div>
        </dl>
        <div class="line">
          <span>VPS 配额</span><b>{{ n.used_percent.toFixed(1) }}%</b>
        </div>
        <UsageBar
          :value="n.used_percent"
          :tone="
            n.used_percent >= n.auto_pause_percent ? 'red' : n.used_percent >= 80 ? 'amber' : ''
          "
        />
        <div class="line fine">
          <span
            >{{ size(n.traffic_used_bytes) }} /
            {{ n.traffic_quota_bytes ? size(n.traffic_quota_bytes) : '不限量' }}</span
          ><span>{{
            n.traffic_reset_day > 0 && n.traffic_reset_day !== n.billing_reset_day
              ? `账单 ${n.billing_reset_day} 日 · 流量 ${n.traffic_reset_day} 日重置`
              : `每月 ${n.traffic_reset_day > 0 ? n.traffic_reset_day : n.billing_reset_day} 日重置`
          }} · 开销 {{ n.overhead_factor }}×</span>
        </div>
        <div class="heartbeat">
          <Clock3 :size="14" />心跳 {{ n.last_seen_at ? date(n.last_seen_at, true) : '尚未上报'
          }}<span v-if="n.last_error" tabindex="0" class="error-tip" :title="n.last_error"
            ><CircleAlert :size="15" />上报错误<span>{{ n.last_error }}</span></span
          >
        </div>
        <div v-if="nodeProbeList(n).length" class="node-probes" aria-label="AI 与流媒体解锁状态">
          <span
            v-for="p in nodeProbeList(n)"
            :key="p.key"
            class="pill"
            :class="p.result.status === 'ok' ? 'mint' : p.result.status === 'restricted' ? 'amber' : p.result.status === 'blocked' ? 'red' : 'neutral'"
            :title="`${p.label}: ${p.result.status}${p.result.region ? ' (' + p.result.region + ')' : ''}${p.result.latency_ms ? ' · ' + p.result.latency_ms + 'ms' : ''}${p.result.detail ? ' · ' + p.result.detail : ''}`"
          >{{ p.label }}{{ p.result.region ? ' ' + p.result.region : '' }}</span>
        </div>
        <div v-if="isRetiring(n)" class="retiring-card-banner" role="status">
          <CircleAlert :size="15" aria-hidden="true" />
          <span>已于 {{ date(n.retiring_at || 0, true) }} 发起安全退役，等待 Agent 拉取并应用空配置后自动删除；若主机已彻底失联，可使用「强制退役」。</span>
        </div>
        <footer class="node-footer">
          <template v-if="isRetiring(n)">
            <button class="btn mini" :disabled="busy" @click="cancelRetire(n)">
              <RotateCw :size="14" />取消退役
            </button>
            <button class="btn mini danger-text" :disabled="busy" @click="openForceRetire(n)">
              <Trash2 :size="14" />强制退役
            </button>
          </template>
          <template v-else>
            <button class="btn mini" :disabled="busy" @click="command(n)">
              <Terminal :size="15" />安装命令
            </button>
            <button class="btn mini" :disabled="busy" @click="openUpgrade(n)">
              <ArrowUpCircle :size="15" />核心升级
            </button>
            <button class="btn mini" :disabled="busy" @click="openAgentUpgrade(n)">
              <ArrowUpCircle :size="15" />Agent 升级
            </button>
            <button class="btn mini" :disabled="busy" @click="probeNode(n)">
              <Radar :size="15" />巡检
            </button>
            <button class="btn mini" :disabled="busy" @click="edit(n, true)">
              <SlidersHorizontal :size="15" />校准流量
            </button>
            <div class="actions">
              <button class="icon" title="编辑节点" aria-label="编辑节点" @click="edit(n)">
                <Pencil /></button
              ><button
                class="icon"
                title="重置节点流量"
                aria-label="重置节点流量"
                :disabled="busy"
                @click="act(n)"
              >
                <RotateCw /></button
              ><button
                class="icon danger-text"
                title="删除节点"
                aria-label="删除节点"
                :disabled="busy"
                @click="act(n, true)"
              >
                <Trash2 />
              </button>
            </div>
          </template>
        </footer>
      </article></div
  ></LoadState>
  <Modal v-if="open" :title="calibrationOnly ? '校准流量 · ' + editing?.name : editing ? '编辑节点' : '添加节点'" :busy="busy" @close="open = false"
    ><form @submit.prevent="save">
      <div v-if="!calibrationOnly" class="form-grid">
        <label>节点名称<input v-model="form.name" required :disabled="!!editing" /></label
        ><label
          >节点代码<input
            v-model="form.code"
            required
            :disabled="!!editing"
            placeholder="edge-1" /></label
        ><label
          >地区<input
            v-model="form.region"
            required
            :disabled="!!editing"
            placeholder="JP" /></label
        ><label
          >架构<select v-model="form.arch" :disabled="!!editing">
            <option>amd64</option>
            <option>arm64</option>
          </select></label
        ><label>操作系统<input v-model="form.os_type" required :disabled="!!editing" /></label
        ><label
          >运行状态<select v-model="form.status">
            <option
              v-for="k in ['active', 'paused_quota', 'disabled'] as const"
              :key="k"
              :value="k"
            >
              {{ statuses[k] }}
            </option>
          </select></label
        ><label
          >套餐总额度（GB，0 表示不限）<input
            v-model.number="form.quota"
            type="number"
            min="0"
            step="any"
            required /></label
        ><label
          >开销系数<input
            v-model.number="form.overhead_factor"
            type="number"
            min=".01"
            step="any"
            required /></label
        ><label
          >自动暂停阈值（%）<input
            v-model.number="form.auto_pause_percent"
            type="number"
            min="1"
            max="100"
            step="any"
            required /></label
        ><label
          >每月账单日（1–31）<input
            v-model.number="form.billing_reset_day"
            type="number"
            min="1"
            max="31"
            required /></label
        ><label>账单到期日期<input v-model="form.expiry" type="date" /></label
        ><label class="check-row full">
          <input
            v-model="form.custom_traffic_reset"
            type="checkbox"
            @change="form.custom_traffic_reset && !form.traffic_reset_day && (form.traffic_reset_day = form.billing_reset_day)"
          />
          流量重置日与账单日不一致（未勾选时默认沿用账单日：每月 {{ form.billing_reset_day || 1 }} 日重置流量）
        </label
        ><label v-if="form.custom_traffic_reset"
          >每月流量重置日（1–31）<input
            v-model.number="form.traffic_reset_day"
            type="number"
            min="1"
            max="31"
            required /></label
        ><label>费用标签<input v-model="form.cost_label" /></label
        ><label class="full"
          >基础配置 JSON<textarea
            class="mono"
            v-model="form.base_config_json"
            rows="4"
            spellcheck="false"
            required
          />
        </label>
      </div>
      <section class="traffic-calibration" aria-label="流量校准">
        <header class="calibration-head">
          <h3>本期已用流量</h3><strong>{{ usedGB.toFixed(2) }} GB</strong>
        </header>
        <div class="calibration-summary">
          <span>套餐总额度 {{ form.quota > 0 ? form.quota + ' GB' : '不限量' }}</span>
          <template v-if="form.quota > 0">
            <span>已用 {{ percentage.toFixed(2) }}%</span>
            <span>剩余 {{ Math.max(0, form.quota - usedGB).toFixed(2) }} GB</span>
          </template>
        </div>
        <input
          type="range" class="traffic-slider" aria-label="调整已用总流量"
          min="0" :max="sliderMax" :step="sliderMax < 0.1 ? sliderMax / 100 : 0.1"
          :value="Math.min(sliderMax, usedGB)" :aria-valuetext="usedGB.toFixed(2) + ' GB'"
          :style="{ '--filled': Math.min(100, 100 * usedGB / sliderMax) + '%' }"
          @input="setUsage(($event.target as HTMLInputElement).valueAsNumber)"
          @change="unlimitedMax = Math.max(1000, usedGB * 2)"
        />
        <div class="calibration-presets">
          <button
            v-for="p in (form.quota > 0 ? [0, 25, 50, 75, 80, 90] : [0])"
            :key="p" type="button" class="btn mini"
            :aria-pressed="Math.round(usedGB * GiB) === Math.round(form.quota * GiB * p / 100)"
            @click="setUsage(form.quota * p / 100, true)"
          >{{ p }}%{{ p === 0 ? '（清零）' : '' }}</button>
        </div>
        <div class="form-grid">
          <label>已用总流量（GB）<input type="number" min="0" step="0.01" required
            :value="Number(usedGB.toFixed(2))"
            @input="setUsage(($event.target as HTMLInputElement).valueAsNumber, true)" /></label>
          <label v-if="form.quota > 0">配额占比（%）<input type="number" min="0" max="100" step="0.01" required
            :value="Math.min(100, Number(percentage.toFixed(2)))"
            @input="setUsage(form.quota * Math.min(100, ($event.target as HTMLInputElement).valueAsNumber) / 100, true)" /></label>
        </div>
        <small>1 GB = 1,024³ 字节。</small>
      </section>
      <FormActions :busy="busy" @cancel="open = false" /></form
  ></Modal>
  <Modal v-if="upgrade" :title="upgrade.name + ' · 核心升级'" :busy="busy" @close="upgrade = null">
    <form @submit.prevent="submitUpgrade">
      <label>目标版本号<input v-model.trim="version" placeholder="1.14.3" required /></label>
      <p class="muted">此次升级仅下发至 {{ upgrade.name }}。节点将使用已配置的架构校验值验证下载文件。</p>
      <footer class="form-actions">
        <button class="btn" type="button" :disabled="busy" @click="upgrade = null">取消</button>
        <button class="btn primary" :disabled="busy || !version">推送升级</button>
      </footer>
    </form>
  </Modal>
  <Modal
    v-if="install"
    :title="install.node.code.toUpperCase() + ' · 一键安装命令'"
    :busy="busy"
    @close="installLifetime.invalidate"
    ><p class="help-box">支持全新 Debian / Ubuntu / Alpine 裸机：复制到新机 SSH 终端执行，将自动安装精简版 sing-box 服务与 singplane-agent，5 秒内自动同步你在面板配置的所有端口与用户。</p>
    <label class="check-row">
      <input v-model="withRealm" type="checkbox" :disabled="busy" @change="toggleRealm" />
      同时安装 Realm 中转组件（<code>--with-realm</code>）
    </label>
    <p class="help-box">点击下方 <b>「复制完整一条龙命令」</b> 会自动带入节点令牌（界面预览中已脱敏隐藏），直接粘贴到新机 root 终端回车即可完成安装（兼容 Alpine / Debian / Ubuntu）。</p>
    <p class="muted">请以 root 身份执行。</p>
    <textarea
      class="mono command"
      readonly
      :value="installCommand"
      rows="7"
      aria-label="安装命令预览（已隐藏令牌）"
    />
    <div class="line">
      <button type="button" class="btn" :disabled="busy" @click="copyNodeToken"><Copy :size="15" />仅复制令牌</button>
      <button class="btn primary" :disabled="busy" @click="copyFullInstallCommand">
        <Copy :size="16" />复制完整一条龙命令
      </button>
    </div></Modal
  >
  <Modal
    v-if="forceRetireNode"
    :title="forceRetireNode.name + ' · 强制退役'"
    :busy="busy"
    @close="closeForceRetire"
  >
    <form class="force-retire-form" @submit.prevent="submitForceRetire">
      <div class="force-retire-warning" role="alert">
        <CircleAlert :size="18" aria-hidden="true" />
        <div>
          <strong>该节点尚未确认清空本地代理配置</strong>
          <p>强制退役将立即永久删除控制端中的节点记录，此后节点即使恢复联网也无法再自动拉取空配置。您必须在宿主机上手动停止并禁用 <code>singplane-agent</code> 与 <code>sing-box</code> 服务，避免旧配置与用户凭据继续生效。</p>
        </div>
      </div>
      <label class="check-row">
        <input v-model="forceRetireConfirmed" type="checkbox" :disabled="busy" />
        我已知晓风险，并确认宿主机已停机或将手动停止 <code>singplane-agent</code> / <code>sing-box</code>
      </label>
      <footer class="form-actions">
        <button class="btn" type="button" :disabled="busy" @click="closeForceRetire">取消</button>
        <button class="btn danger-text" :disabled="busy || !forceRetireConfirmed">确认强制退役</button>
      </footer>
    </form>
  </Modal>
  <AgentUpgradeModal
    :open="agentUpgradeOpen"
    :node="agentUpgradeNode"
    :busy="busy"
    @close="agentUpgradeOpen = false"
    @done="load"
  />
</template>
<style scoped>
.node-probes {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin: 10px 0 6px;
}
.retire-notice {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 14px;
  padding: 11px 14px;
  border-radius: 13px;
  background: var(--amber-bg);
  color: var(--amber);
  font-size: 13px;
  line-height: 1.5;
}
.retire-notice .link {
  margin-left: auto;
  color: inherit;
  text-decoration: underline;
  font-size: 12px;
}
.node-card.retiring {
  border-color: color-mix(in srgb, var(--amber) 42%, var(--rim));
}
.retiring-card-banner {
  display: flex;
  align-items: flex-start;
  gap: 7px;
  margin-top: 10px;
  padding: 9px 11px;
  border-radius: 10px;
  background: var(--amber-bg);
  color: var(--amber);
  font-size: 12px;
  line-height: 1.5;
}
.retiring-card-banner svg {
  margin-top: 2px;
}
.force-retire-form {
  display: grid;
  gap: 14px;
}
.force-retire-warning {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 12px 14px;
  border-radius: 12px;
  background: var(--red-bg);
  color: var(--red);
  font-size: 13px;
  line-height: 1.55;
}
.force-retire-warning svg {
  margin-top: 2px;
}
.force-retire-warning p {
  margin-top: 4px;
}
</style>
