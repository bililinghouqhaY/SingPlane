<script setup lang="ts">
import { computed, nextTick, ref } from 'vue'
import { Plus, Search, Pencil, Trash2, Workflow, ArrowRight, Cable, GripVertical, ArrowUp, ArrowDown, Sparkles, LayoutList, Network } from 'lucide-vue-next'
import { api, ApiError, copyText, items, useResource, useAction } from '../lib/api'
import { buildEndpointPortChecklist, effectiveRelayListenPort, hostPort, normalizedRelay, relayTransport, tierFields } from '../lib/endpoints'
import type { Endpoint, PhysicalNode } from '../types'
import PageHead from '../components/PageHead.vue'
import EndpointEditor from '../components/EndpointEditor.vue'
import EndpointWizardModal from '../components/EndpointWizardModal.vue'
import EndpointTopologyCanvas from '../components/EndpointTopologyCanvas.vue'
import NodeQuickModal from '../components/NodeQuickModal.vue'
import LoadState from '../components/LoadState.vue'
import Modal from '../components/Modal.vue'
const { data, loading, error, load } = useResource(
  async () => {
    const [endpoints, nodes] = await Promise.all([
      items<Endpoint>('endpoints'),
      items<PhysicalNode>('nodes'),
    ])
    return {
      endpoints: endpoints.map(row => ({ ...row, ...normalizedRelay(row) })),
      nodes: nodes.filter(node => !node.retiring_at),
    }
  },
  { endpoints: [] as Endpoint[], nodes: [] as PhysicalNode[] },
)
const viewModeKey = 'singplane_endpoints_view_mode'
function initialViewMode(): 'list' | 'workbench' {
  try {
    return localStorage.getItem(viewModeKey) === 'workbench' ? 'workbench' : 'list'
  } catch {
    return 'list'
  }
}
const viewMode = ref<'list' | 'workbench'>(initialViewMode())
function setViewMode(mode: 'list' | 'workbench') {
  viewMode.value = mode
  try { localStorage.setItem(viewModeKey, mode) } catch { /* ignore storage errors */ }
}

const query = ref(''),
  filter = ref(''),
  open = ref(false),
  editing = ref<Endpoint | null>(null)
const wizardOpen = ref(false)
const wizardPreset = ref<{ relayNodeId: number | null; physicalNodeId: number | null }>({
  relayNodeId: null,
  physicalNodeId: null,
})
const nodeModal = ref<{ open: boolean; node: PhysicalNode | null; installOnly: boolean }>({
  open: false,
  node: null,
  installOnly: false,
})
const { run, busy } = useAction()
const checklist = ref<ReturnType<typeof buildEndpointPortChecklist> | null>(null)
const deletingEndpoint = ref<Endpoint | null>(null)
const protocols = {
  vless: { label: 'VLESS Reality', tone: 'violet' },
  hysteria2: { label: 'Hysteria 2', tone: 'blue' },
  anytls: { label: 'AnyTLS', tone: 'mint' },
}
const visible = computed(() =>
  data.value.endpoints.filter(
    (e) =>
      (!filter.value || e.protocol === filter.value) &&
      [e.name, e.physical_node_code, e.relay_node_code, e.tag_suffix, e.client_host]
        .join(' ')
        .toLowerCase()
        .includes(query.value.trim().toLowerCase()),
  ),
)
const filtered = computed(() => Boolean(query.value || filter.value))
const canReorder = computed(() =>
  !filtered.value && !loading.value && !busy.value && data.value.endpoints.length > 1,
)
const draggingId = ref<number | null>(null)
const dropTarget = ref<number | null>(null)
const moveControls = ref<number | null>(null)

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
  const card = event.currentTarget as HTMLElement
  if (!(event.relatedTarget instanceof Node && card.contains(event.relatedTarget))) {
    dropTarget.value = null
  }
}
function moveEndpoint(id: number, to: number, handle?: HTMLElement) {
  const previous = data.value.endpoints
  const from = previous.findIndex(endpoint => endpoint.id === id)
  if (!canReorder.value || from < 0 || to < 0 || to >= previous.length || from === to) return
  const next = [...previous]
  next.splice(from, 1)
  next.splice(to, 0, previous[from])
  run(async () => {
    data.value.endpoints = next.map((endpoint, index) => ({ ...endpoint, sort_order: (index + 1) * 10 }))
    if (handle) await nextTick(() => handle.focus())
    try {
      await api('admin/endpoints/reorder', 'POST', { ids: next.map(endpoint => endpoint.id) })
    } catch (err) {
      data.value.endpoints = previous
      await load()
      if (err instanceof ApiError && err.status === 409) {
        throw new Error(error.value ? '线路列表已变化，刷新失败，请重试' : '线路列表已变化，已自动刷新，请重新排序')
      }
      throw err
    }
  }, '线路顺序已保存')
}
function dropCard(event: DragEvent, index: number) {
  const id = draggingId.value
  if (id === null) return
  event.preventDefault()
  endDrag()
  moveEndpoint(id, index)
}
function handleSortKey(event: KeyboardEvent, id: number, index: number) {
  const earlier = event.key === 'ArrowLeft' || event.key === 'ArrowUp'
  if (!earlier && event.key !== 'ArrowRight' && event.key !== 'ArrowDown') return
  event.preventDefault()
  moveEndpoint(id, index + (earlier ? -1 : 1), event.currentTarget as HTMLElement)
}
function edit(row: Endpoint | null = null) {
  editing.value = row
  open.value = true
}
function openWizard(preset?: { relayNodeId: number | null; physicalNodeId: number | null }) {
  wizardPreset.value = preset ?? { relayNodeId: null, physicalNodeId: null }
  wizardOpen.value = true
}
function openNodeModal(node: PhysicalNode | null = null, installOnly = false) {
  nodeModal.value = { open: true, node, installOnly }
}
function closeNodeModal() {
  nodeModal.value = { open: false, node: null, installOnly: false }
}
function toggle(row: Endpoint, key: 'enabled' | 'allow_normal' | 'allow_silver' | 'allow_gold') {
  run(async () => {
    await api('admin/endpoints/' + row.id, 'PUT', { [key]: !row[key] })
    await load()
  }, '线路权限已更新')
}
function remove(row: Endpoint) {
  deletingEndpoint.value = row
}
function confirmRemove() {
  const row = deletingEndpoint.value
  if (!row) return
  run(async () => {
    await api('admin/endpoints/' + row.id, 'DELETE')
    deletingEndpoint.value = null
    await load()
  }, '线路已删除')
}
function saved(guide: ReturnType<typeof buildEndpointPortChecklist>) {
  open.value = false
  checklist.value = guide
  load()
}
function copyChecklist() {
  const guide = checklist.value
  if (guide) run(() => copyText(guide.copyText), '已复制放行清单')
}
</script>
<template>
  <PageHead title="线路与中转" description="管理节点间的中转关系、入站参数与订阅可见性。">
    <div class="head-controls">
      <div class="view-switch" role="tablist" aria-label="视图切换">
        <button
          type="button"
          role="tab"
          :aria-selected="viewMode === 'list'"
          :class="{ active: viewMode === 'list' }"
          @click="setViewMode('list')"
        >
          <LayoutList :size="15" />列表视图
        </button>
        <button
          type="button"
          role="tab"
          :aria-selected="viewMode === 'workbench'"
          :class="{ active: viewMode === 'workbench' }"
          @click="setViewMode('workbench')"
        >
          <Network :size="15" />节点工作台
        </button>
      </div>
      <button class="btn primary" :disabled="!data.nodes.length || loading || busy" @click="openWizard()">
        <Sparkles :size="16" />向导创建
      </button>
      <button class="btn ghost" :disabled="!data.nodes.length || loading || busy" @click="edit()">
        <Plus :size="16" />高级创建
      </button>
    </div>
  </PageHead>

  <Transition name="view-swap" mode="out-in">
    <EndpointTopologyCanvas
      v-if="viewMode === 'workbench'"
      key="workbench"
      :nodes="data.nodes"
      :endpoints="data.endpoints"
      :busy="busy"
      @connect="openWizard($event)"
      @create-wizard="openWizard()"
      @create-node="openNodeModal(null, false)"
      @edit-node="openNodeModal($event, false)"
      @install-node="openNodeModal($event, true)"
      @edit="edit($event)"
      @port-guide="checklist = buildEndpointPortChecklist($event, data.nodes)"
      @remove="remove($event)"
    />
    <section v-else key="list" class="glass panel">
    <header class="card-head wrap">
      <div class="card-title">
        <Workflow :size="19" />
        <h2>线路矩阵</h2>
        <span class="count">{{ data.endpoints.length }}</span>
      </div>
      <div class="filters">
        <label class="search"
          ><Search :size="16" /><input
            v-model="query"
            aria-label="搜索线路"
            placeholder="搜索线路或节点" /></label
        ><select v-model="filter" aria-label="筛选协议">
          <option value="">全部协议</option>
          <option v-for="(protocol, key) in protocols" :key="key" :value="key">{{ protocol.label }}</option>
        </select>
      </div>
    </header>
    <small id="endpoint-sort-hint" class="muted">
      {{ filtered ? '清空搜索或协议筛选后可拖动调整线路顺序' : '拖动线路手柄或使用方向键调整顺序' }}
    </small>
    <LoadState
      :loading="loading"
      :error="error"
      :empty="!visible.length"
      :empty-text="
        data.endpoints.length
          ? '没有匹配的线路'
          : data.nodes.length
            ? '暂无订阅线路'
            : '请先添加物理节点，再创建订阅线路'
      "
      @retry="load"
      ><div class="endpoint-list">
        <article v-for="(e, index) in visible" :key="e.id" class="endpoint"
          :class="{ dragging: draggingId === e.id, 'drop-target': dropTarget === e.id }"
          @dragover="overCard($event, e.id)" @dragleave="leaveCard" @drop="dropCard($event, index)">
          <div class="endpoint-top">
            <div class="identity">
              <span class="tile" :class="protocols[e.protocol]?.tone"
                ><Cable :size="19"
              /></span>
              <div>
                <h3>{{ e.name }}</h3>
                <small>{{ e.inbound_tag }} · #{{ e.tag_suffix }}</small>
              </div>
            </div>
            <span class="pill" :class="protocols[e.protocol]?.tone">{{
              protocols[e.protocol]?.label ?? e.protocol
            }}</span>
            <div class="endpoint-actions">
              <button type="button" class="btn mini" :aria-label="e.name + '的端口指引'"
                @click="checklist = buildEndpointPortChecklist(e, data.nodes)">端口指引</button>
              <button type="button" class="icon node-grip" :draggable="canReorder"
                :disabled="filtered || data.endpoints.length < 2" :aria-disabled="!canReorder"
                :aria-label="'调整' + e.name + '的顺序'" aria-describedby="endpoint-sort-hint"
                aria-keyshortcuts="ArrowLeft ArrowUp ArrowRight ArrowDown"
                :aria-expanded="moveControls === e.id && !filtered"
                title="拖动或用方向键排序，点击显示移动按钮" @mousedown.stop
                @click="canReorder && (moveControls = moveControls === e.id ? null : e.id)"
                @keydown="handleSortKey($event, e.id, index)" @dragstart="startDrag($event, e.id)" @dragend="endDrag">
                <GripVertical aria-hidden="true" />
              </button>
              <button
                class="switch"
                role="switch"
                :aria-checked="!!e.enabled"
                :aria-label="'启用 ' + e.name"
                :disabled="busy"
                @click="toggle(e, 'enabled')"
              >
                <i /></button
              ><button class="icon" aria-label="编辑线路" title="编辑线路" :disabled="busy" @click="edit(e)">
                <Pencil /></button
              ><button
                class="icon danger-text"
                aria-label="删除线路"
                title="删除线路"
                :disabled="busy"
                @click="remove(e)"
              >
                <Trash2 />
              </button>
            </div>
          </div>
          <div v-if="moveControls === e.id && !filtered" class="node-move-controls">
            <button type="button" class="btn mini" :disabled="!canReorder || index === 0"
              @click="moveEndpoint(e.id, index - 1)"><ArrowUp :size="14" />上移</button>
            <button type="button" class="btn mini" :disabled="!canReorder || index === data.endpoints.length - 1"
              @click="moveEndpoint(e.id, index + 1)"><ArrowDown :size="14" />下移</button>
          </div>
          <div class="endpoint-detail">
            <div>
              <small>中转路径</small>
              <b class="route">
                {{ e.relay_node_code ? e.relay_node_code.toUpperCase() + ' 中转' : '直连' }}
                <span v-if="e.relay_managed" class="pill mint"
                  :title="hostPort(e.relay_node_code?.toUpperCase() || '', effectiveRelayListenPort(e)) + ' → ' + hostPort(e.relay_target_host || '', e.relay_target_port || e.listen_port) + ' · ' + relayTransport(e.protocol)">自动转发</span>
                <ArrowRight :size="14" />{{ e.physical_node_code.toUpperCase() }}
              </b>
            </div>
            <div>
              <small>内部监听</small><code>{{ e.listen_addr }} · {{ e.listen_port }}</code>
            </div>
            <div>
              <small>客户端地址</small><code>{{ e.client_host }}:{{ e.client_port }}</code>
            </div>
            <div>
              <small>计费倍率</small
              ><b
                >{{
                  Number.isInteger(e.rate_multiplier)
                    ? e.rate_multiplier.toFixed(1)
                    : e.rate_multiplier
                }}×</b
              >
            </div>
            <div>
              <small>订阅可见性</small>
              <div class="tier-buttons">
                <button
                  v-for="t in tierFields"
                  :key="t.key"
                  :aria-label="e.name + ' · ' + t.label"
                  :aria-pressed="!!e[t.key]"
                  :disabled="busy"
                  @click="toggle(e, t.key)"
                >
                  {{ t.label }}
                </button>
              </div>
            </div>
          </div>
        </article>
      </div></LoadState
    >
  </section>
  </Transition>
  <EndpointEditor
    v-if="open"
    :row="editing"
    :nodes="data.nodes"
    @close="open = false"
    @saved="saved"
  />
  <EndpointWizardModal
    v-if="wizardOpen"
    :nodes="data.nodes"
    :endpoints="data.endpoints"
    :initial-relay-node-id="wizardPreset.relayNodeId"
    :initial-physical-node-id="wizardPreset.physicalNodeId"
    @close="wizardOpen = false"
    @saved="load()"
  />
  <NodeQuickModal
    v-if="nodeModal.open"
    :node="nodeModal.node"
    :install-only="nodeModal.installOnly"
    @close="closeNodeModal"
    @saved="load()"
  />
  <Modal v-if="deletingEndpoint" title="确认删除线路" @close="deletingEndpoint = null">
    <div class="delete-confirm">
      <p>
        确定要永久删除线路 <strong>「{{ deletingEndpoint.name }}」</strong> 吗？
      </p>
      <div class="delete-summary">
        <div>
          <small>路径</small>
          <b>
            {{ deletingEndpoint.relay_node_code ? deletingEndpoint.relay_node_code.toUpperCase() + ' 中转' : '直连' }}
            → {{ deletingEndpoint.physical_node_code.toUpperCase() }}
          </b>
        </div>
        <div>
          <small>客户端入口</small>
          <code>{{ deletingEndpoint.client_host }}:{{ deletingEndpoint.client_port }}</code>
        </div>
      </div>
      <p class="fine">
        删除后该线路会立即从用户订阅移除，并在 1 分钟内自动从对应节点撤回入站（若开启自动转发，也会同步释放中转机转发端口）。
      </p>
      <div class="form-actions">
        <button type="button" class="btn ghost" :disabled="busy" @click="deletingEndpoint = null">取消</button>
        <button type="button" class="btn danger" :disabled="busy" @click="confirmRemove">确认删除线路</button>
      </div>
    </div>
  </Modal>
  <Modal v-if="checklist" title="防火墙 / NAT 端口放行指引" @close="checklist = null">
    <h3>{{ checklist.name }}</h3>
    <ol class="port-steps">
      <li v-for="step in checklist.steps" :key="step.node">
        <strong>{{ step.node }}</strong>
        <p>{{ step.action }}</p>
        <p class="fine">{{ step.detail }}</p>
      </li>
    </ol>
    <div class="form-actions">
      <button type="button" class="btn" :disabled="busy" @click="copyChecklist">复制放行清单</button>
      <button type="button" class="btn primary" @click="checklist = null">我知道了</button>
    </div>
  </Modal>
</template>

<style scoped>
.head-controls {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.view-switch {
  display: inline-flex;
  align-items: center;
  padding: 3px;
  border-radius: 12px;
  background: color-mix(in srgb, var(--ink) 6%, transparent);
  border: 1px solid var(--line);
}
.view-switch button {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 6px 12px;
  border: 0;
  border-radius: 9px;
  background: transparent;
  color: var(--muted);
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
  transition: background-color 180ms cubic-bezier(0.22, 1, 0.36, 1),
    color 180ms cubic-bezier(0.22, 1, 0.36, 1),
    box-shadow 180ms cubic-bezier(0.22, 1, 0.36, 1);
}
.view-switch button:hover {
  color: var(--ink);
}
.view-switch button.active {
  background: var(--surface, #fff);
  color: var(--ink);
  box-shadow: 0 2px 8px rgba(15, 23, 42, 0.1);
}
.view-swap-enter-active,
.view-swap-leave-active {
  transition: opacity 200ms cubic-bezier(0.22, 1, 0.36, 1),
    transform 200ms cubic-bezier(0.22, 1, 0.36, 1);
}
.view-swap-enter-from {
  opacity: 0;
  transform: translateY(6px);
}
.view-swap-leave-to {
  opacity: 0;
  transform: translateY(-4px);
}
.delete-confirm {
  display: grid;
  gap: 14px;
}
.delete-confirm p {
  margin: 0;
}
.delete-summary {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: 10px;
  padding: 10px 12px;
  border-radius: 12px;
  background: color-mix(in srgb, var(--danger, #e11d48) 7%, transparent);
  border: 1px solid color-mix(in srgb, var(--danger, #e11d48) 22%, transparent);
}
.delete-summary small {
  display: block;
  color: var(--muted);
  margin-bottom: 2px;
}
.port-steps {
  display: grid;
  gap: 16px;
  list-style: decimal;
  padding-inline-start: 1.5em;
  margin-block: 16px;
  overflow-wrap: anywhere;
}
.port-steps p {
  margin: 4px 0 0;
}
#endpoint-sort-hint {
  display: block;
  margin-bottom: 12px;
}
.endpoint.dragging {
  opacity: 0.55;
}
.endpoint.drop-target {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}
</style>
