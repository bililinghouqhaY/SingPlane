<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, shallowRef, useId, watch } from 'vue'
import { Cable, Group, GitBranch, Maximize2, MapPin, Minus, Network, PanelLeftClose, PanelLeftOpen, Pencil, Plus, Radio, Redo2, Save, Search, Server, Terminal, Trash2, TriangleAlert, Undo2, Waypoints, Workflow, X, Zap } from 'lucide-vue-next'
import Modal from './Modal.vue'
import { notify } from '../lib/api'
import type { Endpoint, PhysicalNode } from '../types'
import { effectiveRelayListenPort, hostPort, protocolLabel, protocolTone, relayTransport } from '../lib/endpoints'

const props = defineProps<{
  nodes: PhysicalNode[]
  endpoints: Endpoint[]
  busy?: boolean
}>()
const emit = defineEmits<{
  connect: [payload: { relayNodeId: number | null; physicalNodeId: number }]
  edit: [endpoint: Endpoint]
  portGuide: [endpoint: Endpoint]
  remove: [endpoint: Endpoint]
  createNode: []
  editNode: [node: PhysicalNode]
  installNode: [node: PhysicalNode]
  createWizard: []
}>()

type NodeId = string
type Point = { x: number; y: number }
type Card = Point & { id: string; nodeId: number }
type Binding = { relayCardId?: string; targetCardId: string }
const colors = ['indigo', 'emerald', 'sky', 'amber', 'rose', 'slate'] as const
type GroupColor = typeof colors[number]
type Section = Point & { id: string; title: string; color: GroupColor; width: number; height: number }
interface Board {
  cards: Card[]
  edgeBindings: Record<number, Binding>
  groups: Section[]
  camera: { pan: Point; zoom: number; fit: boolean } | null
}
type Mode = 'relay' | 'direct'
const storageKeys = { relay: 'singplane_topology_board_v4_relay', direct: 'singplane_topology_board_v4_direct' }
function emptyBoard(): Board {
  return { cards: [], edgeBindings: {}, groups: [], camera: null }
}
const boards = { relay: shallowRef(emptyBoard()), direct: shallowRef(emptyBoard()) }
const modes = ['relay', 'direct'] as const
function createHistory() {
  return {
    savedSnapshot: shallowRef(emptyBoard()),
    undoStack: shallowRef<Board[]>([]),
    redoStack: shallowRef<Board[]>([]),
  }
}
const histories = { relay: createHistory(), direct: createHistory() }
const boardId = useId()
const mode = ref<Mode>('direct')
const board = computed(() => boards[mode.value].value)
const history = computed(() => histories[mode.value])
const historyLimit = 30
let ready = false
let pickedMode = false
type Pending = Binding & { relayNodeId: number | null; physicalNodeId: number; known: Set<number> }
const pending: Partial<Record<Mode, Pending>> = {}
const nodeMap = computed(() => new Map(props.nodes.map(node => [node.id, node])))
const cardsById = computed(() => new Map(board.value.cards.map(card => [card.id, card])))
const editingGroup = ref<string | null>(null)
const groupTitle = ref('')
const previewGroup = shallowRef<{ frame: Section; offset: Point; members: Set<string> } | null>(null)
const groups = computed(() => board.value.groups.map(g => previewGroup.value?.frame.id === g.id ? previewGroup.value.frame : g))
const dragFormat = 'application/x-singplane-physical-node'
const cardWidth = 244
const cardHeight = 148
const relayStep = 180
const gridStep = 190
const badgeWidth = 152
const badgeHeight = 42
const viewport = ref<HTMLElement | null>(null)
const scene = ref<HTMLElement | null>(null)
const zoom = ref(1)
const pan = shallowRef<Point>({ x: 0, y: 0 })
const spaceHeld = ref(false)
const panning = ref(false)
const pointerInside = ref(false)
let followingFit = true
let cameraFrame = 0
let resizeObserver: ResizeObserver | undefined
const libraryOpen = ref(true)
const libraryQuery = ref('')
const paletteDrag = ref<number | null>(null)
const arrival = ref<string | null>(null)
let arrivalTimer: number | undefined
const libraryNodes = computed(() => {
  const query = libraryQuery.value.trim().toLocaleLowerCase()
  return props.nodes.filter(node => [node.code, node.name, node.region].join(' ').toLocaleLowerCase().includes(query))
})
const moving = shallowRef<{ id: NodeId; point: Point } | null>(null)
const source = ref<NodeId | null>(null)
const cursor = shallowRef<Point | null>(null)
const hoverId = ref<string | null>(null)
const focusedNodeId = ref<string | null>(null)
const focusedEndpointId = ref<number | null>(null)
const enabledCount = computed(() => props.endpoints.filter(endpoint => endpoint.enabled).length)
const onlineCount = computed(() => props.nodes.filter(node => node.online).length)
const directCount = computed(() => props.endpoints.filter(endpoint => endpoint.relay_node_id == null).length)
const managedRelayCount = computed(() => props.endpoints.filter(endpoint => endpoint.relay_node_id != null && endpoint.relay_managed).length)

function nodeIssue(node: PhysicalNode) {
  if (node.status === 'disabled') return '已停用'
  if (node.status === 'paused_quota') return '已暂停'
  return node.online ? '' : '离线'
}
const nodeIssues = computed(() => new Map(props.nodes.map(node => [node.id, nodeIssue(node)])))
const issueCount = computed(() => [...nodeIssues.value.values()].filter(Boolean).length + props.endpoints.length - enabledCount.value)
const endpointIssues = computed(() => new Map(props.endpoints.map(endpoint => {
  const landing = nodeIssues.value.get(endpoint.physical_node_id)
  const relay = endpoint.relay_node_id == null ? '' : nodeIssues.value.get(endpoint.relay_node_id)
  return [endpoint.id, endpoint.enabled ? landing || relay || '' : '已停用']
})))

function endpointsFor(which: Mode) {
  return props.endpoints.filter(e => (e.relay_node_id != null) === (which === 'relay'))
}
const relayCount = computed(() => props.endpoints.length - directCount.value)
const visibleEndpoints = computed(() => endpointsFor(mode.value))
const routeByCard = computed(() => {
  const result = new Map<string, Endpoint>()
  for (const endpoint of visibleEndpoints.value) {
    const binding = board.value.edgeBindings[endpoint.id]
    if (!binding) continue
    result.set(binding.targetCardId, endpoint)
    if (binding.relayCardId) result.set(binding.relayCardId, endpoint)
  }
  return result
})
const focusedRoute = computed(() => {
  if (moving.value || source.value || previewGroup.value) return null
  return focusedEndpointId.value ?? routeByCard.value.get(focusedNodeId.value ?? '')?.id ?? null
})
function nodeEmphasis(id: string) {
  const route = focusedRoute.value
  return { related: route !== null && routeByCard.value.get(id)?.id === route,
    dimmed: route !== null && routeByCard.value.get(id)?.id !== route }
}
function routeEmphasis(id: number) {
  const route = focusedRoute.value
  return { related: route === id, dimmed: route !== null && route !== id, inactive: !!endpointIssues.value.get(id) }
}
function focusItem(node: string | null = null, endpoint: number | null = null) {
  if (drag || source.value !== null) return
  focusedNodeId.value = node
  focusedEndpointId.value = endpoint
}
const canvasCards = computed(() => board.value.cards.flatMap(card => {
  const node = nodeMap.value.get(card.nodeId)
  const endpoint = routeByCard.value.get(card.id)
  const isEntry = !!endpoint && board.value.edgeBindings[endpoint.id]?.relayCardId === card.id
  return node ? [{ card, node, endpoint, isEntry }] : []
}))
const instanceCounts = computed(() => {
  const count = new Map<number, number>()
  for (const { card } of canvasCards.value) count.set(card.nodeId, (count.get(card.nodeId) ?? 0) + 1)
  return count
})
const layout = computed(() => new Map(canvasCards.value.map(({ card }) => [card.id, card])))
// Snapshots share immutable cards and groups. Navigation is saved with a layout,
// but panning and zooming do not create edits or move the undo cursor.
function layoutSignature(b: Board) {
  return JSON.stringify([b.cards, b.edgeBindings, b.groups])
}
const hasUnsavedChanges = computed(() => layoutSignature(board.value) !== layoutSignature(history.value.savedSnapshot.value))
function editBoard(next: Board) {
  const prev = board.value
  if (layoutSignature(next) === layoutSignature(prev)) return
  const { undoStack, redoStack } = history.value
  undoStack.value = [...undoStack.value.slice(1 - historyLimit), prev]
  redoStack.value = []
  boards[mode.value].value = next
}
function travel(direction: 'undo' | 'redo') {
  const { undoStack, redoStack } = history.value
  const from = direction === 'undo' ? undoStack : redoStack
  const to = direction === 'undo' ? redoStack : undoStack
  const target = from.value.at(-1)
  if (!target) return
  abort()
  closeMenu()
  to.value = [...to.value.slice(1 - historyLimit), board.value]
  from.value = from.value.slice(0, -1)
  boards[mode.value].value = { ...target, camera: currentCamera() }
}
function saveBoard() {
  const next = { ...board.value, camera: currentCamera() }
  try {
    localStorage.setItem(storageKeys[mode.value], JSON.stringify(next))
  } catch {
    notify('保存失败，请检查浏览器存储后重试。', true)
    return
  }
  boards[mode.value].value = next
  history.value.savedSnapshot.value = next
  notify('画布布局已保存')
}
function stored(key: string): unknown {
  try { return JSON.parse(localStorage.getItem(key) ?? 'null') } catch { return null }
}
function record(v: unknown): v is Record<string, unknown> { return typeof v === 'object' && v !== null }
function point(v: unknown): v is Point & Record<string, unknown> { return record(v) && Number.isFinite(v.x) && Number.isFinite(v.y) }
const MAX_COORD = 100_000
const MAX_SAVED_CARDS = 500
const MAX_SAVED_GROUPS = 100
function clampCoord(n: number) { return Math.max(-MAX_COORD, Math.min(MAX_COORD, n)) }
function loadBoard(which: Mode): Board | null {
  const raw = stored(storageKeys[which])
  if (!record(raw) || !Array.isArray(raw.cards)) return null
  const result = emptyBoard()
  const ids = new Set<string>()
  for (const c of (raw.cards as unknown[]).slice(0, MAX_SAVED_CARDS)) {
    if (!record(c) || !point(c) || typeof c.id !== 'string' || !c.id.startsWith('card-') || ids.has(c.id) || !Number.isSafeInteger(c.nodeId)) continue
    result.cards.push({ id: c.id, nodeId: c.nodeId as number, x: clampCoord(c.x), y: clampCoord(c.y) }); ids.add(c.id)
  }
  const camera = raw.camera
  if (record(camera) && point(camera.pan) && typeof camera.zoom === 'number' && camera.zoom > 0 && camera.zoom <= 2)
    result.camera = { pan: { x: clampCoord(camera.pan.x), y: clampCoord(camera.pan.y) }, zoom: camera.zoom, fit: camera.fit === true }
  if (record(raw.edgeBindings)) for (const [key, b] of Object.entries(raw.edgeBindings)) {
    if (!/^\d+$/.test(key) || !record(b) || typeof b.targetCardId !== 'string') continue
    result.edgeBindings[Number(key)] = { targetCardId: b.targetCardId, relayCardId: typeof b.relayCardId === 'string' ? b.relayCardId : undefined }
  }
  if (Array.isArray(raw.groups)) for (const g of (raw.groups as unknown[]).slice(0, MAX_SAVED_GROUPS)) {
    if (!record(g) || !point(g) || typeof g.id !== 'string' || ids.has(g.id) || typeof g.title !== 'string' ||
        typeof g.width !== 'number' || !Number.isFinite(g.width) || typeof g.height !== 'number' || !Number.isFinite(g.height) ||
        !colors.includes(g.color as GroupColor)) continue
    result.groups.push({
      id: g.id,
      title: g.title.slice(0, 120),
      color: g.color as GroupColor,
      x: clampCoord(g.x),
      y: clampCoord(g.y),
      width: Math.min(20_000, Math.max(240, g.width)),
      height: Math.min(20_000, Math.max(170, g.height)),
    }); ids.add(g.id)
  }
  return result
}

function gridPoint(index: number): Point {
  return { x: 80 + index % 3 * 310, y: 60 + Math.floor(index / 3) * gridStep }
}
function rowPoints(which: Mode, index: number): Point[] {
  if (which === 'direct') return [gridPoint(index)]
  const y = 60 + index * relayStep
  return [{ x: 80, y }, { x: 580, y }]
}
function reconcile(which: Mode, before: Board, arrange = false, request?: Pending): Board {
  if (!props.nodes.length) return before
  const endpoints = endpointsFor(which)
  const existing = new Map(before.cards.map(c => [c.id, c]))
  const manual = before.cards.filter(c => c.id.startsWith('card-copy-') && nodeMap.value.has(c.nodeId))
  const occupied = arrange ? [] : before.cards.filter(c => nodeMap.value.has(c.nodeId))
  const cards: Card[] = []
  const assigned = new Set<string>()
  const edgeBindings: Record<number, Binding> = {}
  let index = 0
  for (const e of endpoints) {
    if (!nodeMap.value.has(e.physical_node_id) || (e.relay_node_id != null && !nodeMap.value.has(e.relay_node_id))) continue
    let binding = before.edgeBindings[e.id]
    if (request && !request.known.has(e.id) && request.relayNodeId === e.relay_node_id &&
        request.physicalNodeId === e.physical_node_id && existing.has(request.targetCardId) &&
        (!request.relayCardId || existing.has(request.relayCardId))) {
      binding = request
      request = undefined
    }
    function slot(nodeId: number, role: string, saved?: string) {
      const canonical = 'card-' + e.id + '-' + role
      const reusable = saved && (saved === canonical || saved.startsWith('card-copy-')) &&
        !assigned.has(saved) && (!existing.has(saved) || existing.get(saved)?.nodeId === nodeId)
      const id = reusable ? saved : canonical
      assigned.add(id)
      return { id, nodeId }
    }
    const slots = []
    if (e.relay_node_id != null) slots.push(slot(e.relay_node_id, 'entry', binding?.relayCardId))
    const landing = slot(e.physical_node_id, 'target', binding?.targetCardId)
    slots.push(landing)
    edgeBindings[e.id] = { targetCardId: landing.id, relayCardId: slots.length === 2 ? slots[0].id : undefined }
    let points = rowPoints(which, index++)
    const missing = slots.map(slot => !existing.has(slot.id))
    // Repair a missing half next to its surviving partner, even after a manual move.
    if (!arrange && slots.length === 2 && missing[0] !== missing[1]) {
      const partner = existing.get(slots[missing[0] ? 1 : 0].id)!
      const left = partner.x - (missing[0] ? 500 : 0)
      points = [{ x: left, y: partner.y }, { x: left + 500, y: partner.y }]
    }
    const collides = () => points.some((p, i) => missing[i] && occupied.some(c =>
      Math.abs(p.x - c.x) < cardWidth + 12 && Math.abs(p.y - c.y) < cardHeight + 12))
    let guard = 0
    while (!arrange && missing.some(Boolean) && collides() && guard++ < 10_000) {
      points = missing.every(Boolean) ? rowPoints(which, index++) : points.map(p => ({ x: p.x, y: p.y + relayStep }))
    }
    slots.forEach((s, i) => {
      const saved = existing.get(s.id)
      const card = { ...s, ...(saved && !arrange ? { x: saved.x, y: saved.y } : points[i]) }
      cards.push(card)
      if (!saved) occupied.push(card)
    })
  }
  const bottom = Math.max(60, ...cards.map(c => c.y + gridStep))
  manual.filter(c => !assigned.has(c.id)).forEach((c, i) => {
    const p = gridPoint(i)
    cards.push(arrange ? { ...c, x: p.x, y: p.y - 60 + bottom } : c)
  })
  return { ...before, cards, edgeBindings }
}

type Confirmation = { kind: 'draft' | 'group'; id: string; label: string } | { kind: 'discard' }
const confirmation = shallowRef<Confirmation | null>(null)
function confirmAction() {
  const action = confirmation.value
  confirmation.value = null
  if (!action) return
  const prev = board.value
  if (action.kind === 'draft') {
    // Recheck at confirmation time: a wizard or a refresh may have bound this draft.
    if (routeByCard.value.has(action.id)) return
    if (source.value === action.id) abort()
    editBoard({ ...prev, cards: prev.cards.filter(c => c.id !== action.id) })
  } else if (action.kind === 'group') {
    editBoard({ ...prev, groups: prev.groups.filter(g => g.id !== action.id) })
  } else {
    abort()
    closeMenu()
    editBoard(history.value.savedSnapshot.value)
    restoreCamera()
  }
}
function position(id: NodeId): Point {
  if (moving.value?.id === id) return moving.value.point
  const p = layout.value.get(id)!
  const g = previewGroup.value
  return g?.members.has(id) ? { x: p.x + g.offset.x, y: p.y + g.offset.y } : p
}
function positioned(p: Point) {
  return { left: p.x + 'px', top: p.y + 'px' }
}
function handle(id: NodeId, output: boolean): Point {
  const p = position(id)
  return { x: p.x + (output ? cardWidth : 0), y: p.y + cardHeight / 2 }
}

function curve(a: Point, b: Point) {
  const reach = Math.max(42, Math.min(240, Math.abs(b.x - a.x) * .48))
  const x1 = a.x + reach, x2 = b.x - reach
  return {
    d: `M ${a.x} ${a.y} C ${x1} ${a.y}, ${x2} ${b.y}, ${b.x} ${b.y}`,
    mid: { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 },
  }
}

const relayEdges = computed(() => {
  if (mode.value === 'direct') return []
  return visibleEndpoints.value.flatMap(endpoint => {
    const b = board.value.edgeBindings[endpoint.id]
    if (!b?.relayCardId || !layout.value.has(b.relayCardId) || !layout.value.has(b.targetCardId)) return []
    const start = handle(b.relayCardId, true), end = handle(b.targetCardId, false)
    const path = curve(start, end)
    const port = effectiveRelayListenPort(endpoint)
    const title = [endpoint.name, protocolLabel(endpoint.protocol), hostPort(endpoint.client_host, endpoint.client_port),
      port + '/' + relayTransport(endpoint.protocol), endpoint.relay_managed ? '自动转发' : 'Realm',
      endpointIssues.value.get(endpoint.id)].filter(Boolean).join(' · ')
    return [{ endpoint, d: path.d, label: path.mid, title, port }]
  })
})

function canvasPoint(event: MouseEvent): Point {
  const rect = viewport.value!.getBoundingClientRect()
  return { x: (event.clientX - rect.left - pan.value.x) / zoom.value, y: (event.clientY - rect.top - pan.value.y) / zoom.value }
}
function nearCenter(): Point {
  const v = viewport.value!
  const x = (v.clientWidth / 2 - pan.value.x) / zoom.value - cardWidth / 2
  let y = (v.clientHeight / 2 - pan.value.y) / zoom.value - cardHeight / 2
  for (const [, p] of [...layout.value].sort((a, b) => a[1].y - b[1].y)) {
    if (x < p.x + cardWidth + 12 && x + cardWidth + 12 > p.x &&
        y < p.y + cardHeight + 12 && y + cardHeight + 12 > p.y) y = p.y + cardHeight + 16
  }
  return { x, y }
}
function newId(prefix: string) {
  return prefix + '-' + (globalThis.crypto?.randomUUID?.() ?? Date.now().toString(36) + Math.random().toString(36).slice(2))
}
async function placeFromLibrary(nodeId: number, drop?: Point) {
  if (!nodeMap.value.has(nodeId)) return
  interruptCamera()
  const prev = board.value
  const card: Card = { id: newId('card-copy'), nodeId, ...(drop ?? nearCenter()) }
  editBoard({ ...prev, cards: [...prev.cards, card] })
  await highlightCard(card.id, !drop)
}
async function highlightCard(id: string, center: boolean) {
  focusItem()
  window.clearTimeout(arrivalTimer)
  await nextTick()
  if (center) reveal(id, true)
  arrival.value = id
  arrivalTimer = window.setTimeout(() => { arrival.value = null }, 1100)
}
function locateFromLibrary(nodeId: number) {
  const existing = canvasCards.value.find(({ card }) => card.nodeId === nodeId)
  if (existing) highlightCard(existing.card.id, true)
  else placeFromLibrary(nodeId)
}
function createGroup() {
  const v = viewport.value
  if (!v) return
  interruptCamera()
  const prev = board.value
  let n = 1
  while (prev.groups.some(g => g.title === '分组 ' + n)) n++
  const frame: Section = { id: newId('group'), title: '分组 ' + n, color: 'indigo',
    x: (v.clientWidth / 2 - pan.value.x) / zoom.value - 180, y: (v.clientHeight / 2 - pan.value.y) / zoom.value - 130,
    width: 360, height: 260 }
  editBoard({ ...prev, groups: [...prev.groups, frame] })
}
function setGroup(id: string, update: Partial<Section>) {
  editBoard({ ...board.value, groups: board.value.groups.map(g => g.id === id ? { ...g, ...update } : g) })
}
function renameGroup(g: Section) {
  groupTitle.value = g.title
  editingGroup.value = g.id
  nextTick(() => scene.value?.querySelector<HTMLInputElement>('.group-rename')?.select())
}
function finishRename(id: string) {
  if (editingGroup.value !== id) return
  editingGroup.value = null
  if (groupTitle.value.trim()) setGroup(id, { title: groupTitle.value.trim() })
}
function startGroup(event: PointerEvent, g: Section, resize = false) {
  if (drag || event.button !== 0 || (!resize && (event.target as Element).closest('button,input'))) return
  const members = new Set<string>()
  if (!resize) for (const [id, p] of layout.value) {
    const x = p.x + cardWidth / 2, y = p.y + cardHeight / 2
    if (x >= g.x && x <= g.x + g.width && y >= g.y && y <= g.y + g.height) members.add(id)
  }
  begin(event, { kind: resize ? 'resize' : 'group', original: g, members, ...press(event) })
}
function regionalTitle(region: string) {
  const names: [RegExp, string][] = [
    [/日本|Japan|^JP$/i, '🇯🇵 日本'], [/香港|Hong Kong|^HK$/i, '🇭🇰 香港'],
    [/台湾|台灣|Taiwan|^TW$/i, '🇹🇼 台湾'], [/新加坡|Singapore|^SG$/i, '🇸🇬 新加坡'],
    [/韩国|韓國|Korea|^KR$/i, '🇰🇷 韩国'], [/^(EU|US|CA|GB|UK|DE|FR|NL)$/i, '🇪🇺 欧美'],
  ]
  return names.find(([pattern]) => pattern.test(region.trim()))?.[1] ?? (region.trim() || '其他')
}
function withRegionalGroups(prev: Board): Board {
  const cards = new Map(prev.cards.map(c => [c.id, c]))
  const assignments = new Map<string, 'entry' | 'landing'>()
  const frames = prev.groups.filter(g => !g.id.startsWith('group-auto-'))
  const positions = new Map<string, Point>()
  const buckets = new Map<string, string[][]>()
  function add(title: string, row: string[]) {
    const rows = buckets.get(title) ?? []
    rows.push(row)
    buckets.set(title, rows)
  }
  for (const e of visibleEndpoints.value) {
    const b = prev.edgeBindings[e.id]
    if (!b) continue
    const row = [b.relayCardId, b.targetCardId].filter((id): id is string => !!id && cards.has(id))
    if (b.relayCardId) assignments.set(b.relayCardId, 'entry')
    assignments.set(b.targetCardId, 'landing')
    const node = nodeMap.value.get(e.physical_node_id)
    if (node && row.length) add(regionalTitle(node.region) + (mode.value === 'relay' ? '家宽中转组' : '直连'), row)
  }
  for (const card of prev.cards) {
    const node = nodeMap.value.get(card.nodeId)
    if (node && !assignments.has(card.id)) add(mode.value === 'relay' ? '待连线节点' : regionalTitle(node.region) + '直连', [card.id])
  }
  let nextY = 60
  function wrap(id: string, title: string, tint: GroupColor, members: string[]) {
    const boxes = members.map(key => ({ p: positions.get(key)!, w: cardWidth, h: cardHeight }))
    const x = Math.min(...boxes.map(b => b.p.x)) - 24
    const y = Math.min(...boxes.map(b => b.p.y)) - 52
    const width = Math.max(240, Math.max(...boxes.map(b => b.p.x + b.w)) - x + 24)
    const height = Math.max(170, Math.max(...boxes.map(b => b.p.y + b.h)) - y + 24)
    let top = y
    for (const other of [...frames].sort((a, b) => a.y - b.y)) {
      if (x < other.x + other.width + 12 && x + width + 12 > other.x &&
          top < other.y + other.height + 12 && top + height + 12 > other.y) top = other.y + other.height + 18
    }
    members.forEach((key, i) => positions.set(key, { x: boxes[i].p.x, y: boxes[i].p.y + top - y }))
    const old = prev.groups.find(g => g.id === id)
    frames.push({ id, title: old?.title ?? title, color: old?.color ?? tint, x, y: top, width, height })
    nextY = top + height + 80
  }
  let index = 0
  for (const [title, rows] of buckets) {
    const members = rows.flat()
    if (mode.value === 'relay' && title !== '待连线节点') {
      rows.forEach((row, i) => row.forEach(id => {
        positions.set(id, { x: assignments.get(id) === 'entry' ? 80 : 580, y: nextY + i * relayStep })
      }))
    } else {
      members.forEach((id, i) => positions.set(id, { x: gridPoint(i).x, y: nextY + Math.floor(i / 3) * gridStep }))
    }
    wrap('group-auto-' + title, title, colors[index++ % colors.length], members)
  }
  return { ...prev, groups: frames, cards: prev.cards.map(c => ({ ...c, ...positions.get(c.id) })) }
}
function groupByRegion() {
  abort()
  interruptCamera()
  editBoard(withRegionalGroups(board.value))
  nextTick(() => fitView())
}
function startPaletteDrag(event: DragEvent, id: number) {
  if (!event.dataTransfer) return
  event.dataTransfer.setData(dragFormat, String(id))
  event.dataTransfer.effectAllowed = 'move'
  paletteDrag.value = id
}
function allowDrop(event: DragEvent) {
  if (!event.dataTransfer?.types.includes(dragFormat)) return
  event.preventDefault()
  event.dataTransfer.dropEffect = 'move'
}
function dropNode(event: DragEvent) {
  if (!event.dataTransfer?.types.includes(dragFormat)) return
  event.preventDefault()
  const id = Number(event.dataTransfer.getData(dragFormat))
  paletteDrag.value = null
  placeFromLibrary(id, canvasPoint(event))
}
function targetAt(event: PointerEvent) {
  const target = document.elementFromPoint(event.clientX, event.clientY)?.closest<HTMLElement>('[data-physical-id]')
  if (!target || !scene.value?.contains(target)) return null
  const id = target.dataset.cardId
  return id && canTarget(id) ? id : null
}
function canTarget(id: string) {
  return mode.value === 'relay' && source.value !== null && !routeByCard.value.has(source.value) && !routeByCard.value.has(id) &&
    cardsById.value.get(source.value)?.nodeId !== cardsById.value.get(id)?.nodeId
}
function requestRoute(targetCardId: string, relayCardId?: string) {
  const target = cardsById.value.get(targetCardId)
  const relay = relayCardId ? cardsById.value.get(relayCardId) : undefined
  if (props.busy || !target || routeByCard.value.has(targetCardId)) return
  if (relayCardId && (!relay || relay.nodeId === target.nodeId || routeByCard.value.has(relayCardId))) return
  const payload = { relayNodeId: relay?.nodeId ?? null, physicalNodeId: target.nodeId }
  pending[mode.value] = { ...payload, relayCardId, targetCardId, known: new Set(props.endpoints.map(e => e.id)) }
  cancelConnection()
  emit('connect', payload)
}
function chooseTarget(id: string) {
  if (source.value && canTarget(id)) requestRoute(id, source.value)
}
function cancelConnection() {
  source.value = null
  cursor.value = null
  hoverId.value = null
}
function chooseSource(id: NodeId) {
  if (!props.busy && mode.value === 'relay' && !routeByCard.value.has(id)) source.value = id
}
const preview = computed(() => source.value !== null && layout.value.has(source.value) && cursor.value
  ? curve(handle(source.value, true), cursor.value).d : null)

type Drag = { pointer: number; start: Point } & (
  { kind: 'wire' } | { kind: 'group' | 'resize'; original: Section; members: Set<string> } | { kind: 'node'; id: NodeId; offset: Point } | { kind: 'pan'; origin: Point }
)
let drag: Drag | null = null
let capture: HTMLElement | null = null
let wireFrame = 0
let wireEvent: PointerEvent | null = null

function panWire() {
  wireFrame = 0
  const v = viewport.value
  if (!v || !wireEvent || drag?.kind !== 'wire') return
  const rect = v.getBoundingClientRect()
  function speed(value: number, low: number, high: number) {
    if (value < low || value > high) return 0
    return Math.ceil(Math.max(0, low + 32 - value) / 4) - Math.ceil(Math.max(0, value - high + 32) / 4)
  }
  const dx = speed(wireEvent.clientX, rect.left, rect.right), dy = speed(wireEvent.clientY, rect.top, rect.bottom)
  if (!dx && !dy) return
  pan.value = { x: pan.value.x + dx, y: pan.value.y + dy }
  cursor.value = canvasPoint(wireEvent)
  hoverId.value = targetAt(wireEvent)
  wireFrame = requestAnimationFrame(panWire)
}
function begin(event: PointerEvent, gesture: Drag) {
  focusedNodeId.value = null
  focusedEndpointId.value = null
  interruptCamera()
  drag = gesture
  panning.value = gesture.kind === 'pan'
  capture = event.currentTarget as HTMLElement
  capture.setPointerCapture(event.pointerId)
}
function press(event: PointerEvent) {
  return { pointer: event.pointerId, start: { x: event.clientX, y: event.clientY } }
}
function startWire(event: PointerEvent, id: NodeId) {
  if (props.busy || drag || event.button !== 0) return
  source.value = id
  begin(event, { kind: 'wire', ...press(event) })
}
function startNode(event: PointerEvent, id: NodeId) {
  if (drag || source.value !== null || event.button !== 0 || (event.target as Element).closest('button')) return
  const origin = position(id), p = canvasPoint(event)
  begin(event, { kind: 'node', id, offset: { x: p.x - origin.x, y: p.y - origin.y }, ...press(event) })
}
function startPan(event: PointerEvent) {
  if (drag || !viewport.value) return
  const hand = event.button === 1 || (event.button === 0 && spaceHeld.value)
  if (!hand && (event.button !== 0 || (event.target as Element).closest('article,button,input,.group-head,.resize-handle'))) return
  event.stopPropagation()
  event.preventDefault()
  viewport.value.focus({ preventScroll: true })
  begin(event, { kind: 'pan', origin: pan.value, ...press(event) })
}
function moved(event: PointerEvent, gesture: Drag) {
  return Math.hypot(event.clientX - gesture.start.x, event.clientY - gesture.start.y) >= 4
}
function move(event: PointerEvent) {
  if (!drag || drag.pointer !== event.pointerId) return
  if (drag.kind === 'pan') {
    pan.value = { x: drag.origin.x + event.clientX - drag.start.x, y: drag.origin.y + event.clientY - drag.start.y }
  } else if (drag.kind === 'node' && (moving.value || moved(event, drag))) {
    const p = canvasPoint(event)
    moving.value = { id: drag.id, point: { x: p.x - drag.offset.x, y: p.y - drag.offset.y } }
  } else if ((drag.kind === 'group' || drag.kind === 'resize') && (previewGroup.value || moved(event, drag))) {
    const dx = (event.clientX - drag.start.x) / zoom.value, dy = (event.clientY - drag.start.y) / zoom.value
    const g = drag.original
    const frame = drag.kind === 'resize' ? { ...g, width: Math.max(240, g.width + dx), height: Math.max(170, g.height + dy) } :
      { ...g, x: g.x + dx, y: g.y + dy }
    previewGroup.value = { frame, members: drag.members, offset: { x: dx, y: dy } }
  } else if (drag.kind === 'wire' && (cursor.value || moved(event, drag))) {
    cursor.value = canvasPoint(event)
    hoverId.value = targetAt(event)
    wireEvent = event
    if (!wireFrame) wireFrame = requestAnimationFrame(panWire)
  }
}
function release() {
  cancelAnimationFrame(wireFrame)
  wireFrame = 0
  panning.value = false
  wireEvent = null
  if (drag && capture?.hasPointerCapture(drag.pointer)) capture.releasePointerCapture(drag.pointer)
  drag = null
  capture = null
  moving.value = null
  previewGroup.value = null
}
function stop(event: PointerEvent) {
  if (!drag || drag.pointer !== event.pointerId) return
  move(event)
  if (drag.kind === 'wire' && cursor.value) {
    const id = targetAt(event)
    if (id !== null) chooseTarget(id)
    cancelConnection()
  } else if (drag.kind === 'node' && moving.value) {
    const { id, point } = moving.value
    const prev = board.value
    editBoard({ ...prev, cards: prev.cards.map(c => c.id === id ? { ...c, ...point } : c) })
  } else if (previewGroup.value) {
    const { frame, members, offset } = previewGroup.value
    const prev = board.value
    editBoard({ ...prev, groups: prev.groups.map(g => g.id === frame.id ? frame : g),
      cards: prev.cards.map(c => members.has(c.id) ? { ...c, x: c.x + offset.x, y: c.y + offset.y } : c) })
  }
  release()
}
function abort() {
  release()
  cancelConnection()
}
function cancelPointer(event: PointerEvent) {
  if (event.pointerId === drag?.pointer) abort()
}
function interruptCamera() {
  cancelAnimationFrame(cameraFrame)
  followingFit = false
  closeMenu()
}
function frameCamera(to: Point, scale: number, smooth: boolean) {
  cancelAnimationFrame(cameraFrame)
  if (!smooth || window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    pan.value = to
    zoom.value = scale
    return
  }
  const from = pan.value, previous = zoom.value, started = performance.now()
  function step(now: number) {
    const t = Math.min(1, (now - started) / 230)
    const k = 1 - (1 - t) ** 3
    pan.value = { x: from.x + (to.x - from.x) * k, y: from.y + (to.y - from.y) * k }
    zoom.value = previous + (scale - previous) * k
    if (t < 1) cameraFrame = requestAnimationFrame(step)
  }
  cameraFrame = requestAnimationFrame(step)
}
function fitView(smooth = true) {
  const v = viewport.value
  if (!v?.clientWidth || !v.clientHeight) return
  const boxes = [...layout.value.keys()].map(id => ({ ...position(id), w: cardWidth, h: cardHeight }))
  for (const g of groups.value) boxes.push({ x: g.x, y: g.y, w: g.width, h: g.height })
  for (const { label } of relayEdges.value) boxes.push({ x: label.x - badgeWidth / 2, y: label.y - badgeHeight / 2, w: badgeWidth, h: badgeHeight })
  if (!boxes.length) {
    followingFit = true
    frameCamera({ x: 0, y: 0 }, 1, smooth)
    return
  }
  const left = Math.min(...boxes.map(p => p.x)), top = Math.min(...boxes.map(p => p.y))
  const width = Math.max(...boxes.map(p => p.x + p.w)) - left, height = Math.max(...boxes.map(p => p.y + p.h)) - top
  if (!Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0) {
    followingFit = true
    frameCamera({ x: 0, y: 0 }, 1, smooth)
    return
  }
  // Reserve the dock's strip even when the fitted graph fills the viewport.
  const usableHeight = Math.max(1, v.clientHeight - 62)
  const scale = Math.max(0.05, Math.min(1.05, Math.max(1, v.clientWidth - 36) / width, Math.max(1, usableHeight - 28) / height))
  followingFit = true
  closeMenu()
  frameCamera({ x: v.clientWidth / 2 - (left + width / 2) * scale, y: usableHeight / 2 - (top + height / 2) * scale }, scale, smooth)
}
function reveal(id: NodeId, center = false) {
  const v = viewport.value
  const p = layout.value.get(id)
  if (!p || !v) return
  const z = center ? Math.max(.85, zoom.value) : zoom.value
  const x = p.x * z + pan.value.x, y = p.y * z + pan.value.y
  if (!center && x > 10 && y > 10 && x + cardWidth * z < v.clientWidth - 10 && y + cardHeight * z < v.clientHeight - 54) return
  interruptCamera()
  frameCamera({ x: v.clientWidth / 2 - (p.x + cardWidth / 2) * z, y: (v.clientHeight - 48) / 2 - (p.y + cardHeight / 2) * z }, z, true)
}
function resetLayout() {
  interruptCamera()
  abort()
  const prev = board.value
  const arranged = reconcile(mode.value, prev, true)
  editBoard(prev.groups.some(g => g.id.startsWith('group-auto-')) ? withRegionalGroups(arranged) : arranged)
  nextTick(() => fitView())
}
function zoomAt(next: number, screen: Point) {
  if (drag) return
  interruptCamera()
  const level = Math.min(2, Math.max(.35, next))
  const ratio = level / zoom.value
  pan.value = { x: screen.x - (screen.x - pan.value.x) * ratio, y: screen.y - (screen.y - pan.value.y) * ratio }
  zoom.value = level
}
function zoomBy(delta: number) {
  const v = viewport.value!
  zoomAt(zoom.value + delta, { x: v.clientWidth / 2, y: v.clientHeight / 2 })
}
function wheelZoom(event: WheelEvent) {
  const rect = viewport.value!.getBoundingClientRect()
  const units = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? rect.height : 1
  zoomAt(zoom.value * Math.exp(-event.deltaY * units * .0016), { x: event.clientX - rect.left, y: event.clientY - rect.top })
}
function handKey(event: KeyboardEvent) {
  if (event.code !== 'Space') return
  if (event.type === 'keyup') { spaceHeld.value = false; return }
  if (!pointerInside.value && !viewport.value?.contains(document.activeElement)) return
  if ((event.target as Element)?.closest('input,textarea,select,[contenteditable=true]')) return
  spaceHeld.value = true
  if (!(event.target as Element)?.closest('button')) event.preventDefault()
}
function revealFocus(event: FocusEvent) {
  const element = event.target
  const v = viewport.value
  if (!v || !(element instanceof HTMLElement) || element === v || !element.matches(':focus-visible')) return
  const rect = element.getBoundingClientRect(), bounds = v.getBoundingClientRect()
  if (rect.left >= bounds.left && rect.top >= bounds.top && rect.right <= bounds.right && rect.bottom <= bounds.bottom - 50) return
  interruptCamera()
  frameCamera({ x: pan.value.x + bounds.left + (bounds.width - rect.width) / 2 - rect.left,
    y: pan.value.y + bounds.top + (bounds.height - 50 - rect.height) / 2 - rect.top }, zoom.value, false)
}
function nudgeCamera(event: KeyboardEvent) {
  const shifts: Record<string, Point> = { ArrowLeft: { x: 64, y: 0 }, ArrowRight: { x: -64, y: 0 }, ArrowUp: { x: 0, y: 64 }, ArrowDown: { x: 0, y: -64 } }
  const shift = shifts[event.key]
  if (!shift) return
  event.preventDefault()
  interruptCamera()
  pan.value = { x: pan.value.x + shift.x, y: pan.value.y + shift.y }
}
function windowBlur() { spaceHeld.value = false; abort() }

const menu = shallowRef<{ id: number; anchor: HTMLButtonElement; point: Point } | null>(null)
const menuElement = ref<HTMLElement | null>(null)
function closeMenu(restoreFocus = false) {
  if (restoreFocus) menu.value?.anchor.focus({ preventScroll: true })
  menu.value = null
}
async function showMenu(event: MouseEvent, endpoint: Endpoint) {
  if (menu.value?.id === endpoint.id) return closeMenu()
  const anchor = event.currentTarget as HTMLButtonElement
  const rect = anchor.getBoundingClientRect()
  menu.value = { id: endpoint.id, anchor, point: { x: rect.left, y: rect.bottom + 4 } }
  await nextTick()
  if (!menu.value || !menuElement.value) return
  const box = menuElement.value.getBoundingClientRect()
  menu.value = { id: endpoint.id, anchor, point: {
    x: Math.max(6, Math.min(rect.left, document.documentElement.clientWidth - box.width - 6)),
    y: rect.bottom + box.height + 8 <= window.innerHeight ? rect.bottom + 4 : Math.max(6, rect.top - box.height - 4),
  } }
  menuElement.value.querySelector('button')?.focus({ preventScroll: true })
}
function action(type: 'edit' | 'portGuide' | 'remove') {
  const endpoint = props.endpoints.find(e => e.id === menu.value?.id)
  closeMenu(true)
  if (!endpoint || props.busy) return
  if (type === 'edit') emit('edit', endpoint)
  else if (type === 'portGuide') emit('portGuide', endpoint)
  else emit('remove', endpoint)
}
function outside(event: Event) {
  if (!menu.value || !(event.target instanceof Node)) return
  if (!menuElement.value?.contains(event.target) && !menu.value.anchor.contains(event.target)) closeMenu()
}
function escape(event: KeyboardEvent) {
  if (event.key !== 'Escape' || (!menu.value && source.value === null && !drag)) return
  closeMenu(true)
  abort()
}
function dismissMenu() { closeMenu() }
watch(() => props.busy, busy => { if (busy) { abort(); closeMenu() } })
function currentCamera() {
  return { pan: { ...pan.value }, zoom: zoom.value, fit: followingFit }
}
function historyKey(event: KeyboardEvent) {
  if (event.defaultPrevented || event.altKey || !(event.ctrlKey || event.metaKey) || event.isComposing ||
      document.querySelector('dialog[open]') || (event.target instanceof Element &&
        event.target.closest('input,textarea,select,[contenteditable]:not([contenteditable="false"])'))) return
  const key = event.key.toLowerCase()
  if (key !== 'z' && key !== 'y' && key !== 's') return
  event.preventDefault()
  if (event.repeat || drag) return
  if (key === 's') {
    if (hasUnsavedChanges.value) saveBoard()
    return
  }
  travel(key === 'y' || event.shiftKey ? 'redo' : 'undo')
}
function restoreCamera() {
  const camera = board.value.camera
  if (!camera) return fitView(false)
  followingFit = camera.fit
  frameCamera(camera.pan, camera.zoom, false)
}
function selectMode(next: Mode) {
  pickedMode = true
  if (next === mode.value) return
  boards[mode.value].value = { ...board.value, camera: currentCamera() }
  confirmation.value = null
  cancelAnimationFrame(cameraFrame)
  abort()
  closeMenu()
  focusItem()
  editingGroup.value = null
  arrival.value = null
  mode.value = next
  restoreCamera()
}
function navigateTabs(event: KeyboardEvent) {
  const keys = ['ArrowLeft', 'ArrowRight', 'Home', 'End']
  if (!keys.includes(event.key)) return
  event.preventDefault()
  const next = event.key === 'Home' ? 'relay' : event.key === 'End' ? 'direct' : mode.value === 'relay' ? 'direct' : 'relay'
  selectMode(next)
  document.getElementById(boardId + '-' + next)?.focus()
}
function syncTopology() {
  if (!ready) return
  for (const which of modes) {
    const state = histories[which]
    const request = pending[which]
    const normalize = (snapshot: Board) => reconcile(which, snapshot, false, request)
    const working = normalize(boards[which].value)
    boards[which].value = working
    state.savedSnapshot.value = normalize(state.savedSnapshot.value)
    // Rebase history on server topology so undo can never remove a live route.
    for (const stack of [state.undoStack, state.redoStack]) {
      const normalized: Board[] = []
      let previous = layoutSignature(working)
      for (const snapshot of [...stack.value].reverse()) {
        const entry = normalize(snapshot)
        const signature = layoutSignature(entry)
        if (signature !== previous) normalized.push(entry)
        previous = signature
      }
      stack.value = normalized.reverse()
    }
    if (request && endpointsFor(which).some(e => !request.known.has(e.id) && e.relay_node_id === request.relayNodeId &&
        e.physical_node_id === request.physicalNodeId)) delete pending[which]
  }
  if (!pickedMode && props.endpoints.length) {
    selectMode(relayCount.value ? 'relay' : 'direct')
  }
  if (followingFit) fitView(false)
}
watch([
  () => props.nodes.map(n => n.id).join(','),
  () => props.endpoints.map(e => [e.id, e.relay_node_id, e.physical_node_id].join('/')).join(','),
], syncTopology)
watch(layout, current => { if (source.value !== null && !current.has(source.value)) abort() })
onMounted(() => {
  for (const which of modes) {
    const initial = reconcile(which, loadBoard(which) ?? emptyBoard())
    boards[which].value = initial
    histories[which].savedSnapshot.value = initial
  }
  mode.value = relayCount.value ? 'relay' : 'direct'
  pickedMode = props.endpoints.length > 0
  ready = true
  restoreCamera()
  window.addEventListener('keydown', historyKey)
  resizeObserver = new ResizeObserver(() => { if (followingFit) fitView(false) })
  if (viewport.value) resizeObserver.observe(viewport.value)
  window.addEventListener('keydown', handKey)
  window.addEventListener('keyup', handKey)
  window.addEventListener('pointermove', move)
  window.addEventListener('pointerup', stop)
  window.addEventListener('pointercancel', cancelPointer)
  window.addEventListener('blur', windowBlur)
  window.addEventListener('keydown', escape)
  window.addEventListener('resize', dismissMenu)
  window.addEventListener('scroll', dismissMenu, true)
  document.addEventListener('pointerdown', outside, true)
  document.addEventListener('focusin', outside)
})
onBeforeUnmount(() => {
  window.removeEventListener('keydown', historyKey)
  ready = false
  resizeObserver?.disconnect()
  cancelAnimationFrame(cameraFrame)
  window.removeEventListener('keydown', handKey)
  window.removeEventListener('keyup', handKey)
  window.clearTimeout(arrivalTimer)
  release()
  window.removeEventListener('pointermove', move)
  window.removeEventListener('pointerup', stop)
  window.removeEventListener('pointercancel', cancelPointer)
  window.removeEventListener('blur', windowBlur)
  window.removeEventListener('keydown', escape)
  window.removeEventListener('resize', dismissMenu)
  window.removeEventListener('scroll', dismissMenu, true)
  document.removeEventListener('pointerdown', outside, true)
  document.removeEventListener('focusin', outside)
})
</script>

<template>
  <section class="topology glass" aria-label="节点工作台">
    <header class="workbench-head">
      <div class="head-row">
        <div class="workbench-title"><span class="studio-icon"><Waypoints :size="21" aria-hidden="true" /></span><h2>节点工作台</h2></div>
        <div class="workbench-actions">
          <button type="button" class="btn mini" :disabled="busy" @click="emit('createNode')"><Plus :size="15" />新建节点</button>
          <button type="button" class="btn primary mini" :disabled="busy" @click="emit('createWizard')"><Workflow :size="15" />向导建线路</button>
        </div>
      </div>
      <div class="telemetry" role="group" aria-label="工作台实时状态">
        <span class="metric availability" :class="{ live: onlineCount > 0 }"><i />在线节点 <b>{{ onlineCount }}/{{ nodes.length }}</b></span>
        <span class="metric"><Radio />启用线路 <b>{{ enabledCount }}/{{ endpoints.length }}</b></span>
        <span class="metric"><GitBranch />自动中转 <b>{{ managedRelayCount }}</b></span>
        <span class="metric"><Zap />直连线路 <b>{{ directCount }}</b></span>
        <span v-if="issueCount" class="metric warning"><TriangleAlert />异常/停用 <b>{{ issueCount }}</b></span>
      </div>
    </header>
    <div class="topology-bar">
      <div role="tablist" aria-label="选择画布" class="board-tabs" @keydown="navigateTabs">
        <button v-for="tab in modes" :id="boardId + '-' + tab" :key="tab" type="button" role="tab"
          :aria-controls="boardId + '-panel'" :aria-selected="mode === tab" :tabindex="mode === tab ? 0 : -1" @click="selectMode(tab)">
          <GitBranch v-if="tab === 'relay'" :size="14" /><Zap v-else :size="14" />
          {{ tab === 'relay' ? '中转画布 (' + relayCount + ')' : '直连画布 (' + directCount + ')' }}
        </button>
      </div>
      <div class="controls">
        <div class="layout-history" role="group" aria-label="布局历史">
          <button type="button" class="btn mini" title="撤回上一步 (Ctrl+Z)" :disabled="!history.undoStack.value.length" @click="travel('undo')"><Undo2 :size="14" />撤回</button>
          <button type="button" class="btn mini" title="重做 (Ctrl+Y)" :disabled="!history.redoStack.value.length" @click="travel('redo')"><Redo2 :size="14" />重做</button>
        </div>
        <button type="button" class="btn mini new-group" @click="createGroup"><Plus :size="14" />新建分组</button>
        <button type="button" class="btn mini region-groups" :disabled="!canvasCards.length" @click="groupByRegion"><Group :size="14" />一键按区分组</button>
        <button v-if="hasUnsavedChanges" type="button" class="btn ghost mini" @click="confirmation = { kind: 'discard' }">放弃修改</button>
        <button type="button" class="btn mini save-layout" :class="{ primary: hasUnsavedChanges }" title="保存当前画布布局 (Ctrl+S)" @click="saveBoard">
          <Save :size="14" />保存布局<span v-if="hasUnsavedChanges" class="unsaved-badge">未保存</span>
        </button>
      </div>
    </div>
    <div class="studio-body" :class="{ collapsed: !libraryOpen }">
      <aside class="node-library" aria-label="物理节点库">
        <div class="library-head">
          <button type="button" class="icon library-toggle" :aria-expanded="libraryOpen"
            :title="libraryOpen ? '收起物理节点库' : '展开物理节点库'" :aria-label="libraryOpen ? '收起物理节点库' : '展开物理节点库'"
            @click="libraryOpen = !libraryOpen"><PanelLeftClose v-if="libraryOpen" /><PanelLeftOpen v-else /></button>
          <h3>物理节点库</h3><span class="count">{{ nodes.length }}</span>
          <button v-if="libraryOpen" type="button" class="library-create" :disabled="busy" @click="emit('createNode')"><Plus :size="12" />新建节点</button>
        </div>
        <template v-if="libraryOpen">
          <label class="library-search"><Search :size="13" aria-hidden="true" />
            <input v-model="libraryQuery" type="search" aria-label="筛选物理节点" placeholder="筛选节点..." />
          </label>
          <ul class="library-list">
            <li v-for="node in libraryNodes" :key="node.id" class="library-item" :class="{ arriving: arrival && cardsById.get(arrival)?.nodeId === node.id }"
              draggable="true" @dragstart="startPaletteDrag($event, node.id)" @dragend="paletteDrag = null" @click="locateFromLibrary(node.id)">
              <div class="library-identity">
                <i class="library-dot" :class="{ online: node.online }" :title="node.online ? '在线' : '离线'" />
                <b :title="node.code.toUpperCase()">{{ node.code.toUpperCase() }}</b><strong :title="node.name">{{ node.name }}</strong>
                <span class="stage-status" :class="{ present: instanceCounts.has(node.id) }">{{ instanceCounts.has(node.id) ? '画布 ×' + instanceCounts.get(node.id) : '拖入画布' }}</span>
              </div>
              <div class="library-detail"><span class="library-region" :title="node.region"><MapPin :size="10" />{{ node.region || '—' }}</span>
                <small>TCP {{ node.online ? node.last_tcp_conns ?? '—' : '—' }} / UDP {{ node.online ? node.last_udp_conns ?? '—' : '—' }}</small>
              </div>
              <div class="library-buttons">
                <button type="button" class="place-action" :aria-label="node.name + '，放入画布'"
                  @click.stop="placeFromLibrary(node.id)"><Plus :size="11" />放入画布</button>
                <div class="node-actions">
                  <button type="button" class="icon" :disabled="busy" title="编辑节点" :aria-label="node.name + '，编辑节点'" @pointerdown.stop @click.stop="emit('editNode', node)"><Pencil /></button>
                  <button type="button" class="icon" :disabled="busy" title="装机命令" :aria-label="node.name + '，装机命令'" @pointerdown.stop @click.stop="emit('installNode', node)"><Terminal /></button>
                </div>
              </div>
            </li>
            <li v-if="!libraryNodes.length" class="library-empty">{{ libraryQuery ? '没有匹配的节点' : '暂无物理节点' }}</li>
          </ul>
        </template>
      </aside>
      <div class="canvas-frame" :id="boardId + '-panel'" role="tabpanel" :aria-labelledby="boardId + '-' + mode" :class="{ 'drop-active': paletteDrag !== null }">
        <div v-if="!canvasCards.length" class="empty-board" role="status">
          <strong>{{ mode === 'relay' ? '暂无中转卡片' : '暂无直连卡片' }}</strong>
          <span>{{ mode === 'relay' ? '从节点库放入两张卡片，连接圆点即可创建线路。' : '从节点库放入一张卡片，即可创建直连线路。' }}</span>
        </div>
        <div v-if="source !== null" class="connect-banner">
          <Cable :size="16" aria-hidden="true" />
          <span role="status">正在连线：请选择目标落地节点...</span>
          <button type="button" class="btn mini" @click="abort">取消</button>
        </div>
        <div ref="viewport" class="viewport" tabindex="0" role="region" :data-mode="mode" :aria-label="mode === 'relay' ? '中转画布' : '直连画布'"
          :class="{ 'hand-tool': spaceHeld, overview: zoom < .75, panning }"
          :style="{ backgroundPosition: pan.x + 'px ' + pan.y + 'px', backgroundSize: (20 * zoom) + 'px ' + (20 * zoom) + 'px' }"
          @pointerdown.capture="startPan" @pointerenter="pointerInside = true" @pointerleave="pointerInside = false"
          @focusin="revealFocus" @wheel.prevent="wheelZoom" @auxclick.middle.prevent @keydown.self="nudgeCamera" @dragover="allowDrop" @drop="dropNode">
          <div class="camera-plane">
            <div ref="scene" class="world scene"
              :style="{ transform: 'translate3d(' + pan.x + 'px,' + pan.y + 'px,0) scale(' + zoom + ')',
                '--card-width': cardWidth + 'px', '--card-height': cardHeight + 'px',
                '--badge-width': badgeWidth + 'px', '--badge-height': badgeHeight + 'px' }">
              <div v-for="g in groups" :key="g.id" class="group-frame" :data-group-id="g.id" :data-color="g.color"
                :style="{ ...positioned(g), width: g.width + 'px', height: g.height + 'px' }" role="group" :aria-label="g.title">
                <div class="group-head" @pointerdown="startGroup($event, g)" @dblclick.self="renameGroup(g)">
                  <input v-if="editingGroup === g.id" v-model="groupTitle" class="group-rename" aria-label="分组名称"
                    @pointerdown.stop @keydown.enter.prevent="finishRename(g.id)" @keydown.esc.stop="editingGroup = null" @blur="finishRename(g.id)" />
                  <strong v-else class="group-name" :title="g.title" @dblclick="renameGroup(g)">{{ g.title }}</strong>
                  <div class="group-tools">
                    <button v-for="color in colors" :key="color" type="button" class="swatch" :data-color="color"
                      :aria-label="'分组颜色 ' + color" :aria-pressed="color === g.color" @click="setGroup(g.id, { color })" />
                    <button type="button" class="icon" title="重命名分组" aria-label="重命名分组" @click="renameGroup(g)"><Pencil /></button>
                    <button type="button" class="icon" title="移除分组" aria-label="移除分组" @click="confirmation = { kind: 'group', id: g.id, label: g.title }"><X /></button>
                  </div>
                </div>
                <button type="button" class="resize-handle" title="调整分组大小" aria-label="调整分组大小"
                  @pointerdown.stop="startGroup($event, g, true)"
                  @keydown.right.prevent="setGroup(g.id, { width: g.width + 12 })" @keydown.left.prevent="setGroup(g.id, { width: Math.max(240, g.width - 12) })"
                  @keydown.down.prevent="setGroup(g.id, { height: g.height + 12 })" @keydown.up.prevent="setGroup(g.id, { height: Math.max(170, g.height - 12) })" />
              </div>
              <svg v-if="mode === 'relay'" class="wires" width="1" height="1" aria-hidden="true">
                <g v-for="edge in relayEdges" :key="edge.endpoint.id" class="route-edge" :data-endpoint-id="edge.endpoint.id"
                  :class="[protocolTone(edge.endpoint.protocol), routeEmphasis(edge.endpoint.id)]">
                  <path class="wire" :d="edge.d" />
                </g>
                <path v-if="preview" class="preview" :d="preview" />
              </svg>

              <div v-for="edge in relayEdges" :key="edge.endpoint.id" class="edge-label"
                :class="[protocolTone(edge.endpoint.protocol), routeEmphasis(edge.endpoint.id)]" :style="positioned(edge.label)"
                :title="edge.title"
                @pointerenter="focusItem(null, edge.endpoint.id)" @pointerleave="focusItem()">
                <button type="button" class="edge-main"
                  :aria-label="edge.title + '，线路操作'" :aria-expanded="menu?.id === edge.endpoint.id"
                  :disabled="busy" @click="showMenu($event, edge.endpoint)"
                  @focus="focusItem(null, edge.endpoint.id)" @blur="focusItem()">
                  <span class="edge-heading"><i /><strong>{{ edge.port }}/{{ relayTransport(edge.endpoint.protocol) }} · {{ edge.endpoint.relay_managed ? '自动转发' : 'Realm' }}</strong>
                    <span v-if="endpointIssues.get(edge.endpoint.id)" class="route-status">{{ endpointIssues.get(edge.endpoint.id) }}</span>
                  </span>
                  <small>{{ edge.endpoint.name }}</small>
                </button>
                <div class="edge-quick-actions">
                  <button type="button" class="icon" title="编辑此中转线路" :aria-label="edge.endpoint.name + '，编辑线路'" :disabled="busy"
                    @pointerdown.stop @click.stop="emit('edit', edge.endpoint)"><Pencil /></button>
                  <button type="button" class="icon danger-text" title="删除此中转线路" :aria-label="edge.endpoint.name + '，删除线路'" :disabled="busy"
                    @pointerdown.stop @click.stop="emit('remove', edge.endpoint)"><Trash2 /></button>
                </div>
              </div>

              <article v-for="{ card, node, endpoint, isEntry } in canvasCards" :key="card.id" class="graph-card physical-card"
                :data-physical-id="node.id" :data-card-id="card.id" :data-endpoint-id="endpoint?.id" :style="{ ...positioned(position(card.id)), height: cardHeight + 'px' }"
                :class="[nodeEmphasis(card.id), { eligible: canTarget(card.id), hovered: hoverId === card.id,
                  grabbed: moving?.id === card.id, arriving: arrival === card.id, paused: node.status === 'paused_quota', unavailable: !node.online || node.status === 'disabled' }]"
                @pointerenter="focusItem(card.id)" @pointerleave="focusItem()"
                @focusin="focusItem(card.id)" @focusout="focusItem()"
                @pointerdown="startNode($event, card.id)" @click="chooseTarget(card.id)">
                <span v-if="isEntry && endpoint" class="entry-badge" :title="hostPort(endpoint.client_host, endpoint.client_port)">
                  客户端入口 · {{ hostPort(endpoint.client_host, endpoint.client_port) }}
                </span>
                <div class="node-top">
                  <div class="node-identity">
                    <Server :size="13" /><span>{{ mode === 'direct' ? '直连节点' : isEntry ? '中转节点' : endpoint ? '落地节点' : '待连线节点' }}</span>
                  </div>
                  <div class="node-actions">
                    <button type="button" class="icon" title="编辑节点" :aria-label="node.name + '，编辑节点'" :disabled="busy" @pointerdown.stop @click.stop="emit('editNode', node)"><Pencil /></button>
                    <button type="button" class="icon" title="装机命令" :aria-label="node.name + '，装机命令'" :disabled="busy" @pointerdown.stop @click.stop="emit('installNode', node)"><Terminal /></button>
                    <button v-if="mode === 'direct' && endpoint" type="button" class="icon danger-text" title="删除此直连线路" :aria-label="endpoint.name + '，删除线路'"
                      :disabled="busy" @pointerdown.stop @click.stop="emit('remove', endpoint)"><Trash2 /></button>
                    <button v-if="!endpoint" type="button" class="icon" title="移出草稿卡" :aria-label="node.name + '，移出草稿卡'"
                      @pointerdown.stop @click.stop="confirmation = { kind: 'draft', id: card.id, label: node.code.toUpperCase() + ' · ' + node.name }"><X /></button>
                  </div>
                </div>
                <div class="node-heading"><b class="node-code" :title="node.code.toUpperCase()">{{ node.code.toUpperCase() }}</b><strong class="node-name" :title="node.name">{{ node.name }}</strong>
                  <span v-if="node.region" class="region" :title="node.region"><MapPin :size="10" />{{ node.region }}</span>
                </div>
                <div class="node-meta">
                  <span class="node-status"><i />{{ nodeIssues.get(node.id) === '离线' ? '未上线' : nodeIssues.get(node.id) || '在线' }}</span>
                  <small v-if="node.online" class="sockets">TCP {{ node.last_tcp_conns ?? '—' }} <span>/</span> UDP {{ node.last_udp_conns ?? '—' }}</small>
                </div>
                <template v-if="mode === 'direct'">
                  <button v-if="endpoint" type="button" class="route-strip" :class="[protocolTone(endpoint.protocol), routeEmphasis(endpoint.id)]"
                    :disabled="busy" :aria-expanded="menu?.id === endpoint.id" :aria-label="endpoint.name + '，直连线路操作'"
                    :title="[endpoint.name, hostPort(endpoint.client_host, endpoint.client_port), protocolLabel(endpoint.protocol), endpointIssues.get(endpoint.id)].filter(Boolean).join(' · ')"
                    @pointerdown.stop @click.stop="showMenu($event, endpoint)">
                    <strong>{{ endpoint.name }}</strong>
                    <span>{{ hostPort(endpoint.client_host, endpoint.client_port) }}</span>
                    <b>{{ endpoint.protocol === 'hysteria2' ? 'HY2' : endpoint.protocol === 'anytls' ? 'AnyTLS' : 'VLESS' }}</b>
                    <small v-if="endpointIssues.get(endpoint.id)">{{ endpointIssues.get(endpoint.id) }}</small>
                  </button>
                  <button v-else type="button" class="create-direct" :disabled="busy" @pointerdown.stop @click.stop="requestRoute(card.id)">
                    <Plus :size="13" />创建此节点直连线路
                  </button>
                </template>
                <template v-else-if="endpoint">
                  <i class="port-dot" :class="isEntry ? 'out' : 'in'" aria-hidden="true" />
                </template>
                <template v-else>
                  <button type="button" class="handle input" :disabled="busy || !canTarget(card.id)"
                    title="作为落地节点接入" :aria-label="node.name + '，作为落地节点接入'"
                    @pointerdown.stop @click.stop="chooseTarget(card.id)"><span /></button>
                  <button type="button" class="handle output" :disabled="busy || nodes.length < 2"
                    title="作为中转节点连出" :aria-label="node.name + '，作为中转节点连出'" :aria-pressed="source === card.id"
                    @pointerdown.stop="startWire($event, card.id)" @click.stop="$event.detail === 0 && chooseSource(card.id)"><Plus /></button>
                </template>
              </article>
            </div>
          </div>
        </div>
        <div class="camera-dock" role="group" aria-label="画布视图">
          <div class="zoom-control" role="group" aria-label="画布缩放">
            <button type="button" class="icon" aria-label="缩小" :disabled="zoom <= .35" @click="zoomBy(-.1)"><Minus /></button>
            <output>{{ Math.round(zoom * 100) }}%</output>
            <button type="button" class="icon" aria-label="放大" :disabled="zoom >= 2" @click="zoomBy(.1)"><Plus /></button>
          </div>
          <button type="button" class="btn mini" @click="fitView()"><Maximize2 :size="14" />适应画布</button>
          <button type="button" class="btn mini" @click="resetLayout"><Network :size="14" />整理布局</button>
        </div>
      </div>
    </div>
    <p class="canvas-tip"><Cable :size="14" aria-hidden="true" /><span>拖动空白处平移，滚轮缩放。{{ mode === 'relay' ? '连接两张待连线卡片的圆点可创建中转线路。' : '点击卡片内的线路可编辑或查看端口指引。' }}</span></p>
    <Modal v-if="confirmation" :title="confirmation.kind === 'group' ? '删除分组' : confirmation.kind === 'draft' ? '移出草稿卡' : '放弃布局修改'" @close="confirmation = null">
      <div class="delete-confirm">
        <p v-if="confirmation.kind === 'group'">确认删除分组「{{ confirmation.label }}」？仅移除分组框，框内节点与线路保留。</p>
        <p v-else-if="confirmation.kind === 'draft'">确认从画布移出草稿卡片「{{ confirmation.label }}」？此操作仅移出画布，不删除物理服务器。</p>
        <p v-else>确认放弃当前画布的未保存修改，恢复上次保存的布局？</p>
        <div class="form-actions">
          <button type="button" class="btn ghost" autofocus @click="confirmation = null">取消</button>
          <button type="button" class="btn danger" @click="confirmAction">{{ confirmation.kind === 'group' ? '确认删除分组' : confirmation.kind === 'draft' ? '确认移出' : '确认放弃修改' }}</button>
        </div>
      </div>
    </Modal>
    <Teleport to="body">
      <div v-if="menu" ref="menuElement" class="row-menu topology-menu" :style="positioned(menu.point)" role="group" aria-label="线路操作">
        <button type="button" @click="action('edit')"><Pencil />编辑线路</button>
        <button type="button" @click="action('portGuide')"><Cable />端口指引</button>
        <button type="button" class="danger-text" @click="action('remove')"><Trash2 />删除线路</button>
      </div>
    </Teleport>
  </section>
</template>

<style scoped>
.topology {
  --ease: cubic-bezier(.22, 1, .36, 1);
  --canvas-height: clamp(440px, 80dvh, 960px);
  container-type: inline-size;
  overflow: hidden;
  min-width: 0;
}
.head-row, .workbench-title, .workbench-actions, .telemetry, .metric, .board-tabs,
.topology-bar, .controls, .zoom-control, .connect-banner, .canvas-tip,
.node-top, .node-identity, .node-actions,
.node-heading, .node-meta, .node-status, .edge-heading {
  display: flex;
  align-items: center;
}
.workbench-head {
  padding: 18px 20px 14px;
  background: linear-gradient(115deg, color-mix(in srgb, var(--accent-bg) 52%, transparent), transparent 56%);
}
.head-row, .topology-bar { justify-content: space-between; flex-wrap: wrap; gap: 10px 16px; }
.workbench-title { gap: 10px; }
.workbench-title h2 { font-size: 19px; }
.studio-icon {
  display: grid; place-items: center; width: 35px; height: 35px;
  color: var(--accent); background: var(--accent-bg); border: 1px solid var(--line); border-radius: 11px;
  box-shadow: inset 0 1px var(--rim);
}
.workbench-actions { gap: 7px; }
.telemetry { gap: 6px; flex-wrap: wrap; margin-top: 14px; }
.metric {
  gap: 6px; padding: 4px 9px; font-size: 11px; line-height: 16px;
  color: var(--muted); border: 1px solid var(--line); border-radius: 20px;
  background: color-mix(in srgb, var(--solid) 72%, transparent);
}
.metric b { color: var(--ink); font-size: 12px; }
.metric svg { width: 12px; height: 12px; color: var(--quiet); }
.metric.availability.live { background: var(--green-bg); }
.metric.availability i, .node-status i {
  width: 6px; height: 6px; border-radius: 50%; flex: none; background: currentColor;
}
.metric.availability i { color: var(--quiet); }
.metric.availability.live i { color: var(--green); animation: heartbeat 2.8s ease-out infinite; }
.metric.warning, .metric.warning svg, .metric.warning b { background: var(--amber-bg); color: var(--amber); }
.topology-bar { padding: 9px 20px; border-top: 1px solid var(--line); }
.board-tabs { gap: 3px; padding: 3px; border: 1px solid var(--line); border-radius: 12px; background: var(--hover); }
.board-tabs button {
  display: inline-flex; align-items: center; gap: 6px;
  min-height: 27px; padding: 3px 10px; border: 0; border-radius: 8px;
  color: var(--muted); background: transparent; font-size: 12px; font-weight: 570;
  transition: color .18s, background .18s, box-shadow .18s;
}
.board-tabs button:hover { color: var(--ink); }
.board-tabs button[aria-selected='true'] {
  color: var(--accent); background: var(--solid); box-shadow: inset 0 0 0 1px var(--line), 0 1px 3px var(--line);
}
.canvas-tip { gap: 8px; padding: 9px 18px; font-size: 11px; color: var(--muted); border-top: 1px solid var(--line); }
.canvas-tip svg, .connect-banner { color: var(--accent); }
.layout-history { display: inline-flex; align-items: center; gap: 3px; }
.unsaved-badge { display: inline-flex; align-items: center; gap: 3px; font-size: 10px; font-weight: 500; }
.unsaved-badge::before { content: ''; width: 5px; height: 5px; background: currentColor; border-radius: 50%; }
.controls { gap: 8px; flex-wrap: wrap; }
.zoom-control { padding: 0 2px; border: 1px solid var(--line); border-radius: 10px; background: var(--card); }
.zoom-control .icon { width: 29px; height: 29px; flex-basis: 29px; }
.zoom-control output { min-width: 42px; text-align: center; color: var(--muted); font-size: 12px; }
.studio-body {
  display: grid; grid-template-columns: 236px minmax(0, 1fr);
  border-top: 1px solid var(--line);
}
.studio-body.collapsed { grid-template-columns: 42px minmax(0, 1fr); }
.node-library {
  display: flex; flex-direction: column; min-width: 0; height: var(--canvas-height);
  padding: 9px 8px 0; border-right: 1px solid var(--line);
  background: color-mix(in srgb, var(--card) 72%, var(--field));
}
.library-head, .library-create, .library-search, .library-identity, .library-detail,
.library-region, .library-buttons, .place-action, .stage-status { display: flex; align-items: center; }
.library-head { gap: 4px; min-height: 26px; }
.library-head h3 { margin: 0; font-size: 13px; white-space: nowrap; }
.library-toggle { width: 25px; height: 25px; flex-basis: 25px; }
.library-head .count { padding: 1px 5px; font-size: 10px; }
.library-create, .place-action {
  gap: 2px; color: var(--accent); background: transparent; border: 0; border-radius: 6px;
  font-size: 11px; white-space: nowrap;
}
.library-create { margin-left: auto; padding: 3px 2px; }
.library-create:hover, .place-action:hover { background: var(--accent-bg); }
.library-search {
  flex-direction: row; gap: 5px; margin: 8px 2px; padding: 0 8px; min-height: 30px;
  color: var(--quiet); background: var(--field); border: 1px solid var(--line); border-radius: 8px;
}
.library-search input[type='search'] { color: var(--ink); border: 0; background: transparent; box-shadow: none; padding: 5px 0; font-size: 12px; }
.library-search:focus-within { outline: 2px solid var(--accent); }
.library-list { overflow: auto; overscroll-behavior: contain; min-height: 0; list-style: none; margin: 0; padding: 1px 3px 10px; }
.library-item {
  margin-bottom: 5px; padding: 8px 8px 4px; border: 1px solid var(--line);
  border-radius: 11px; background: var(--card); cursor: grab;
}
.library-item:hover, .library-item:focus-within { border-color: color-mix(in srgb, var(--accent) 55%, var(--line)); }
.library-identity { gap: 4px; font-size: 12px; }
.library-dot { width: 6px; height: 6px; flex: none; border-radius: 50%; background: var(--quiet); }
.library-dot.online { background: var(--green); animation: heartbeat 2.8s ease-out infinite; }
.library-identity b, .library-identity strong, .library-region { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.library-identity b { max-width: 32%; font: 600 10px/1.3 Consolas, monospace; color: var(--muted); }
.library-identity strong { flex: 1; font-size: 12px; }
.stage-status { flex: none; font-size: 9px; color: var(--quiet); padding: 1px 5px; border-radius: 5px; background: var(--hover); }
.stage-status.present { color: var(--accent); background: var(--accent-bg); }
.library-detail { gap: 8px; margin: 4px 0 2px; color: var(--muted); font-size: 10px; }
.library-region { display: block; max-width: 48%; }
.library-region svg { display: inline; vertical-align: -1px; margin-right: 3px; }
.library-detail small { font-size: 10px; white-space: nowrap; }
.library-buttons { justify-content: space-between; }
.place-action { padding: 3px 4px; }
.library-buttons .icon { width: 23px; height: 23px; flex-basis: 23px; }
.library-empty { padding: 15px 6px; color: var(--muted); text-align: center; font-size: 12px; }
.collapsed .library-head h3, .collapsed .library-head .count { display: none; }
.canvas-frame { position: relative; min-width: 0; }
.drop-active .viewport { box-shadow: inset 0 0 0 2px var(--accent); }
.graph-card.arriving, .library-item.arriving { outline: 2px solid var(--accent); animation: arrivalPulse 1.1s var(--ease) both; }
@keyframes arrivalPulse { from { outline-offset: 5px; outline-color: var(--accent); } to { outline-offset: 0; outline-color: transparent; } }
.empty-board { position: absolute; inset: 35% 20px auto; z-index: 1; display: grid; justify-items: center; gap: 5px; text-align: center; color: var(--muted); font-size: 12px; pointer-events: none; }
.empty-board strong { color: var(--ink); font-size: 15px; }
.connect-banner { position: absolute; top: 6px; left: 50%; transform: translateX(-50%); z-index: 2; gap: 8px; width: max-content; max-width: 100%; padding: 4px 6px 4px 12px; border: 1px solid var(--line); border-radius: 12px; background: var(--accent-bg); font-size: 12px; box-shadow: var(--shadow); }
.connect-banner button { margin-left: auto; }
.viewport {
  position: relative;
  height: var(--canvas-height);
  overflow: hidden;
  overscroll-behavior: contain;
  touch-action: none;
  background-color: var(--field);
  background-image: radial-gradient(circle, var(--line) .75px, transparent 1.1px);
  cursor: grab;
}
.viewport.hand-tool *, .viewport.hand-tool { cursor: grab; }
.viewport.panning *, .viewport.panning, .graph-card.grabbed { cursor: grabbing; }
.camera-plane { position: absolute; inset: 0; overflow: clip; }
.world { position: absolute; left: 0; top: 0; width: 1px; height: 1px; overflow: visible; transform-origin: 0 0; user-select: none; will-change: transform; }
.wires { position: absolute; left: 0; top: 0; overflow: visible; pointer-events: none; fill: none; }
.group-frame { position: absolute; pointer-events: none; border: 1.5px solid color-mix(in srgb, var(--section) 55%, var(--line)); border-radius: 18px; background: color-mix(in srgb, var(--section) 6%, transparent); }
[data-color='indigo'] { --section: #8574cf; }
[data-color='emerald'] { --section: #409b80; }
[data-color='sky'] { --section: #4396be; }
[data-color='amber'] { --section: #c09539; }
[data-color='rose'] { --section: #bc6886; }
[data-color='slate'] { --section: #798ba4; }
.group-head { position: relative; z-index: 1; display: flex; align-items: center; gap: 6px; min-height: 33px; padding: 4px 10px; border-radius: 16px 16px 0 0; background: color-mix(in srgb, var(--section) 12%, transparent); color: var(--ink); cursor: grab; pointer-events: auto; touch-action: none; }
.group-head:hover, .group-head:focus-within { background: color-mix(in srgb, var(--section) 16%, var(--solid)); }
.group-head:active { cursor: grabbing; }
.group-name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 13px; }
.group-head input.group-rename { flex: 1; min-width: 45px; padding: 3px 5px; font-size: 13px; }
.group-tools { display: flex; align-items: center; gap: 2px; opacity: 0; transition: opacity .14s; }
.group-head:hover .group-tools, .group-head:focus-within .group-tools { opacity: 1; }
.group-tools .icon { width: 22px; height: 22px; flex-basis: 22px; }
.group-tools .icon svg { width: 12px; height: 12px; }
.swatch { width: 12px; height: 12px; border-radius: 50%; padding: 0; background: var(--section); border: 2px solid transparent; }
.swatch[aria-pressed='true'] { border-color: var(--solid); outline: 1px solid var(--section); }
.resize-handle { position: absolute; z-index: 1; right: 0; bottom: 0; width: 21px; height: 21px; padding: 0; border: 0; background: transparent; cursor: nwse-resize; pointer-events: auto; touch-action: none; }
.resize-handle::after { content: ''; position: absolute; inset: 3px 5px 5px 3px; border: solid var(--section); border-width: 0 2px 2px 0; border-bottom-right-radius: 7px; }
.camera-dock {
  display: flex; align-items: center; position: absolute; right: 12px; bottom: 12px; gap: 4px;
  padding: 4px; border: 1px solid var(--line); border-radius: 12px;
  background: var(--card); backdrop-filter: blur(14px); box-shadow: var(--shadow);
}
.camera-dock .zoom-control { border: 0; border-right: 1px solid var(--line); border-radius: 0; background: transparent; }
.camera-dock .btn { border: 0; background: transparent; min-height: 29px; padding: 4px 7px; }
.wire, .preview { stroke-width: 2; stroke-linecap: round; }
.violet { --wire: var(--accent); }
.blue { --wire: var(--blue); }
.emerald { --wire: var(--green); }
.wire { stroke: var(--wire); }
.route-edge.related .wire, .preview { stroke-dasharray: 14 5; animation: flowDash 3.8s linear infinite; }
.route-edge.inactive .wire { stroke: var(--quiet); stroke-dasharray: 1 5; animation: none; }
.preview { stroke: var(--accent); stroke-width: 3; animation-duration: .8s; }
.route-edge, .edge-label, .graph-card {
  transition: opacity 220ms var(--ease), transform 220ms var(--ease), filter 220ms ease;
}
.route-edge.related .wire {
  stroke-width: 3; filter: drop-shadow(0 0 2px color-mix(in srgb, var(--wire) 52%, transparent));
}
.route-edge.related, .edge-label.related, .graph-card.related { opacity: 1; }
.route-edge.dimmed, .edge-label.dimmed, .graph-card.dimmed { opacity: .24; }
.edge-label.related, .graph-card.related {
  filter: drop-shadow(0 2px 5px color-mix(in srgb, var(--wire, var(--accent)) 20%, transparent));
}
.edge-label {
  position: absolute;
  transform: translate(-50%, -50%);
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: var(--badge-width);
  max-width: 268px;
  min-height: var(--badge-height);
  padding: 4px 8px;
  border: 1px solid color-mix(in srgb, var(--wire) 42%, var(--line));
  border-radius: 12px;
  background: var(--solid);
  color: var(--ink);
  line-height: 1.3;
}
.edge-main {
  flex: 1;
  min-width: 0;
  border: 0;
  background: transparent;
  padding: 0;
  color: inherit;
  text-align: left;
  cursor: pointer;
}
.edge-quick-actions {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  padding-left: 6px;
  border-left: 1px solid var(--line);
  flex: none;
}
.edge-quick-actions .icon {
  width: 24px;
  height: 24px;
  padding: 0;
}
.edge-label:hover, .edge-label:focus-within { border-color: var(--wire); }
.edge-label:hover .edge-main { color: var(--wire); }
.edge-label strong, .node-name, .node-code, .region { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.edge-heading { display: flex; align-items: center; justify-content: flex-start; gap: 4px; }
.edge-label strong { min-width: 0; font-size: 12px; }
.edge-label i { flex: none; width: 6px; height: 6px; border-radius: 50%; background: var(--wire); }
.edge-label small { display: block; font-size: 11px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.edge-label.inactive { --wire: var(--quiet); border-style: dashed; }
.route-status { flex: none; border-radius: 4px; padding: 1px 3px; background: var(--hover); color: var(--muted); font-size: 9px; }
.graph-card {
  position: absolute;
  width: var(--card-width);
  height: var(--card-height);
  background: var(--solid);
  border: 1px solid var(--line);
  border-radius: 16px;
  padding: 9px 13px 10px 15px;
  box-shadow: inset 0 1px var(--rim);
  touch-action: none;
  cursor: grab;
}
.physical-card { --status-color: var(--green); --status-bg: var(--green-bg); display: flex; flex-direction: column; }
.physical-card.unavailable { --status-color: var(--red); --status-bg: var(--red-bg); }
.physical-card.paused { --status-color: var(--amber); --status-bg: var(--amber-bg); }
.physical-card::before {
  content: ''; position: absolute; left: 0; top: 12px; bottom: 12px; width: 3px; border-radius: 4px;
  background: var(--status-color);
}
.node-top { justify-content: space-between; gap: 4px; color: var(--quiet); }
.node-identity { min-width: 0; gap: 5px; }
.node-code { font: 600 11px/1.3 Consolas, monospace; letter-spacing: .05em; color: var(--muted); }
.node-actions { gap: 2px; }
.node-actions .icon { width: 25px; height: 25px; flex-basis: 25px; border-radius: 7px; }
.node-actions .icon svg { width: 13px; height: 13px; }
.node-actions .icon:hover { color: var(--accent); background: var(--accent-bg); }
.node-heading { gap: 5px; margin: 2px 0 5px; }
.node-name { flex: 1; min-width: 0; font-size: 15px; line-height: 1.4; }
.node-meta { gap: 6px; font-size: 10px; color: var(--muted); }
.node-status { flex: none; gap: 4px; padding: 1px 5px; border-radius: 6px; color: var(--status-color); background: var(--status-bg); font-size: 10px; font-weight: 600; }
.node-status i { width: 5px; height: 5px; }
.region { max-width: 42%; border-radius: 6px; background: var(--hover); color: var(--muted); padding: 1px 5px; font-size: 10px; }
.region svg { display: inline; vertical-align: -1px; margin-right: 3px; }
.sockets { font-size: 10px; white-space: nowrap; letter-spacing: -.02em; }
.sockets span { color: var(--quiet); }
.node-identity { font-size: 10px; }
.entry-badge { align-self: flex-start; max-width: 100%; font-size: 11px; color: var(--accent); background: var(--accent-bg); padding: 3px 5px; border-radius: 5px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.node-code { max-width: 32%; }
.node-heading { margin-block: 9px 7px; }
.port-dot { position: absolute; top: 50%; width: 10px; height: 10px; border: 2px solid var(--solid); border-radius: 50%; background: var(--accent); box-shadow: 0 0 0 1px var(--line); }
.port-dot.in { left: 0; transform: translate(-50%,-50%); }
.port-dot.out { right: 0; transform: translate(50%,-50%); }
.route-strip, .create-direct { margin-top: auto; border-radius: 8px; border: 1px solid var(--line); background: var(--field); text-align: left; }
.route-strip { display: grid; grid-template-columns: minmax(0,1fr) auto; align-items: center; padding: 4px 8px; gap: 1px 6px; }
.route-strip strong, .route-strip span { grid-column: 1; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.route-strip strong { color: var(--ink); font-size: 12px; }
.route-strip span { color: var(--muted); font: 11px/1.5 Consolas, monospace; }
.route-strip b { grid-column: 2; grid-row: 1; color: var(--wire); font-size: 10px; }
.route-strip small { grid-column: 2; grid-row: 2; font-size: 10px; color: var(--muted); }
.route-strip:hover { border-color: var(--wire); }
.create-direct { display: flex; align-items: center; justify-content: center; gap: 4px; padding: 7px; color: var(--accent); font-size: 12px; }
.viewport[data-mode='relay'] .physical-card { justify-content: center; }
.overview .node-name { font-size: 17px; }
.handle {
  position: absolute;
  top: 50%;
  display: grid;
  place-items: center;
  width: 26px;
  height: 26px;
  padding: 0;
  color: var(--accent);
  border: 0;
  border-radius: 50%;
  background: transparent;
  touch-action: none;
  cursor: crosshair;
}
.handle::before { content: ''; position: absolute; inset: 4px; border-radius: 50%; background: var(--solid); border: 1.5px solid var(--accent); }
.handle svg { position: relative; width: 12px; height: 12px; }
.output { right: -1px; transform: translate(50%, -50%); }
.input { left: -1px; transform: translate(-50%, -50%); }
.input::before { inset: 7px; border-color: var(--quiet); }
.handle:disabled { opacity: 1; }
.output:disabled { color: var(--quiet); opacity: .65; }
.eligible { cursor: crosshair; }
.eligible:hover, .hovered { border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-bg); }
.eligible .input::before, .output[aria-pressed='true']::before { background: var(--accent-bg); border-color: var(--accent); animation: pulse 1.5s ease-out infinite; }
.topology-menu { min-width: 140px; }
@keyframes flowDash { to { stroke-dashoffset: -38; } }
@keyframes heartbeat {
  0%, 20% { box-shadow: 0 0 0 0 color-mix(in srgb, var(--green) 30%, transparent); }
  70%, 100% { box-shadow: 0 0 0 5px transparent; }
}
@keyframes pulse { 65%, 100% { box-shadow: 0 0 0 6px transparent; } 0% { box-shadow: 0 0 0 0 var(--accent); } }
@container (max-width: 740px) {
  .studio-body, .studio-body.collapsed { grid-template-columns: minmax(0, 1fr); }
  .node-library { height: auto; max-height: 240px; padding: 6px 10px; border-right: 0; border-bottom: 1px solid var(--line); }
  .library-list { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(185px, 100%), 1fr)); gap: 4px; padding: 0 2px; }
  .library-item { margin-bottom: 0; }
  .collapsed .library-head h3, .collapsed .library-head .count { display: block; }
}
@media (hover: none) { .group-tools { opacity: 1; } }
@media (max-width: 650px) {
  .workbench-head { padding: 13px 12px 10px; }
  .topology-bar { padding: 8px 12px; }
  .workbench-title h2 { font-size: 17px; }
  .workbench-actions { flex-wrap: wrap; }
  .board-tabs button { padding-inline: 8px; }
  .canvas-tip { align-items: flex-start; padding-inline: 12px; }
}
@media (prefers-reduced-motion: reduce) {
  .wire, .preview, .metric.availability.live i, .library-dot.online, .graph-card.arriving, .library-item.arriving,
  .eligible .input::before, .output[aria-pressed='true']::before { animation: none; }
  .route-edge, .edge-label, .graph-card, .board-tabs button { transition: none; }
}
</style>
