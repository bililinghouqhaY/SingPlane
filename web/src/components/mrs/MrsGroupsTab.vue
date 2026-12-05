<script setup lang="ts">
import { computed, ref } from 'vue'
import { ArrowDown, ArrowUp, ArrowUpToLine, ChevronDown, Copy, Pencil, Plus, RotateCcw, Trash2, X } from 'lucide-vue-next'
import type { MRSProxyGroup } from '../../types'
import { mergeByName, reorderByName } from '../../lib/mrs'

const props = defineProps<{
  mode: 'global' | 'user'
  groups: MRSProxyGroup[]
  availableGroupNames: string[]
  availableProviderNames: string[]
  availableProxyNames?: string[]
  globalGroups?: MRSProxyGroup[]
  disabledGroups?: string[]
  groupOrder?: string[]
}>()
const emit = defineEmits<{
  'update:groups': [value: MRSProxyGroup[]]
  'update:disabledGroups': [value: string[]]
  'update:groupOrder': [value: string[]]
}>()

const categories = { base: '基础', region: '地区', platform: '平台', custom: '自定义' } as const
const category = ref<keyof typeof categories | ''>('')
const search = ref('')
const expanded = ref(-1)
const extraName = ref('')
const input = (event: Event) => (event.target as HTMLInputElement).value
const checked = (event: Event) => (event.target as HTMLInputElement).checked

interface GroupRow {
  key: string
  kind: 'local' | 'custom' | 'override' | 'inherited'
  group: MRSProxyGroup
  localIndex: number
  globalEnabled: boolean
}

const rows = computed<GroupRow[]>(() => {
  if (props.mode === 'global') {
    return props.groups.map((group, i) => ({
      key: 'local-' + i,
      kind: 'local',
      group,
      localIndex: i,
      globalEnabled: true,
    }))
  }
  const globals = props.globalGroups ?? []
  const globalByName = new Map(globals.map(g => [g.name, g]))
  const baseRows: GroupRow[] = globals.map(group => ({
    key: 'global-' + group.name,
    kind: 'inherited',
    group,
    localIndex: -1,
    globalEnabled: group.enabled,
  }))
  const userRows: GroupRow[] = props.groups.map((group, i) => ({
    key: 'user-' + i,
    kind: globalByName.has(group.name) ? 'override' : 'custom',
    group,
    localIndex: i,
    globalEnabled: globalByName.get(group.name)?.enabled ?? true,
  }))
  const merged = mergeByName(baseRows, userRows, r => r.group.name)
  return reorderByName(merged, props.groupOrder, r => r.group.name)
})

const visible = computed(() => rows.value
  .map((row, rowIndex) => ({ row, rowIndex }))
  .filter(({ row }) =>
    (!category.value || row.group.category === category.value) &&
    row.group.name.toLowerCase().includes(search.value.trim().toLowerCase())))

const hasCustomOrder = computed(() => props.mode === 'user' && (props.groupOrder?.length ?? 0) > 0)

function isDisabledByUser(name: string) {
  return (props.disabledGroups ?? []).includes(name)
}

function setDisabledByUser(name: string, enabled: boolean) {
  const current = props.disabledGroups ?? []
  const next = enabled ? current.filter(item => item !== name) : [...new Set([...current, name])]
  emit('update:disabledGroups', next)
}

function edit(i: number, patch: Partial<MRSProxyGroup>) {
  const prevName = props.groups[i]?.name
  const nextGroups = props.groups.map((group, j) => i === j ? { ...group, ...patch } : group)
  emit('update:groups', nextGroups)
  if (props.mode === 'user' && patch.name !== undefined && prevName !== undefined && patch.name !== prevName && props.groupOrder?.length) {
    const idx = props.groupOrder.indexOf(prevName)
    if (idx >= 0) {
      const nextOrder = props.groupOrder.slice()
      if (patch.name.trim() === '') nextOrder.splice(idx, 1)
      else nextOrder[idx] = patch.name
      emit('update:groupOrder', [...new Set(nextOrder.filter(Boolean))])
    }
  }
}

function open(i: number) {
  expanded.value = i
  extraName.value = ''
}

function uniqueName(base: string) {
  const used = new Set([
    ...props.groups.map(g => g.name),
    ...(props.globalGroups ?? []).map(g => g.name),
    ...props.availableGroupNames,
  ])
  let name = base
  for (let n = 2; used.has(name); n++) name = base + ' ' + n
  return name
}

function add(sourceRow?: GroupRow) {
  const original = sourceRow?.group
  const group: MRSProxyGroup = original
    ? { ...original, enabled: true, name: uniqueName(original.name + ' 副本'), proxies: [...original.proxies], use: [...original.use] }
    : {
        enabled: true, hidden: false, name: uniqueName('新分组'), category: category.value || 'custom', type: 'select',
        proxies: [], use: [], include_all: false, exclude_type: '', filter: '', exclude_filter: '', url: '', interval: 0, tolerance: 0,
      }
  // Snapshot effective order BEFORE mutating props.groups so the new name is never inserted twice.
  const prevNames = props.mode === 'user' ? rows.value.map(r => r.group.name).filter(Boolean) : []
  const list = props.groups.slice()
  const insertAt = sourceRow && sourceRow.localIndex >= 0 ? sourceRow.localIndex + 1 : list.length
  list.splice(insertAt, 0, group)
  search.value = ''
  emit('update:groups', list)

  if (props.mode === 'user' && (sourceRow || props.groupOrder?.length)) {
    const names = prevNames.filter(n => n !== group.name)
    if (sourceRow) {
      const idx = names.indexOf(sourceRow.group.name)
      if (idx >= 0) names.splice(idx + 1, 0, group.name)
      else names.push(group.name)
    } else {
      names.push(group.name)
    }
    emit('update:groupOrder', [...new Set(names)])
  }
  open(insertAt)
}

function overrideInherited(row: GroupRow) {
  const clone: MRSProxyGroup = {
    ...row.group,
    enabled: !isDisabledByUser(row.group.name) && row.group.enabled,
    proxies: [...row.group.proxies],
    use: [...row.group.use],
  }
  const list = [...props.groups, clone]
  if (isDisabledByUser(row.group.name)) setDisabledByUser(row.group.name, true)
  emit('update:groups', list)
  open(list.length - 1)
}

function remove(i: number) {
  const target = props.groups[i]
  emit('update:groups', props.groups.filter((_, j) => j !== i))
  if (props.mode === 'user' && target && props.groupOrder?.length) {
    const stillInGlobal = (props.globalGroups ?? []).some(g => g.name === target.name)
    if (!stillInGlobal) {
      emit('update:groupOrder', props.groupOrder.filter(name => name !== target.name))
    }
  }
  if (expanded.value >= i) open(expanded.value === i ? -1 : expanded.value - 1)
}

function moveRow(fromRowIndex: number, toRowIndex?: number) {
  if (toRowIndex === undefined || fromRowIndex === toRowIndex) return
  if (props.mode === 'global') {
    const list = props.groups.slice()
    ;[list[fromRowIndex], list[toRowIndex]] = [list[toRowIndex], list[fromRowIndex]]
    if (expanded.value === fromRowIndex) expanded.value = toRowIndex
    else if (expanded.value === toRowIndex) expanded.value = fromRowIndex
    emit('update:groups', list)
    return
  }
  const fromName = rows.value[fromRowIndex]?.group.name
  const toName = rows.value[toRowIndex]?.group.name
  if (!fromName || !toName || fromName === toName) return
  const names = [...new Set(rows.value.map(r => r.group.name).filter(Boolean))]
  const a = names.indexOf(fromName)
  const b = names.indexOf(toName)
  if (a < 0 || b < 0) return
  ;[names[a], names[b]] = [names[b], names[a]]
  emit('update:groupOrder', names)
}

function moveRowToTop(rowIndex: number) {
  if (rowIndex <= 0) return
  if (props.mode === 'global') {
    const list = props.groups.slice()
    const [item] = list.splice(rowIndex, 1)
    list.unshift(item)
    if (expanded.value === rowIndex) expanded.value = 0
    else if (expanded.value >= 0 && expanded.value < rowIndex) expanded.value += 1
    emit('update:groups', list)
    return
  }
  const targetName = rows.value[rowIndex]?.group.name
  if (!targetName) return
  const names = [...new Set(rows.value.map(r => r.group.name).filter(Boolean))]
  const idx = names.indexOf(targetName)
  if (idx <= 0) return
  names.splice(idx, 1)
  names.unshift(targetName)
  emit('update:groupOrder', names)
}

function toggle(list: string[], name: string) {
  return list.includes(name) ? list.filter(item => item !== name) : [...list, name]
}

function proxyChoices(group: MRSProxyGroup) {
  return [...new Set([
    'DIRECT',
    'REJECT',
    ...(props.availableProxyNames ?? []),
    ...props.availableGroupNames,
    ...group.proxies,
  ])].filter(name => name !== group.name)
}

function moveProxy(i: number, index: number, offset: number) {
  const list = props.groups[i].proxies.slice()
  const [item] = list.splice(index, 1)
  list.splice(index + offset, 0, item)
  edit(i, { proxies: list })
}

function addName(i: number) {
  const value = extraName.value.trim()
  if (!value || value === props.groups[i].name) return
  edit(i, { proxies: [...new Set([...props.groups[i].proxies, value])] })
  extraName.value = ''
}
</script>

<template>
  <div class="groups">
    <section class="glass panel">
      <header class="card-head wrap">
        <div>
          <h3>{{ mode === 'user' ? '生效策略组顺序（继承 + 专属统一混排）' : '策略组' }}</h3>
          <p v-if="mode === 'user'" class="hint">私有分组可直接上移或置顶到任意全局分组之前，同时继续自动同步全局模板的新增分组与规则。</p>
        </div>
        <div class="head-actions">
          <button v-if="hasCustomOrder" type="button" class="btn mini" title="恢复默认顺序（全局在前、私有在后）" @click="emit('update:groupOrder', [])">
            <RotateCcw :size="14" />重置顺序
          </button>
          <button type="button" class="btn mini" @click="add()"><Plus :size="15" />添加分组</button>
        </div>
      </header>
      <div class="filters-row">
        <input v-model="search" type="search" aria-label="搜索分组" placeholder="搜索分组名称">
        <select v-model="category" aria-label="筛选分组类别">
          <option value="">全部</option>
          <option v-for="(label, key) in categories" :key="key" :value="key">{{ label }}</option>
        </select>
      </div>
      <p v-if="!visible.length" class="muted">没有符合条件的分组</p>
      <article v-for="({ row, rowIndex }, pos) in visible" :key="row.key" class="group" :class="{ inherited: row.kind === 'inherited' }">
        <header class="summary">
          <span class="order-index">{{ rowIndex + 1 }}</span>
          <button v-if="row.localIndex >= 0" type="button" class="group-title" :aria-expanded="expanded === row.localIndex"
            @click="open(expanded === row.localIndex ? -1 : row.localIndex)">
            <ChevronDown :size="16" :class="{ rotated: expanded !== row.localIndex }" />
            <strong>{{ row.group.name || '未命名分组' }}</strong>
          </button>
          <div v-else class="group-title static">
            <strong>{{ row.group.name || '未命名分组' }}</strong>
          </div>
          <span v-if="row.kind === 'custom'" class="pill accent">用户专属</span>
          <span v-else-if="row.kind === 'override'" class="pill accent">覆写全局</span>
          <span v-else-if="row.kind === 'inherited'" class="pill neutral">继承全局</span>
          <small>{{ categories[row.group.category as keyof typeof categories] ?? row.group.category }}</small>
          <span v-if="row.group.hidden" class="pill neutral">已隐藏</span>

          <template v-if="row.localIndex >= 0">
            <label class="check-row">
              <input type="checkbox" :checked="row.group.enabled && !isDisabledByUser(row.group.name)"
                @change="edit(row.localIndex, { enabled: checked($event) }); if (checked($event) && isDisabledByUser(row.group.name)) setDisabledByUser(row.group.name, true)">启用
            </label>
            <label class="check-row" title="开启后输出 hidden: true，在客户端策略组列表中隐藏">
              <input type="checkbox" :checked="!!row.group.hidden" @change="edit(row.localIndex, { hidden: checked($event) })">隐藏
            </label>
          </template>
          <template v-else>
            <label class="check-row" :title="row.globalEnabled ? '勾选启用，取消勾选可仅对该用户隐藏此全局分组' : '全局模板中已禁用此分组'">
              <input type="checkbox" :checked="row.globalEnabled && !isDisabledByUser(row.group.name)" :disabled="!row.globalEnabled"
                @change="setDisabledByUser(row.group.name, checked($event))">启用
            </label>
          </template>

          <div class="controls">
            <button type="button" class="icon" title="置顶到最前" aria-label="置顶分组" :disabled="rowIndex === 0" @click="moveRowToTop(rowIndex)">
              <ArrowUpToLine :size="15" />
            </button>
            <button type="button" class="icon" aria-label="上移分组" :disabled="pos === 0" @click="moveRow(rowIndex, visible[pos - 1]?.rowIndex)">
              <ArrowUp />
            </button>
            <button type="button" class="icon" aria-label="下移分组" :disabled="pos === visible.length - 1" @click="moveRow(rowIndex, visible[pos + 1]?.rowIndex)">
              <ArrowDown />
            </button>
            <button v-if="row.kind === 'inherited'" type="button" class="icon" title="覆写编辑此全局分组（例如置顶插入私有节点）" aria-label="覆写编辑分组"
              @click="overrideInherited(row)">
              <Pencil :size="15" />
            </button>
            <button type="button" class="icon" aria-label="复制分组" @click="add(row)"><Copy /></button>
            <button v-if="row.kind === 'override'" type="button" class="icon danger-text" title="恢复继承全局模板设置" aria-label="恢复继承"
              @click="remove(row.localIndex)">
              <RotateCcw :size="15" />
            </button>
            <button v-else-if="row.localIndex >= 0" type="button" class="icon danger-text" aria-label="删除分组" @click="remove(row.localIndex)">
              <Trash2 />
            </button>
          </div>
        </header>

        <div v-if="row.localIndex >= 0 && expanded === row.localIndex" class="editor">
          <label>名称<input :value="row.group.name" @input="edit(row.localIndex, { name: input($event) })"></label>
          <label>类别<select :value="row.group.category" @change="edit(row.localIndex, { category: input($event) as MRSProxyGroup['category'] })">
            <option v-for="(label, key) in categories" :key="key" :value="key">{{ label }}</option></select></label>
          <label>类型<select :value="row.group.type" @change="edit(row.localIndex, { type: input($event) as MRSProxyGroup['type'] })">
            <option v-for="type in ['select','url-test','fallback','load-balance']" :key="type">{{ type }}</option></select></label>
          <label class="check-row"><input type="checkbox" :checked="row.group.include_all" @change="edit(row.localIndex, { include_all: checked($event) })">包含全部节点</label>
          <label class="check-row"><input type="checkbox" :checked="!!row.group.hidden" @change="edit(row.localIndex, { hidden: checked($event) })">在客户端面板隐藏此策略组（hidden）</label>
          <label>排除节点类型<input :value="row.group.exclude_type" @input="edit(row.localIndex, { exclude_type: input($event) })"></label>
          <label>匹配名称（正则）<input :value="row.group.filter" @input="edit(row.localIndex, { filter: input($event) })"></label>
          <label>排除名称（正则）<input :value="row.group.exclude_filter" @input="edit(row.localIndex, { exclude_filter: input($event) })"></label>
          <label>测试地址<input :value="row.group.url" @input="edit(row.localIndex, { url: input($event) })"></label>
          <label>测速间隔（秒）<input type="number" min="0" :value="row.group.interval" @input="edit(row.localIndex, { interval: Number(input($event)) })"></label>
          <label>切换容差（毫秒）<input type="number" min="0" :value="row.group.tolerance" @input="edit(row.localIndex, { tolerance: Number(input($event)) })"></label>
          <fieldset><legend>使用订阅源</legend><div class="chips">
            <label v-for="name in new Set([...availableProviderNames, ...row.group.use])" :key="name" class="check-row chip">
              <input type="checkbox" :checked="row.group.use.includes(name)" @change="edit(row.localIndex, { use: toggle(row.group.use, name) })">{{ name }}</label>
            <small v-if="!availableProviderNames.length && !row.group.use.length">暂无订阅源</small>
          </div></fieldset>
          <fieldset><legend>成员节点与策略组</legend><div class="chips">
            <button v-for="name in proxyChoices(row.group)" :key="name" type="button" class="chip choice" :aria-pressed="row.group.proxies.includes(name)"
              @click="edit(row.localIndex, { proxies: toggle(row.group.proxies, name) })">{{ name }}</button>
          </div>
          <div class="filters-row manual"><input v-model="extraName" aria-label="其他成员名称" placeholder="其他节点名称" @keydown.enter.prevent="addName(row.localIndex)">
            <button type="button" class="btn mini" :disabled="!extraName.trim()" @click="addName(row.localIndex)">添加成员</button></div>
          <ol class="members">
            <li v-for="(name, n) in row.group.proxies" :key="n"><span>{{ n + 1 }}. {{ name }}</span>
              <button type="button" class="icon" :aria-label="'上移 ' + name" :disabled="n === 0" @click="moveProxy(row.localIndex, n, -1)"><ArrowUp /></button>
              <button type="button" class="icon" :aria-label="'下移 ' + name" :disabled="n === row.group.proxies.length - 1" @click="moveProxy(row.localIndex, n, 1)"><ArrowDown /></button>
              <button type="button" class="icon" :aria-label="'移除 ' + name" @click="edit(row.localIndex, { proxies: row.group.proxies.filter((_, j) => j !== n) })"><X /></button></li>
          </ol></fieldset>
        </div>
      </article>
    </section>
  </div>
</template>

<style scoped>
.groups { display: grid; grid-template-columns: minmax(0, 1fr); gap: 14px; min-width: 0; }
.panel { min-width: 0; max-width: 100%; }
.card-head > div { min-width: 0; }
.head-actions { display: flex; align-items: center; gap: 7px; flex-wrap: wrap; max-width: 100%; }
.hint { margin: 4px 0 0; font-size: 12px; color: var(--muted); }
.filters-row { display: flex; flex-wrap: wrap; gap: 9px; align-items: center; margin: 0 0 14px; min-width: 0; }
.filters-row input { flex: 1 1 180px; min-width: 0; }
.filters-row select { width: auto; max-width: 100%; }
.group { border-top: 1px solid var(--line); min-width: 0; content-visibility: auto; contain-intrinsic-size: auto 52px; }
.group.inherited .summary { opacity: 0.92; }
.summary, .group-title, .controls, .chips, .members li { display: flex; align-items: center; gap: 7px; }
.summary { flex-wrap: wrap; padding: 9px 0; min-width: 0; }
.order-index { width: 22px; text-align: right; font-size: 11px; color: var(--muted); font-variant-numeric: tabular-nums; flex-shrink: 0; }
.group-title { margin-right: auto; text-align: left; min-width: 0; max-width: 100%; overflow-wrap: anywhere; }
.group-title strong { min-width: 0; overflow-wrap: anywhere; }
.group-title.static { padding-left: 4px; }
.group-title svg { color: var(--accent); }
.rotated { transform: rotate(-90deg); }
.pill.accent { color: var(--accent); background: var(--accent-bg); }
.controls { gap: 1px; flex-wrap: wrap; flex-shrink: 0; max-width: 100%; }
.editor { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 190px), 1fr)); gap: 14px; padding: 14px; margin-bottom: 10px; background: var(--card); border: 1px solid var(--line); border-radius: 15px; min-width: 0; max-width: 100%; }
fieldset { grid-column: 1 / -1; min-width: 0; margin: 0; padding: 0; border: 0; }
legend { font-weight: 600; font-size: 13px; }
.chips { flex-wrap: wrap; padding-top: 9px; }
.chip { border: 1px solid var(--line); background: var(--field); padding: 5px 10px; border-radius: 12px; overflow-wrap: anywhere; max-width: 100%; }
.choice { color: var(--muted); font-size: 12px; }
.choice[aria-pressed="true"] { color: var(--accent); background: var(--accent-bg); border-color: var(--accent); }
.manual { margin: 10px 0; }
.members { margin: 0; padding: 0; }
.members li + li { border-top: 1px solid var(--line); }
.members span { margin-right: auto; overflow-wrap: anywhere; }
</style>
