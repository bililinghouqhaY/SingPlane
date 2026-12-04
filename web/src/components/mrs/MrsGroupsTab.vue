<script setup lang="ts">
import { computed, ref } from 'vue'
import { ArrowDown, ArrowUp, ChevronDown, Copy, Plus, Trash2, X } from 'lucide-vue-next'
import type { MRSProxyGroup } from '../../types'

const props = defineProps<{
  mode: 'global' | 'user'
  groups: MRSProxyGroup[]
  availableGroupNames: string[]
  availableProviderNames: string[]
  globalGroups?: MRSProxyGroup[]
  disabledGroups?: string[]
}>()
const emit = defineEmits<{ 'update:groups': [value: MRSProxyGroup[]]; 'update:disabledGroups': [value: string[]] }>()
const categories = { base: '基础', region: '地区', platform: '平台', custom: '自定义' } as const
const category = ref<keyof typeof categories | ''>('')
const search = ref('')
const expanded = ref(-1)
const extraName = ref('')
const visible = computed(() => props.groups.map((group, i) => ({ group, i })).filter(({ group }) =>
  (!category.value || group.category === category.value) && group.name.toLowerCase().includes(search.value.trim().toLowerCase())))
const input = (event: Event) => (event.target as HTMLInputElement).value
const checked = (event: Event) => (event.target as HTMLInputElement).checked

function edit(i: number, patch: Partial<MRSProxyGroup>) {
  emit('update:groups', props.groups.map((group, j) => i === j ? { ...group, ...patch } : group))
}
function open(i: number) {
  expanded.value = i
  extraName.value = ''
}
function uniqueName(base: string) {
  const used = new Set([...props.groups.map(g => g.name), ...props.availableGroupNames])
  let name = base
  for (let n = 2; used.has(name); n++) name = base + ' ' + n
  return name
}
function add(source?: number) {
  const original = source === undefined ? undefined : props.groups[source]
  const group: MRSProxyGroup = original
    ? { ...original, name: uniqueName(original.name + ' 副本'), proxies: [...original.proxies], use: [...original.use] }
    : { enabled: true, name: uniqueName('新分组'), category: category.value || 'custom', type: 'select', proxies: [], use: [],
        include_all: false, exclude_type: '', filter: '', exclude_filter: '', url: '', interval: 0, tolerance: 0 }
  const rows = props.groups.slice()
  const index = source === undefined ? rows.length : source + 1
  rows.splice(index, 0, group)
  search.value = ''
  emit('update:groups', rows)
  open(index)
}
function remove(i: number) {
  emit('update:groups', props.groups.filter((_, j) => j !== i))
  if (expanded.value >= i) open(expanded.value === i ? -1 : expanded.value - 1)
}
function move(i: number, j?: number) {
  if (j === undefined) return
  const rows = props.groups.slice()
  ;[rows[i], rows[j]] = [rows[j], rows[i]]
  if (expanded.value === i) expanded.value = j
  else if (expanded.value === j) expanded.value = i
  emit('update:groups', rows)
}
function toggle(list: string[], name: string) {
  return list.includes(name) ? list.filter(item => item !== name) : [...list, name]
}
function proxyChoices(group: MRSProxyGroup) {
  return [...new Set(['DIRECT', 'REJECT', ...props.availableGroupNames, ...group.proxies])].filter(name => name !== group.name)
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
      <header class="card-head wrap"><h3>{{ mode === 'user' ? '用户专属策略组' : '策略组' }}</h3>
        <button type="button" class="btn mini" @click="add()"><Plus :size="15" />添加分组</button></header>
      <div class="filters-row"><input v-model="search" type="search" aria-label="搜索分组" placeholder="搜索分组名称">
        <select v-model="category" aria-label="筛选分组类别"><option value="">全部</option><option v-for="(label, key) in categories" :key="key" :value="key">{{ label }}</option></select></div>
      <p v-if="!visible.length" class="muted">没有符合条件的分组</p>
      <article v-for="({ group, i }, pos) in visible" :key="i" class="group">
        <header class="summary">
          <button type="button" class="group-title" :aria-expanded="expanded === i" @click="open(expanded === i ? -1 : i)">
            <ChevronDown :size="16" :class="{ rotated: expanded !== i }" /><strong>{{ group.name || '未命名分组' }}</strong></button>
          <small>{{ categories[group.category as keyof typeof categories] ?? group.category }}</small>
          <label class="check-row"><input type="checkbox" :checked="group.enabled" @change="edit(i, { enabled: checked($event) })">启用</label>
          <div class="controls">
            <button type="button" class="icon" aria-label="上移分组" :disabled="pos === 0" @click="move(i, visible[pos - 1]?.i)"><ArrowUp /></button>
            <button type="button" class="icon" aria-label="下移分组" :disabled="pos === visible.length - 1" @click="move(i, visible[pos + 1]?.i)"><ArrowDown /></button>
            <button type="button" class="icon" aria-label="复制分组" @click="add(i)"><Copy /></button>
            <button type="button" class="icon danger-text" aria-label="删除分组" @click="remove(i)"><Trash2 /></button>
          </div>
        </header>
        <div v-if="expanded === i" class="editor">
          <label>名称<input :value="group.name" @input="edit(i, { name: input($event) })"></label>
          <label>类别<select :value="group.category" @change="edit(i, { category: input($event) as MRSProxyGroup['category'] })">
            <option v-for="(label, key) in categories" :key="key" :value="key">{{ label }}</option></select></label>
          <label>类型<select :value="group.type" @change="edit(i, { type: input($event) as MRSProxyGroup['type'] })">
            <option v-for="type in ['select','url-test','fallback','load-balance']" :key="type">{{ type }}</option></select></label>
          <label class="check-row"><input type="checkbox" :checked="group.include_all" @change="edit(i, { include_all: checked($event) })">包含全部节点</label>
          <label>排除节点类型<input :value="group.exclude_type" @input="edit(i, { exclude_type: input($event) })"></label>
          <label>匹配名称（正则）<input :value="group.filter" @input="edit(i, { filter: input($event) })"></label>
          <label>排除名称（正则）<input :value="group.exclude_filter" @input="edit(i, { exclude_filter: input($event) })"></label>
          <label>测试地址<input :value="group.url" @input="edit(i, { url: input($event) })"></label>
          <label>测速间隔（秒）<input type="number" min="0" :value="group.interval" @input="edit(i, { interval: Number(input($event)) })"></label>
          <label>切换容差（毫秒）<input type="number" min="0" :value="group.tolerance" @input="edit(i, { tolerance: Number(input($event)) })"></label>
          <fieldset><legend>使用订阅源</legend><div class="chips">
            <label v-for="name in new Set([...availableProviderNames, ...group.use])" :key="name" class="check-row chip">
              <input type="checkbox" :checked="group.use.includes(name)" @change="edit(i, { use: toggle(group.use, name) })">{{ name }}</label>
            <small v-if="!availableProviderNames.length && !group.use.length">暂无订阅源</small>
          </div></fieldset>
          <fieldset><legend>成员节点与策略组</legend><div class="chips">
            <button v-for="name in proxyChoices(group)" :key="name" type="button" class="chip choice" :aria-pressed="group.proxies.includes(name)"
              @click="edit(i, { proxies: toggle(group.proxies, name) })">{{ name }}</button>
          </div>
          <div class="filters-row manual"><input v-model="extraName" aria-label="其他成员名称" placeholder="其他节点名称" @keydown.enter.prevent="addName(i)">
            <button type="button" class="btn mini" :disabled="!extraName.trim()" @click="addName(i)">添加成员</button></div>
          <ol class="members">
            <li v-for="(name, n) in group.proxies" :key="n"><span>{{ n + 1 }}. {{ name }}</span>
              <button type="button" class="icon" :aria-label="'上移 ' + name" :disabled="n === 0" @click="moveProxy(i, n, -1)"><ArrowUp /></button>
              <button type="button" class="icon" :aria-label="'下移 ' + name" :disabled="n === group.proxies.length - 1" @click="moveProxy(i, n, 1)"><ArrowDown /></button>
              <button type="button" class="icon" :aria-label="'移除 ' + name" @click="edit(i, { proxies: group.proxies.filter((_, j) => j !== n) })"><X /></button></li>
          </ol></fieldset>
        </div>
      </article>
    </section>
    <details v-if="mode === 'user'" class="glass panel">
      <summary>继承自全局的分组 · {{ globalGroups?.length ?? 0 }} 组（已禁用 {{ disabledGroups?.length ?? 0 }} 组）</summary>
      <div class="chips">
        <label v-for="group in globalGroups" :key="group.name" class="check-row chip">
          <input type="checkbox" :checked="group.enabled && !disabledGroups?.includes(group.name)" :disabled="!group.enabled"
            @change="emit('update:disabledGroups', toggle(disabledGroups ?? [], group.name))">{{ group.name }}
        </label>
        <small v-if="!globalGroups?.length">暂无全局分组</small>
      </div>
    </details>
  </div>
</template>

<style scoped>
details summary { font-weight: 650; cursor: pointer; }
.groups { display: grid; gap: 14px; min-width: 0; }
.filters-row { display: flex; gap: 9px; align-items: center; margin: 0 0 14px; }
.filters-row select { width: auto; }
.group { border-top: 1px solid var(--line); }
.summary, .group-title, .controls, .chips, .members li { display: flex; align-items: center; gap: 7px; }
.summary { flex-wrap: wrap; padding: 9px 0; }
.group-title { margin-right: auto; text-align: left; overflow-wrap: anywhere; }
.group-title svg { color: var(--accent); }
.rotated { transform: rotate(-90deg); }
.controls { gap: 1px; }
.editor { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 190px), 1fr)); gap: 14px; padding: 14px; margin-bottom: 10px; background: var(--card); border: 1px solid var(--line); border-radius: 15px; }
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
