<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { ArrowDown, ArrowUp, Code2, ListFilter, Plus, Trash2 } from 'lucide-vue-next'
import type { MRSRuleItem } from '../../types'

const props = defineProps<{
  mode: 'global' | 'user'
  rules: MRSRuleItem[]
  targetGroups: string[]
  globalRules?: MRSRuleItem[]
  disabledRules?: string[]
}>()
const emit = defineEmits<{ 'update:rules': [value: MRSRuleItem[]]; 'update:disabledRules': [value: string[]] }>()
const kinds = ['DOMAIN','DOMAIN-SUFFIX','DOMAIN-WILDCARD','DOMAIN-REGEX','IP-CIDR','DST-PORT','RULE-SET','AND','MATCH']
const categories = { direct: '直连', reject: '拦截', ai: 'AI', media: '媒体', custom: '自定义', fallback: '兜底' }
const category = ref<keyof typeof categories | ''>('')
const search = ref('')
const displayLimit = ref(100)
const inheritedOpen = ref(false)
const batch = ref(false)
const draft = ref('')
const error = ref('')
const input = (event: Event) => (event.target as HTMLInputElement).value
const checked = (event: Event) => (event.target as HTMLInputElement).checked

// Only take the first and last fields. Logical expressions and regular expressions can contain commas.
function parse(rule: string) {
  const parts = rule.split(',')
  const type = parts.shift()?.trim() ?? ''
  const noResolve = parts.length > 1 && parts.at(-1)?.trim() === 'no-resolve'
  if (noResolve) parts.pop()
  const target = parts.pop()?.trim() ?? ''
  return { type, value: parts.join(','), target, noResolve }
}
const query = computed(() => search.value.trim().toLowerCase())
const rows = computed(() => props.rules.map((item, i) => ({ item, i, fields: parse(item.rule) }))
  .filter(({ item }) => (!category.value || item.category === category.value) &&
    (!query.value || item.rule.toLowerCase().includes(query.value))))
const displayedRows = computed(() => rows.value.slice(0, displayLimit.value))
const baseTargets = computed(() => [...new Set(['DIRECT', 'REJECT', ...props.targetGroups])])
function targetOptions(target: string) {
  return target && !baseTargets.value.includes(target) ? [...baseTargets.value, target] : baseTargets.value
}
watch([category, query], () => { displayLimit.value = 100 })

function edit(i: number, patch: Partial<MRSRuleItem>) {
  emit('update:rules', props.rules.map((item, j) => i === j ? { ...item, ...patch } : item))
}
function editFields(i: number, patch: Partial<ReturnType<typeof parse>>) {
  const fields = { ...parse(props.rules[i].rule), ...patch }
  const parts = fields.type === 'MATCH' ? ['MATCH', fields.target] : [fields.type, fields.value, fields.target]
  if (fields.noResolve && fields.type !== 'MATCH') parts.push('no-resolve')
  edit(i, { rule: parts.join(',') })
}
function move(i: number, j?: number) {
  if (j === undefined) return
  const list = props.rules.slice()
  ;[list[i], list[j]] = [list[j], list[i]]
  emit('update:rules', list)
}
function addRule() {
  const list = props.rules.slice()
  const fallback = list.findIndex(item => item.enabled && parse(item.rule).type === 'MATCH')
  const item: MRSRuleItem = { enabled: true, category: category.value || 'custom', rule: 'DOMAIN,,DIRECT' }
  const insertAt = fallback === -1 ? list.length : fallback
  list.splice(insertAt, 0, item)
  search.value = ''
  if (insertAt >= displayLimit.value) displayLimit.value = insertAt + 1
  emit('update:rules', list)
}
function inherited(rule: string) {
  const list = props.disabledRules ?? []
  emit('update:disabledRules', list.includes(rule) ? list.filter(value => value !== rule) : [...list, rule])
}
const pending = computed(() => batch.value && draft.value !== props.rules.map(item => item.rule).join('\n'))
defineExpose({ pending })
function resetDraft() {
  draft.value = props.rules.map(item => item.rule).join('\n')
  error.value = ''
}
watch(() => props.rules, resetDraft)
function startBatch() {
  if (!batch.value) resetDraft()
  batch.value = true
}
function apply() {
  const parsed: string[] = []
  const lines = draft.value.split(/\r?\n/)
  for (const [i, line] of lines.entries()) {
    const rule = line.trim()
    if (!rule || rule.startsWith('#')) continue
    const { type, value, target, noResolve } = parse(rule)
    if (!type || !target || (type === 'MATCH' ? value || noResolve : !value.trim())) {
      error.value = '第 ' + (i + 1) + ' 行缺少字段或格式有误'
      return
    }
    parsed.push(rule)
  }
  // Consume matches in order so repeated rules retain their individual enabled state and category.
  const existing = new Map<string, MRSRuleItem[]>()
  for (const item of props.rules) {
    const queue = existing.get(item.rule)
    if (queue) queue.push(item)
    else existing.set(item.rule, [item])
  }
  const matched = parsed.map(rule => existing.get(rule)?.shift())
  const reserved = new Set(matched)
  const result = parsed.map((rule, i): MRSRuleItem => {
    if (matched[i]) return matched[i]
    const original = props.rules[i]
    if (original && !reserved.has(original)) return { ...original, rule }
    return { rule, enabled: true, category: rule.startsWith('MATCH,') ? 'fallback' : (category.value || 'custom') }
  })
  emit('update:rules', result)
  error.value = ''
  batch.value = false
}
</script>

<template>
  <div class="rules">
    <section class="glass panel">
      <header class="card-head wrap"><h3>{{ mode === 'user' ? '用户前置规则' : '分流规则' }}</h3>
        <div class="modes">
          <button type="button" class="btn mini" :aria-pressed="!batch" @click="batch && apply()"><ListFilter :size="14" />可视化模式</button>
          <button type="button" class="btn mini" :aria-pressed="batch" @click="startBatch"><Code2 :size="14" />批量文本模式</button>
        </div>
      </header>
      <div v-if="batch" class="batch">
        <label>全部规则（每行一条，按顺序匹配）<textarea v-model="draft" rows="14" class="mono" spellcheck="false" @input="error = ''" /></label>
        <p v-if="error" class="danger-text" role="alert">{{ error }}</p>
        <div class="modes"><button class="btn primary mini" type="button" @click="apply">解析并应用</button>
          <button class="btn mini" type="button" @click="batch = false">放弃文本编辑</button></div>
      </div>
      <template v-else>
        <div class="tools">
          <input v-model="search" type="search" class="rule-search" aria-label="搜索规则" placeholder="搜索规则内容或目标">
          <label>规则类别<select v-model="category"><option value="">全部</option>
          <option v-for="(label, key) in categories" :key="key" :value="key">{{ label }}</option></select></label>
          <button type="button" class="btn mini" @click="addRule"><Plus :size="14" />添加规则</button>
        </div>
        <p v-if="!rows.length" class="muted">当前类别没有规则</p>
        <article v-for="({ item, i, fields }, pos) in displayedRows" :key="i" class="rule">
          <header><label class="check-row"><input type="checkbox" :checked="item.enabled" @change="edit(i, { enabled: checked($event) })">启用</label>
            <select class="category" aria-label="规则类别" :value="item.category" @change="edit(i, { category: input($event) as MRSRuleItem['category'] })">
              <option v-for="(label, key) in categories" :key="key" :value="key">{{ label }}</option></select>
            <span class="spacer" />
            <button class="icon" type="button" aria-label="上移规则" :disabled="pos === 0" @click="move(i, rows[pos - 1]?.i)"><ArrowUp /></button>
            <button class="icon" type="button" aria-label="下移规则" :disabled="pos === rows.length - 1" @click="move(i, rows[pos + 1]?.i)"><ArrowDown /></button>
            <button class="icon danger-text" type="button" aria-label="删除规则" @click="emit('update:rules', rules.filter((_, j) => j !== i))"><Trash2 /></button>
          </header>
          <div v-if="kinds.includes(fields.type)" class="builder">
            <label>匹配类型<select :value="fields.type" @change="editFields(i, { type: input($event) })">
              <option v-for="type in kinds" :key="type">{{ type }}</option></select></label>
            <label v-if="fields.type !== 'MATCH'">匹配值<input class="mono" :value="fields.value" @input="editFields(i, { value: input($event) })"></label>
            <label>目标策略<select :value="fields.target" @change="editFields(i, { target: input($event) })">
              <option v-for="name in targetOptions(fields.target)" :key="name">{{ name }}</option></select></label>
            <label v-if="fields.type !== 'MATCH'" class="check-row"><input type="checkbox" :checked="fields.noResolve" @change="editFields(i, { noResolve: checked($event) })">no-resolve</label>
          </div>
          <label v-else>原始规则<input class="mono" :value="item.rule" @change="edit(i, { rule: input($event) })"></label>
        </article>
        <div v-if="rows.length > displayedRows.length" class="load-more">
          <span class="muted">已显示 {{ displayedRows.length }} / {{ rows.length }} 条规则</span>
          <button type="button" class="btn mini" @click="displayLimit += 100">再显示 100 条</button>
          <button type="button" class="btn mini" @click="displayLimit = rows.length">显示全部</button>
        </div>
      </template>
    </section>
    <details v-if="mode === 'user'" class="glass panel inherited" @toggle="inheritedOpen = ($event.target as HTMLDetailsElement).open">
      <summary>继承自全局的规则 · {{ globalRules?.length ?? 0 }} 条（已禁用 {{ disabledRules?.length ?? 0 }} 条）</summary>
      <template v-if="inheritedOpen">
        <label v-for="(item, i) in globalRules" :key="i" class="check-row">
          <input type="checkbox" :checked="item.enabled && !disabledRules?.includes(item.rule)" :disabled="!item.enabled" @change="inherited(item.rule)">
          <code>{{ item.rule }}</code>
        </label>
        <p v-if="!globalRules?.length" class="muted">暂无全局规则</p>
      </template>
    </details>
  </div>
</template>

<style scoped>
.rules, .batch { display: grid; grid-template-columns: minmax(0, 1fr); gap: 14px; min-width: 0; }
.panel { min-width: 0; max-width: 100%; }
.inherited summary { font-weight: 650; cursor: pointer; }
.inherited label, .inherited p { margin-top: 10px; overflow-wrap: anywhere; }
.inherited input { flex-shrink: 0; }
.modes, .tools, .rule header, .load-more { display: flex; align-items: center; flex-wrap: wrap; gap: 6px; }
.modes button[aria-pressed="true"] { background: var(--accent-bg); color: var(--accent); }
.tools { justify-content: space-between; align-items: flex-end; margin-bottom: 12px; }
.rule-search { flex: 1 1 180px; min-width: 0; }
.rule { border: 1px solid var(--line); border-radius: 15px; background: var(--card); padding: 13px; margin-top: 10px; min-width: 0; content-visibility: auto; contain-intrinsic-size: auto 112px; }
.load-more { margin-top: 12px; padding-top: 10px; border-top: 1px solid var(--line); font-size: 12px; }
.load-more span { margin-right: auto; }
.rule header { margin-bottom: 10px; }
.category { width: auto; padding: 4px 7px; font-size: 12px; }
.spacer { flex: 1; }
.builder { display: grid; align-items: end; grid-template-columns: repeat(auto-fit, minmax(min(100%, 145px), 1fr)); gap: 10px; }
.builder .check-row { align-self: center; }
.batch textarea { line-height: 1.7; }
</style>
