<script setup lang="ts">
import { computed, shallowRef, toRaw, useId } from 'vue'
import { ArrowDown, ArrowUp, ArrowUpToLine, Cable, Eye, EyeOff, Layers, Plus, RotateCcw, Rss, Trash2 } from 'lucide-vue-next'
import type { MRSCustomProxy, MRSBuiltinProvider, MRSProxyProvider } from '../../types'
import { isHttpsProviderUrl, mergeByName, reorderByName } from '../../lib/mrs'
import { useSecretLifetime } from '../../lib/secrets'

const props = defineProps<{
  variant?: 'mrs' | 'sub'
  mode: 'global' | 'user'
  builtinProvider?: MRSBuiltinProvider
  nodePrefix?: string
  proxyProviders: MRSProxyProvider[]
  globalProxyProviders?: MRSProxyProvider[]
  disabledProviders?: string[]
  customProxies: MRSCustomProxy[]
  globalCustomProxies?: MRSCustomProxy[]
  disabledCustomProxies?: string[]
  customProxyOrder?: string[]
}>()
const emit = defineEmits<{
  'update:builtinProvider': [value: MRSBuiltinProvider]
  'update:nodePrefix': [value: string]
  'update:proxyProviders': [value: MRSProxyProvider[]]
  'update:disabledProviders': [value: string[]]
  'update:customProxies': [value: MRSCustomProxy[]]
  'update:disabledCustomProxies': [value: string[]]
  'update:customProxyOrder': [value: string[]]
}>()

const revealed = shallowRef<MRSProxyProvider>()
useSecretLifetime(() => { revealed.value = undefined })
const errorId = useId()
const textValue = (event: Event) => (event.target as HTMLInputElement).value
const checked = (event: Event) => (event.target as HTMLInputElement).checked
const healthUrl = 'https://www.gstatic.com/generate_204'

const inheritedProviders = computed(() => {
  if (props.mode !== 'user') return []
  const userNames = new Set(props.proxyProviders.map(p => p.name).filter(Boolean))
  return (props.globalProxyProviders ?? []).filter(p => !userNames.has(p.name))
})

function isProviderDisabled(name: string) {
  return (props.disabledProviders ?? []).includes(name)
}
function setProviderDisabled(name: string, enabled: boolean) {
  const current = props.disabledProviders ?? []
  emit('update:disabledProviders', enabled ? current.filter(n => n !== name) : [...new Set([...current, name])])
}

function isCustomProxyDisabled(name: string) {
  return (props.disabledCustomProxies ?? []).includes(name)
}
function setCustomProxyDisabled(name: string, enabled: boolean) {
  const current = props.disabledCustomProxies ?? []
  emit('update:disabledCustomProxies', enabled ? current.filter(n => n !== name) : [...new Set([...current, name])])
}

interface ProxyRow {
  key: string
  kind: 'local' | 'custom' | 'override' | 'inherited'
  item: MRSCustomProxy
  localIndex: number
}

const proxyRows = computed<ProxyRow[]>(() => {
  if (props.mode === 'global') {
    return props.customProxies.map((item, i) => ({
      key: 'local-' + i,
      kind: 'local',
      item,
      localIndex: i,
    }))
  }
  const globals = props.globalCustomProxies ?? []
  const globalNames = new Set(globals.map(p => p.name))
  const baseRows: ProxyRow[] = globals.map(item => ({
    key: 'global-' + item.name,
    kind: 'inherited',
    item,
    localIndex: -1,
  }))
  const userRows: ProxyRow[] = props.customProxies.map((item, i) => ({
    key: 'user-' + i,
    kind: globalNames.has(item.name) ? 'override' : 'custom',
    item,
    localIndex: i,
  }))
  const merged = mergeByName(baseRows, userRows, r => r.item.name)
  return reorderByName(merged, props.customProxyOrder, r => r.item.name)
})

const hasCustomProxyOrder = computed(() => props.mode === 'user' && (props.customProxyOrder?.length ?? 0) > 0)

function updateGlobal(patch: Partial<MRSBuiltinProvider>) {
  if (props.builtinProvider) emit('update:builtinProvider', { ...props.builtinProvider, ...patch })
}
function updateProvider(i: number, patch: Partial<MRSProxyProvider>) {
  const rows = props.proxyProviders.slice()
  const original = rows[i]
  rows[i] = { ...original, ...patch }
  if (revealed.value === toRaw(original)) revealed.value = rows[i]
  emit('update:proxyProviders', rows)
}
function removeProvider(i: number) {
  const target = props.proxyProviders[i]
  if (target && revealed.value === toRaw(target)) revealed.value = undefined
  emit('update:proxyProviders', props.proxyProviders.filter((_, j) => j !== i))
}
function moveProvider(i: number, offset: number) {
  const target = i + offset
  if (target < 0 || target >= props.proxyProviders.length) return
  const rows = props.proxyProviders.slice()
  ;[rows[i], rows[target]] = [rows[target], rows[i]]
  emit('update:proxyProviders', rows)
}
function updateProxy(i: number, patch: Partial<MRSCustomProxy>) {
  const prevName = props.customProxies[i]?.name
  emit('update:customProxies', props.customProxies.map((row, j) => j === i ? { ...row, ...patch } : row))
  if (props.mode === 'user' && patch.name !== undefined && prevName !== undefined && patch.name !== prevName && props.customProxyOrder?.length) {
    const idx = props.customProxyOrder.indexOf(prevName)
    if (idx >= 0) {
      const nextOrder = props.customProxyOrder.slice()
      if (patch.name.trim() === '') nextOrder.splice(idx, 1)
      else nextOrder[idx] = patch.name
      emit('update:customProxyOrder', [...new Set(nextOrder.filter(Boolean))])
    }
  }
}
function removeProxy(i: number) {
  const target = props.customProxies[i]
  emit('update:customProxies', props.customProxies.filter((_, j) => j !== i))
  if (props.mode === 'user' && target && props.customProxyOrder?.length) {
    const stillInGlobal = (props.globalCustomProxies ?? []).some(p => p.name === target.name)
    if (!stillInGlobal) {
      emit('update:customProxyOrder', props.customProxyOrder.filter(name => name !== target.name))
    }
  }
}
function moveProxyRow(fromIdx: number, toIdx: number) {
  if (fromIdx === toIdx || fromIdx < 0 || toIdx < 0 || toIdx >= proxyRows.value.length) return
  if (props.mode === 'global') {
    const rows = props.customProxies.slice()
    ;[rows[fromIdx], rows[toIdx]] = [rows[toIdx], rows[fromIdx]]
    emit('update:customProxies', rows)
    return
  }
  const fromName = proxyRows.value[fromIdx]?.item.name
  const toName = proxyRows.value[toIdx]?.item.name
  if (!fromName || !toName || fromName === toName) return
  const names = [...new Set(proxyRows.value.map(r => r.item.name).filter(Boolean))]
  const a = names.indexOf(fromName)
  const b = names.indexOf(toName)
  if (a < 0 || b < 0) return
  ;[names[a], names[b]] = [names[b], names[a]]
  emit('update:customProxyOrder', names)
}
function moveProxyRowToTop(idx: number) {
  if (idx <= 0) return
  if (props.mode === 'global') {
    const rows = props.customProxies.slice()
    const [item] = rows.splice(idx, 1)
    rows.unshift(item)
    emit('update:customProxies', rows)
    return
  }
  const targetName = proxyRows.value[idx]?.item.name
  if (!targetName) return
  const names = [...new Set(proxyRows.value.map(r => r.item.name).filter(Boolean))]
  const pos = names.indexOf(targetName)
  if (pos <= 0) return
  names.splice(pos, 1)
  names.unshift(targetName)
  emit('update:customProxyOrder', names)
}
function newName(base: string, rows: { name: string }[]) {
  let n = rows.length + 1
  while (rows.some(row => row.name === base + n)) n++
  return base + n
}
function addProvider() {
  const existing = [...props.proxyProviders, ...(props.globalProxyProviders ?? [])]
  emit('update:proxyProviders', [...props.proxyProviders, {
    enabled: true, name: newName('订阅源 ', existing),
    prefix: '', url: '', interval: 86400, health_check_enable: true, health_check_url: healthUrl, health_check_interval: 300, proxy: 'DIRECT',
  }])
}
function addProxy() {
  const existing = [...props.customProxies, ...(props.globalCustomProxies ?? [])]
  const name = newName('节点 ', existing)
  const prevNames = props.mode === 'user' ? proxyRows.value.map(r => r.item.name).filter(Boolean) : []
  emit('update:customProxies', [...props.customProxies, { enabled: true, name, yaml: 'name: ' + name + '\ntype: direct' }])
  if (props.mode === 'user' && props.customProxyOrder?.length) {
    emit('update:customProxyOrder', [...new Set([...prevNames.filter(n => n !== name), name])])
  }
}
</script>

<template>
  <div class="providers">
    <section class="glass panel">
      <header class="card-head"><h3 class="card-title"><Rss :size="17" />{{ variant === 'sub' ? 'SingPlane 内联节点' : 'SingPlane 订阅源' }}</h3></header>
      <div v-if="mode === 'global' && builtinProvider" class="fields">
        <label class="check-row span"><input type="checkbox" :checked="builtinProvider.enabled" @change="updateGlobal({ enabled: checked($event) })">{{ variant === 'sub' ? '在标准订阅中嵌入用户的 SingPlane 线路节点' : '启用订阅源' }}</label>
        <template v-if="variant !== 'sub'">
          <label>名称<input :value="builtinProvider.name" placeholder="singplane_nodes" @input="updateGlobal({ name: textValue($event) })"></label>
        </template>
        <label>节点前缀<input :value="builtinProvider.prefix" :placeholder="variant === 'sub' ? '留空则保持原线路名称' : 'SingPlane'" @input="updateGlobal({ prefix: textValue($event) })"></label>
        <template v-if="variant !== 'sub'">
          <label>更新间隔（秒）<input type="number" min="1" :value="builtinProvider.interval" @input="updateGlobal({ interval: Number(textValue($event)) })"></label>
          <label>下载代理<input :value="builtinProvider.proxy" @input="updateGlobal({ proxy: textValue($event) })"></label>
          <label>健康检查地址（HTTPS）<input type="url" :value="builtinProvider.health_check_url"
            :aria-invalid="!!builtinProvider.health_check_url && !isHttpsProviderUrl(builtinProvider.health_check_url)"
            @input="updateGlobal({ health_check_url: textValue($event) })"></label>
          <label>检查间隔（秒）<input type="number" min="1" :value="builtinProvider.health_check_interval" @input="updateGlobal({ health_check_interval: Number(textValue($event)) })"></label>
        </template>
      </div>
      <label v-else-if="mode === 'user'">此用户的节点前缀<input :value="nodePrefix" placeholder="继承全局前缀" @input="emit('update:nodePrefix', textValue($event))"></label>
    </section>

    <section class="glass panel">
      <header class="card-head wrap">
        <div>
          <h3 class="card-title"><Layers :size="17" />{{ mode === 'user' ? '私有订阅源' : '外部订阅源' }}</h3>
          <p v-if="mode === 'user' && inheritedProviders.length" class="hint">可单独勾选开启或关闭全局外部订阅源；关闭后将自动从该用户的策略组中移除。</p>
        </div>
        <button type="button" class="btn mini" @click="addProvider"><Plus :size="15" />添加订阅源</button>
      </header>
      <div v-if="mode === 'user' && inheritedProviders.length" class="inherited-list">
        <article v-for="item in inheritedProviders" :key="'g-' + item.name" class="entry inherited">
          <header>
            <strong>{{ item.name }}</strong>
            <span class="pill neutral">继承全局</span>
            <small v-if="item.prefix" class="muted">前缀：{{ item.prefix }}</small>
            <label class="check-row" :title="item.enabled ? '取消勾选可仅对该用户关闭此全局订阅源' : '全局模板中已禁用此订阅源'">
              <input type="checkbox" :checked="item.enabled && !isProviderDisabled(item.name)" :disabled="!item.enabled"
                @change="setProviderDisabled(item.name, checked($event))">启用
            </label>
          </header>
        </article>
      </div>
      <p v-if="!proxyProviders.length && !inheritedProviders.length" class="muted">暂无订阅源</p>
      <article v-for="(item, i) in proxyProviders" :key="i" class="entry">
        <header>
          <strong>{{ item.name || '未命名订阅源' }}</strong>
          <span v-if="mode === 'user'" class="pill accent">私有订阅源</span>
          <label class="check-row"><input type="checkbox" :checked="item.enabled && !isProviderDisabled(item.name)"
            @change="updateProvider(i, { enabled: checked($event) }); if (checked($event) && isProviderDisabled(item.name)) setProviderDisabled(item.name, true)">启用</label>
          <button type="button" class="icon" aria-label="上移订阅源" :disabled="i === 0" @click="moveProvider(i, -1)"><ArrowUp /></button>
          <button type="button" class="icon" aria-label="下移订阅源" :disabled="i === proxyProviders.length - 1" @click="moveProvider(i, 1)"><ArrowDown /></button>
          <button type="button" class="icon danger-text" :aria-label="'删除订阅源 ' + item.name" @click="removeProvider(i)"><Trash2 /></button>
        </header>
        <div class="fields">
          <label>名称<input :value="item.name" @input="updateProvider(i, { name: textValue($event) })"></label>
          <label>节点前缀<input :value="item.prefix" @input="updateProvider(i, { prefix: textValue($event) })"></label>
          <div class="url span"><label>订阅地址（HTTPS）<input type="url" autocomplete="off" spellcheck="false"
            :readonly="!!item.url && revealed !== toRaw(item)" :value="revealed === toRaw(item) ? item.url : ''"
            :placeholder="item.url ? '地址已隐藏，点击眼睛可查看和编辑' : 'https://'"
            @focus="!item.url && (revealed = toRaw(item))"
            :aria-invalid="!isHttpsProviderUrl(item.url)" :aria-describedby="!isHttpsProviderUrl(item.url) ? errorId + i : undefined"
            @input="updateProvider(i, { url: textValue($event) })"></label>
            <button type="button" class="icon" :aria-label="revealed === toRaw(item) ? '隐藏订阅地址' : '显示订阅地址'" :aria-pressed="revealed === toRaw(item)" @click="revealed = revealed === toRaw(item) ? undefined : toRaw(item)">
              <EyeOff v-if="revealed === toRaw(item)" /><Eye v-else /></button></div>
          <small v-if="!isHttpsProviderUrl(item.url)" :id="errorId + i" class="span danger-text">请输入以 https:// 开头的完整订阅地址</small>
          <label>更新间隔（秒）<input type="number" min="1" :value="item.interval" @input="updateProvider(i, { interval: Number(textValue($event)) })"></label>
          <label>下载代理<input :value="item.proxy" @input="updateProvider(i, { proxy: textValue($event) })"></label>
          <label class="check-row span"><input type="checkbox" :checked="item.health_check_enable" @change="updateProvider(i, { health_check_enable: checked($event) })">健康检查</label>
          <label>健康检查地址（HTTPS）<input type="url" :value="item.health_check_url"
            :aria-invalid="!!item.health_check_url && !isHttpsProviderUrl(item.health_check_url)"
            @input="updateProvider(i, { health_check_url: textValue($event) })"></label>
          <label>检查间隔（秒）<input type="number" min="1" :value="item.health_check_interval" @input="updateProvider(i, { health_check_interval: Number(textValue($event)) })"></label>
        </div>
      </article>
    </section>

    <section class="glass panel">
      <header class="card-head wrap">
        <div>
          <h3 class="card-title"><Cable :size="17" />{{ mode === 'user' ? '私有静态节点（支持与全局静态节点混排）' : '静态节点' }}</h3>
          <p v-if="mode === 'user'" class="hint">添加后的静态节点可自由置顶/调序，全局静态节点可单独关闭，启用的节点会自动出现在策略组候选列表中。</p>
        </div>
        <div class="head-actions">
          <button v-if="hasCustomProxyOrder" type="button" class="btn mini" title="恢复默认顺序" @click="emit('update:customProxyOrder', [])">
            <RotateCcw :size="14" />重置顺序
          </button>
          <button type="button" class="btn mini" @click="addProxy"><Plus :size="15" />添加节点</button>
        </div>
      </header>
      <p v-if="!proxyRows.length" class="muted">暂无静态节点</p>
      <article v-for="(row, rowIdx) in proxyRows" :key="row.key" class="entry" :class="{ inherited: row.kind === 'inherited' }">
        <header>
          <span class="order-index">{{ rowIdx + 1 }}</span>
          <strong>{{ row.item.name || '未命名节点' }}</strong>
          <span v-if="row.kind === 'custom'" class="pill accent">私有节点</span>
          <span v-else-if="row.kind === 'override'" class="pill accent">覆写全局</span>
          <span v-else-if="row.kind === 'inherited'" class="pill neutral">继承全局</span>
          <label v-if="row.localIndex >= 0" class="check-row">
            <input type="checkbox" :checked="row.item.enabled && !isCustomProxyDisabled(row.item.name)"
              @change="updateProxy(row.localIndex, { enabled: checked($event) }); if (checked($event) && isCustomProxyDisabled(row.item.name)) setCustomProxyDisabled(row.item.name, true)">启用
          </label>
          <label v-else class="check-row" :title="row.item.enabled ? '取消勾选可仅对该用户关闭此全局静态节点' : '全局模板中已禁用此静态节点'">
            <input type="checkbox" :checked="row.item.enabled && !isCustomProxyDisabled(row.item.name)" :disabled="!row.item.enabled"
              @change="setCustomProxyDisabled(row.item.name, checked($event))">启用
          </label>
          <button type="button" class="icon" title="置顶到最前" aria-label="置顶节点" :disabled="rowIdx === 0" @click="moveProxyRowToTop(rowIdx)">
            <ArrowUpToLine :size="15" />
          </button>
          <button type="button" class="icon" aria-label="上移节点" :disabled="rowIdx === 0" @click="moveProxyRow(rowIdx, rowIdx - 1)">
            <ArrowUp />
          </button>
          <button type="button" class="icon" aria-label="下移节点" :disabled="rowIdx === proxyRows.length - 1" @click="moveProxyRow(rowIdx, rowIdx + 1)">
            <ArrowDown />
          </button>
          <button v-if="row.localIndex >= 0" type="button" class="icon danger-text" :aria-label="'删除节点 ' + row.item.name" @click="removeProxy(row.localIndex)">
            <Trash2 />
          </button>
        </header>
        <template v-if="row.localIndex >= 0">
          <label>名称<input :value="row.item.name" @input="updateProxy(row.localIndex, { name: textValue($event) })"></label>
          <label>节点定义（YAML）<textarea class="mono" rows="5" spellcheck="false" :value="row.item.yaml" @input="updateProxy(row.localIndex, { yaml: textValue($event) })" /></label>
        </template>
      </article>
    </section>
  </div>
</template>

<style scoped>
.providers, .entry { display: grid; grid-template-columns: minmax(0, 1fr); gap: 14px; min-width: 0; }
.panel { min-width: 0; max-width: 100%; }
.card-head > div { min-width: 0; }
.head-actions { display: flex; align-items: center; gap: 7px; flex-wrap: wrap; }
.hint { margin: 4px 0 0; font-size: 12px; color: var(--muted); }
.inherited-list { display: grid; gap: 10px; margin-bottom: 12px; }
.entry { padding: 15px; border: 1px solid var(--line); background: var(--field); border-radius: 15px; }
.entry.inherited { opacity: 0.9; padding: 11px 15px; }
.entry + .entry { margin-top: 12px; }
.inherited-list .entry + .entry { margin-top: 0; }
.entry header, .url { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.entry header strong { margin-right: auto; overflow-wrap: anywhere; }
.order-index { width: 20px; text-align: right; font-size: 11px; color: var(--muted); font-variant-numeric: tabular-nums; flex-shrink: 0; }
.pill.accent { color: var(--accent); background: var(--accent-bg); }
.fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr)); gap: 12px; }
.span { grid-column: 1 / -1; }
.url { align-items: flex-end; }
.url label { flex: 1; min-width: 0; }
.url button { margin-bottom: 3px; }
</style>
