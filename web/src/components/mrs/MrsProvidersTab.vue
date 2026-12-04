<script setup lang="ts">
import { shallowRef, toRaw, useId } from 'vue'
import { Cable, Eye, EyeOff, Layers, Plus, Rss, Trash2 } from 'lucide-vue-next'
import type { MRSCustomProxy, MRSBuiltinProvider, MRSProxyProvider } from '../../types'
import { isHttpsProviderUrl } from '../../lib/mrs'
import { useSecretLifetime } from '../../lib/secrets'

const props = defineProps<{
  mode: 'global' | 'user'
  builtinProvider?: MRSBuiltinProvider
  nodePrefix?: string
  proxyProviders: MRSProxyProvider[]
  customProxies: MRSCustomProxy[]
}>()
const emit = defineEmits<{
  'update:builtinProvider': [value: MRSBuiltinProvider]
  'update:nodePrefix': [value: string]
  'update:proxyProviders': [value: MRSProxyProvider[]]
  'update:customProxies': [value: MRSCustomProxy[]]
}>()
const revealed = shallowRef<MRSProxyProvider>()
useSecretLifetime(() => { revealed.value = undefined })
const errorId = useId()
const textValue = (event: Event) => (event.target as HTMLInputElement).value
const checked = (event: Event) => (event.target as HTMLInputElement).checked
const healthUrl = 'https://www.gstatic.com/generate_204'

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
function updateProxy(i: number, patch: Partial<MRSCustomProxy>) {
  emit('update:customProxies', props.customProxies.map((row, j) => j === i ? { ...row, ...patch } : row))
}
function newName(base: string, rows: { name: string }[]) {
  let n = rows.length + 1
  while (rows.some(row => row.name === base + n)) n++
  return base + n
}
function addProvider() {
  emit('update:proxyProviders', [...props.proxyProviders, { enabled: true, name: newName('订阅源 ', props.proxyProviders),
    prefix: '', url: '', interval: 86400, health_check_enable: true, health_check_url: healthUrl, health_check_interval: 300, proxy: 'DIRECT' }])
}
function addProxy() {
  const name = newName('节点 ', props.customProxies)
  emit('update:customProxies', [...props.customProxies, { enabled: true, name, yaml: 'name: ' + name + '\ntype: direct' }])
}
</script>

<template>
  <div class="providers">
    <section class="glass panel">
      <header class="card-head"><h3 class="card-title"><Rss :size="17" />SingPlane 订阅源</h3></header>
      <div v-if="mode === 'global' && builtinProvider" class="fields">
        <label class="check-row span"><input type="checkbox" :checked="builtinProvider.enabled" @change="updateGlobal({ enabled: checked($event) })">启用订阅源</label>
        <label>名称<input :value="builtinProvider.name" placeholder="singplane_nodes" @input="updateGlobal({ name: textValue($event) })"></label>
        <label>节点前缀<input :value="builtinProvider.prefix" placeholder="SingPlane" @input="updateGlobal({ prefix: textValue($event) })"></label>
        <label>更新间隔（秒）<input type="number" min="1" :value="builtinProvider.interval" @input="updateGlobal({ interval: Number(textValue($event)) })"></label>
        <label>下载代理<input :value="builtinProvider.proxy" @input="updateGlobal({ proxy: textValue($event) })"></label>
        <label>健康检查地址（HTTPS）<input type="url" :value="builtinProvider.health_check_url"
          :aria-invalid="!!builtinProvider.health_check_url && !isHttpsProviderUrl(builtinProvider.health_check_url)"
          @input="updateGlobal({ health_check_url: textValue($event) })"></label>
        <label>检查间隔（秒）<input type="number" min="1" :value="builtinProvider.health_check_interval" @input="updateGlobal({ health_check_interval: Number(textValue($event)) })"></label>
      </div>
      <label v-else-if="mode === 'user'">此用户的节点前缀<input :value="nodePrefix" placeholder="继承全局前缀" @input="emit('update:nodePrefix', textValue($event))"></label>
    </section>

    <section class="glass panel">
      <header class="card-head wrap"><h3 class="card-title"><Layers :size="17" />{{ mode === 'user' ? '私有订阅源' : '外部订阅源' }}</h3>
        <button type="button" class="btn mini" @click="addProvider"><Plus :size="15" />添加订阅源</button></header>
      <p v-if="!proxyProviders.length" class="muted">暂无订阅源</p>
      <article v-for="(item, i) in proxyProviders" :key="i" class="entry">
        <header><strong>{{ item.name || '未命名订阅源' }}</strong>
          <label class="check-row"><input type="checkbox" :checked="item.enabled" @change="updateProvider(i, { enabled: checked($event) })">启用</label>
          <button type="button" class="icon danger-text" :aria-label="'删除订阅源 ' + item.name" @click="emit('update:proxyProviders', proxyProviders.filter((_, j) => j !== i))"><Trash2 /></button></header>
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
      <header class="card-head wrap"><h3 class="card-title"><Cable :size="17" />{{ mode === 'user' ? '私有静态节点' : '静态节点' }}</h3>
        <button type="button" class="btn mini" @click="addProxy"><Plus :size="15" />添加节点</button></header>
      <p v-if="!customProxies.length" class="muted">暂无静态节点</p>
      <article v-for="(item, i) in customProxies" :key="i" class="entry">
        <header><strong>{{ item.name || '未命名节点' }}</strong><label class="check-row"><input type="checkbox" :checked="item.enabled" @change="updateProxy(i, { enabled: checked($event) })">启用</label>
          <button type="button" class="icon danger-text" :aria-label="'删除节点 ' + item.name" @click="emit('update:customProxies', customProxies.filter((_, j) => j !== i))"><Trash2 /></button></header>
        <label>名称<input :value="item.name" @input="updateProxy(i, { name: textValue($event) })"></label>
        <label>节点定义（YAML）<textarea class="mono" rows="5" spellcheck="false" :value="item.yaml" @input="updateProxy(i, { yaml: textValue($event) })" /></label>
      </article>
    </section>
  </div>
</template>

<style scoped>
.providers, .entry { display: grid; gap: 14px; min-width: 0; }
.entry { padding: 15px; border: 1px solid var(--line); background: var(--field); border-radius: 15px; }
.entry + .entry { margin-top: 12px; }
.entry header, .url { display: flex; align-items: center; gap: 9px; }
.entry header strong { margin-right: auto; overflow-wrap: anywhere; }
.fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr)); gap: 12px; }
.span { grid-column: 1 / -1; }
.url { align-items: flex-end; }
.url label { flex: 1; min-width: 0; }
.url button { margin-bottom: 3px; }
</style>
