<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue'
import { Globe2, Plus, Trash2 } from 'lucide-vue-next'
import type { MRSRuleProvider } from '../../types'
import { isHttpsProviderUrl, mirrorUrl } from '../../lib/mrs'

type Mirror = 'jsdelivr' | 'github'
const props = defineProps<{
  mode?: 'global' | 'user'
  providers: MRSRuleProvider[]
  globalProviders?: MRSRuleProvider[]
  disabledProviders?: string[]
}>()
const emit = defineEmits<{
  'update:providers': [value: MRSRuleProvider[]]
  'update:disabledProviders': [value: string[]]
}>()

const selectedMirror = computed(() => {
  const github = props.providers.some(p => mirrorUrl(p.url, 'jsdelivr') !== p.url)
  const jsdelivr = props.providers.some(p => mirrorUrl(p.url, 'github') !== p.url)
  return github === jsdelivr ? undefined : github ? 'github' : 'jsdelivr'
})
const errorId = useId()
const search = ref('')
const displayLimit = ref(100)
const query = computed(() => search.value.trim().toLowerCase())
const visible = computed(() => props.providers.map((item, i) => ({ item, i })).filter(({ item }) =>
  (item.name + ' ' + item.url + ' ' + item.behavior).toLowerCase().includes(query.value)))
const displayedVisible = computed(() => visible.value.slice(0, displayLimit.value))
watch(query, () => { displayLimit.value = 100 })
const inheritedVisible = computed(() => {
  if (props.mode !== 'user') return []
  const userNames = new Set(props.providers.map(p => p.name).filter(Boolean))
  return (props.globalProviders ?? []).filter(item =>
    !userNames.has(item.name) && (item.name + ' ' + item.url + ' ' + item.behavior).toLowerCase().includes(query.value))
})
const input = (event: Event) => (event.target as HTMLInputElement).value
const checked = (event: Event) => (event.target as HTMLInputElement).checked

function isDisabled(name: string) {
  return (props.disabledProviders ?? []).includes(name)
}
function setDisabled(name: string, enabled: boolean) {
  const current = props.disabledProviders ?? []
  emit('update:disabledProviders', enabled ? current.filter(n => n !== name) : [...new Set([...current, name])])
}
function switchMirror(mirror: Mirror) {
  emit('update:providers', props.providers.map(item => ({ ...item, url: mirrorUrl(item.url, mirror) })))
}
function edit(i: number, patch: Partial<MRSRuleProvider>) {
  emit('update:providers', props.providers.map((item, j) => j === i ? { ...item, ...patch } : item))
}
function add() {
  const existing = [...props.providers, ...(props.globalProviders ?? [])]
  let n = existing.length + 1
  while (existing.some(item => item.name === 'rules_' + n)) n++
  search.value = ''
  if (props.providers.length >= displayLimit.value) displayLimit.value = props.providers.length + 1
  emit('update:providers', [...props.providers, { enabled: true, name: 'rules_' + n, behavior: 'domain', format: 'mrs', interval: 86400, url: '' }])
}
</script>

<template>
  <section class="glass panel rule-providers">
    <header class="card-head wrap">
      <div>
        <h3 class="card-title"><Globe2 :size="17" />{{ mode === 'user' ? 'MRS 规则集（专属 + 继承开关）' : '规则集下载镜像' }}</h3>
        <p v-if="mode === 'user'" class="hint">可单独勾选关闭任意继承自全局的 MRS 规则集；关闭后引用该规则集的 RULE-SET 分流规则也会自动省略。</p>
      </div>
      <div class="mirrors" role="group" aria-label="MetaCubeX MRS 下载镜像">
        <button type="button" class="btn mini" :aria-pressed="selectedMirror === 'jsdelivr'" @click="switchMirror('jsdelivr')">jsDelivr 加速</button>
        <button type="button" class="btn mini" :aria-pressed="selectedMirror === 'github'" @click="switchMirror('github')">GitHub 原站</button>
      </div>
    </header>
    <div class="tools">
      <input v-model="search" type="search" placeholder="搜索名称、行为或地址" aria-label="搜索规则集">
      <button type="button" class="btn mini" @click="add"><Plus :size="15" />添加规则集</button>
    </div>
    <p class="muted">镜像仅切换 MetaCubeX 的公开 GeoSite / GeoIP .mrs 文件。含查询参数、片段或凭证的地址保留原样。</p>
    <div v-if="mode === 'user' && inheritedVisible.length" class="inherited-list">
      <article v-for="item in inheritedVisible" :key="'g-' + item.name" class="inherited">
        <header>
          <strong>{{ item.name }}</strong>
          <span class="pill neutral">继承全局</span>
          <small class="muted">{{ item.behavior }} · {{ item.format }}</small>
          <label class="check-row" :title="item.enabled ? '取消勾选可仅对该用户关闭此全局 MRS 规则集' : '全局模板中已禁用此规则集'">
            <input type="checkbox" :checked="item.enabled && !isDisabled(item.name)" :disabled="!item.enabled"
              @change="setDisabled(item.name, checked($event))">启用
          </label>
        </header>
      </article>
    </div>
    <p v-if="!visible.length && !inheritedVisible.length" class="muted">没有符合条件的规则集</p>
    <article v-for="({ item, i }) in displayedVisible" :key="i">
      <header>
        <strong>{{ item.name || '未命名规则集' }}</strong>
        <span v-if="mode === 'user'" class="pill accent">专属规则集</span>
        <label class="check-row"><input type="checkbox" :checked="item.enabled && !isDisabled(item.name)"
            @change="edit(i, { enabled: checked($event) }); if (checked($event) && isDisabled(item.name)) setDisabled(item.name, true)">启用</label>
        <button type="button" class="icon danger-text" :aria-label="'删除规则集 ' + item.name" @click="emit('update:providers', providers.filter((_, j) => i !== j))"><Trash2 /></button>
      </header>
      <div class="fields">
        <label>名称<input :value="item.name" @input="edit(i, { name: input($event) })"></label>
        <label>行为<select :value="item.behavior" @change="edit(i, { behavior: input($event) as MRSRuleProvider['behavior'] })"><option>domain</option><option>ipcidr</option></select></label>
        <label>格式<select :value="item.format" @change="edit(i, { format: input($event) as MRSRuleProvider['format'] })"><option>mrs</option><option>yaml</option></select></label>
        <label>更新间隔（秒）<input type="number" min="1" :value="item.interval" @input="edit(i, { interval: Number(input($event)) })"></label>
        <label class="url">下载地址（HTTPS）<input type="url" autocomplete="off" spellcheck="false" :value="item.url"
          :aria-invalid="!isHttpsProviderUrl(item.url)" :aria-describedby="!isHttpsProviderUrl(item.url) ? errorId + i : undefined"
          @input="edit(i, { url: input($event) })"></label>
        <small v-if="!isHttpsProviderUrl(item.url)" :id="errorId + i" class="url danger-text">请输入以 https:// 开头的完整下载地址</small>
      </div>
    </article>
    <div v-if="visible.length > displayedVisible.length" class="load-more">
      <span class="muted">已显示 {{ displayedVisible.length }} / {{ visible.length }} 个规则集</span>
      <button type="button" class="btn mini" @click="displayLimit += 100">再显示 100 个</button>
      <button type="button" class="btn mini" @click="displayLimit = visible.length">显示全部</button>
    </div>
  </section>
</template>

<style scoped>
.rule-providers { min-width: 0; max-width: 100%; }
.card-head > div { min-width: 0; }
.hint { margin: 4px 0 0; font-size: 12px; color: var(--muted); }
.mirrors, .tools, article header, .load-more { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.mirrors button[aria-pressed="true"] { background: var(--accent-bg); color: var(--accent); }
.tools { margin-bottom: 14px; }
.tools input { flex: 1 1 180px; min-width: 0; }
.inherited-list { display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; margin: 12px 0; }
article { background: var(--card); border: 1px solid var(--line); border-radius: 15px; padding: 13px; min-width: 0; content-visibility: auto; contain-intrinsic-size: auto 130px; }
.load-more { margin-top: 12px; padding-top: 10px; border-top: 1px solid var(--line); font-size: 12px; }
.load-more span { margin-right: auto; }
article.inherited { opacity: 0.9; padding: 10px 13px; background: var(--field); }
article.inherited header { margin-bottom: 0; }
article + article { margin-top: 10px; }
.inherited-list article + article { margin-top: 0; }
article header { margin-bottom: 10px; }
article strong { margin-right: auto; overflow-wrap: anywhere; }
.pill.accent { color: var(--accent); background: var(--accent-bg); }
.fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 150px), 1fr)); gap: 10px; }
.url { grid-column: 1 / -1; }
</style>
