<script setup lang="ts">
import { computed, ref, useId } from 'vue'
import { Globe2, Plus, Trash2 } from 'lucide-vue-next'
import type { MRSRuleProvider } from '../../types'
import { isHttpsProviderUrl, mirrorUrl } from '../../lib/mrs'

type Mirror = 'jsdelivr' | 'github'
const props = defineProps<{ providers: MRSRuleProvider[] }>()
const emit = defineEmits<{ 'update:providers': [value: MRSRuleProvider[]] }>()
const selectedMirror = computed(() => {
  const github = props.providers.some(p => mirrorUrl(p.url, 'jsdelivr') !== p.url)
  const jsdelivr = props.providers.some(p => mirrorUrl(p.url, 'github') !== p.url)
  return github === jsdelivr ? undefined : github ? 'github' : 'jsdelivr'
})
const errorId = useId()
const search = ref('')
const visible = computed(() => props.providers.map((item, i) => ({ item, i })).filter(({ item }) =>
  (item.name + ' ' + item.url + ' ' + item.behavior).toLowerCase().includes(search.value.trim().toLowerCase())))
const input = (event: Event) => (event.target as HTMLInputElement).value
const checked = (event: Event) => (event.target as HTMLInputElement).checked

function switchMirror(mirror: Mirror) {
  emit('update:providers', props.providers.map(item => ({ ...item, url: mirrorUrl(item.url, mirror) })))
}
function edit(i: number, patch: Partial<MRSRuleProvider>) {
  emit('update:providers', props.providers.map((item, j) => j === i ? { ...item, ...patch } : item))
}
function add() {
  let n = props.providers.length + 1
  while (props.providers.some(item => item.name === 'rules_' + n)) n++
  search.value = ''
  emit('update:providers', [...props.providers, { enabled: true, name: 'rules_' + n, behavior: 'domain', format: 'mrs', interval: 86400, url: '' }])
}
</script>

<template>
  <section class="glass panel rule-providers">
    <header class="card-head wrap"><h3 class="card-title"><Globe2 :size="17" />规则集下载镜像</h3>
      <div class="mirrors" role="group" aria-label="MetaCubeX MRS 下载镜像">
        <button type="button" class="btn mini" :aria-pressed="selectedMirror === 'jsdelivr'" @click="switchMirror('jsdelivr')">jsDelivr 加速</button>
        <button type="button" class="btn mini" :aria-pressed="selectedMirror === 'github'" @click="switchMirror('github')">GitHub 原站</button>
      </div></header>
    <div class="tools">
      <input v-model="search" type="search" placeholder="搜索名称、行为或地址" aria-label="搜索规则集">
      <button type="button" class="btn mini" @click="add"><Plus :size="15" />添加规则集</button>
    </div>
    <p class="muted">镜像仅切换 MetaCubeX 的公开 GeoSite / GeoIP .mrs 文件。含查询参数、片段或凭证的地址保留原样。</p>
    <p v-if="!visible.length" class="muted">没有符合条件的规则集</p>
    <article v-for="({ item, i }) in visible" :key="i">
      <header><strong>{{ item.name || '未命名规则集' }}</strong>
        <label class="check-row"><input type="checkbox" :checked="item.enabled" @change="edit(i, { enabled: checked($event) })">启用</label>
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
  </section>
</template>

<style scoped>
.rule-providers { min-width: 0; }
.mirrors, .tools, article header { display: flex; align-items: center; gap: 8px; }
.mirrors { flex-wrap: wrap; }
.mirrors button[aria-pressed="true"] { background: var(--accent-bg); color: var(--accent); }
.tools { margin-bottom: 14px; }
article { background: var(--card); border: 1px solid var(--line); border-radius: 15px; padding: 13px; }
article + article { margin-top: 10px; }
article header { margin-bottom: 10px; }
article strong { margin-right: auto; overflow-wrap: anywhere; }
.fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 150px), 1fr)); gap: 10px; }
.url { grid-column: 1 / -1; }
</style>
