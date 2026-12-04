<script setup lang="ts">
import { ref, useId, watch } from 'vue'
import { AlertTriangle, Copy, RefreshCw, X } from 'lucide-vue-next'
import { copyText } from '../../lib/api'

const props = defineProps<{
  loading: boolean
  yaml: string
  warnings: string[]
  stats: { providers: number; proxies: number; groups: number; rules: number; rule_providers: number } | null
  title: string
}>()
const emit = defineEmits<{ close: []; refresh: [] }>()
const dialog = ref<HTMLDialogElement>()
const titleId = useId()
const message = ref('')
const labels = { providers: '订阅源', proxies: '静态节点', groups: '策略组', rules: '分流规则', rule_providers: 'MRS规则集' }

watch(dialog, el => el?.showModal(), { flush: 'post' })
watch(() => props.yaml, () => { message.value = '' })

async function copy() {
  try {
    await copyText(props.yaml)
    message.value = '已复制脱敏 YAML'
  } catch (error) {
    message.value = error instanceof Error ? error.message : '无法访问剪贴板，请选中 YAML 复制'
  }
}
</script>

<template>
  <Teleport to="body">
    <dialog ref="dialog" class="modal wide preview" :aria-labelledby="titleId"
      @cancel.prevent="emit('close')" @click="$event.target === dialog && emit('close')">
      <section class="modal-inner">
        <header><h2 :id="titleId">{{ title }}</h2><button class="icon" type="button" aria-label="关闭预览" @click="emit('close')"><X /></button></header>
        <p v-if="yaml" class="help-box">预览和复制使用同一份脱敏 YAML。订阅、规则集、健康检查和 DNS 链接显示为 &lt;REDACTED&gt;，静态节点仅保留名称和类型。</p>
        <div v-if="stats" class="stats">
          <span v-for="(label, key) in labels" :key="key" class="stat">{{ label }} <b>{{ stats[key] }}</b></span>
        </div>
        <ul v-if="warnings.length" class="warnings">
          <li v-for="(warning, i) in warnings" :key="i"><AlertTriangle :size="15" />{{ warning }}</li>
        </ul>
        <div class="tools">
          <button type="button" class="btn mini" :disabled="loading || !yaml" @click="copy"><Copy :size="14" />复制脱敏 YAML</button>
          <button type="button" class="btn mini" :disabled="loading" @click="emit('refresh')"><RefreshCw :size="14" />{{ loading ? '正在刷新…' : '刷新' }}</button>
          <small role="status">{{ message }}</small>
        </div>
        <pre v-if="yaml" tabindex="0" aria-label="YAML 预览" :aria-busy="loading"><code>{{ yaml }}</code></pre>
        <p v-else role="status" class="muted">{{ loading ? '正在生成预览…' : '暂无 YAML 预览' }}</p>
      </section>
    </dialog>
  </Teleport>
</template>

<style scoped>
.preview { max-width: calc(100vw - 24px); color: var(--ink); }
.stats, .tools { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
.stat { display: inline-flex; align-items: baseline; gap: 7px; padding: 4px 9px; border-radius: 9px; background: var(--accent-bg); color: var(--accent); font-size: 12px; }
.stat b { font-size: 14px; }
.warnings { display: grid; gap: 5px; list-style: none; margin: 0 0 14px; padding: 10px 12px; border-radius: 12px; color: var(--amber); background: var(--amber-bg); }
.warnings li { display: flex; align-items: baseline; gap: 8px; overflow-wrap: anywhere; }
pre { max-height: min(55dvh, 640px); overflow: auto; padding: 14px; border: 1px solid var(--line); border-radius: 14px; background: var(--field); margin: 0; line-height: 1.65; tab-size: 2; }
</style>
