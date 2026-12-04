<script setup lang="ts">
import { ref, watch } from 'vue'
import { Copy, Eye, EyeOff } from 'lucide-vue-next'
import { copyText, getUserSubscriptionLink, notify, useAction } from '../lib/api'
import { useSecretLifetime } from '../lib/secrets'

const props = defineProps<{ label: string; userId: number; uid: string; kind: 'standard' | 'mrs' }>()
const revealed = ref('')
const { busy, run } = useAction()
let timer: number | undefined
const { guard, invalidate } = useSecretLifetime(() => {
  window.clearTimeout(timer)
  revealed.value = ''
})
watch(() => [props.userId, props.uid, props.kind], invalidate, { flush: 'sync' })

function toggle() {
  if (revealed.value) {
    invalidate()
    return
  }
  run(async () => {
    const current = guard()
    const url = await getUserSubscriptionLink(props.userId, props.uid, props.kind)
    if (current()) {
      revealed.value = url
      timer = window.setTimeout(invalidate, 30_000)
    }
  })
}
function copy() {
  run(async () => {
    const current = guard()
    const url = await getUserSubscriptionLink(props.userId, props.uid, props.kind)
    if (current()) {
      await copyText(url)
      if (current()) notify('订阅链接已复制')
    }
  })
}
</script>

<template>
  <div class="subscription-link">
    <code>{{ revealed || '••••' }}</code>
    <button type="button" class="icon" :disabled="busy" :aria-pressed="!!revealed"
      :aria-label="(revealed ? '隐藏' : '显示') + label" :title="(revealed ? '隐藏' : '显示') + label" @click="toggle">
      <component :is="revealed ? EyeOff : Eye" />
    </button>
    <button type="button" class="icon" :disabled="busy" :aria-label="'复制' + label" :title="'复制' + label" @click="copy"><Copy /></button>
  </div>
</template>

<style scoped>
.subscription-link { display: flex; align-items: center; gap: 4px; }
code { max-width: 22rem; overflow-wrap: anywhere; white-space: normal; }
</style>
