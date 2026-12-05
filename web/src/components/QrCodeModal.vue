<script setup lang="ts">
import { computed, ref } from 'vue'
import { Copy, ShieldCheck } from 'lucide-vue-next'
import { makeQrCode } from '../lib/qrcode'
import Modal from './Modal.vue'

const props = defineProps<{
  targets: { id: string; label: string; url: string }[]
  initial: string
}>()
const emit = defineEmits<{ close: []; copy: [url: string] }>()
const selected = ref(props.initial)
const target = computed(() => props.targets.find(item => item.id === selected.value))
const qr = computed(() => {
  if (!target.value) return
  try { return makeQrCode(target.value.url) }
  catch (error) { if (!(error instanceof RangeError)) throw error }
})
</script>

<template>
  <Modal title="订阅二维码" @close="emit('close')">
    <div class="qr-panel">
      <div class="qr-targets" role="group" aria-label="二维码内容">
        <button v-for="item in targets" :key="item.id" type="button"
          :aria-pressed="selected === item.id" @click="selected = item.id">{{ item.label }}</button>
      </div>
      <div v-if="target" class="qr-preview">
        <svg v-if="qr" :viewBox="`0 0 ${qr.size} ${qr.size}`" role="img"
          :aria-label="target.label + ' 订阅二维码'" shape-rendering="crispEdges">
          <rect width="100%" height="100%" fill="#fff" />
          <path :d="qr.path" fill="#000" />
        </svg>
        <p v-else role="status">链接过长，无法生成二维码，请复制链接。</p>
        <p class="qr-link mono">{{ target.url }}</p>
        <button class="btn" type="button" @click="emit('copy', target.url)">
          <Copy :size="15" />复制当前链接
        </button>
      </div>
      <small class="qr-privacy"><ShieldCheck :size="15" />二维码仅在本地浏览器生成，不经由任何第三方服务</small>
    </div>
  </Modal>
</template>

<style scoped>
.qr-panel, .qr-preview { display: grid; justify-items: center; gap: 14px; }
.qr-panel {
  border: 1px solid var(--rim); border-radius: 16px; padding: clamp(12px, 4vw, 22px);
  background: linear-gradient(135deg, var(--accent-bg), var(--card) 65%);
  backdrop-filter: blur(16px);
}
.qr-targets { display: flex; justify-content: center; flex-wrap: wrap; gap: 4px; }
.qr-targets button { padding: 6px 10px; border-radius: 9px; color: var(--muted); }
.qr-targets button[aria-pressed='true'] { background: var(--accent-bg); color: var(--accent); }
.qr-preview { width: 100%; min-width: 0; }
.qr-preview svg {
  width: min(100%, 310px); height: auto; border: 6px solid white; border-radius: 8px;
  background: white; box-shadow: 0 6px 20px #10102419;
}
.qr-link { max-width: 100%; font-size: 12px; overflow-wrap: anywhere; user-select: all; }
.qr-privacy { display: flex; align-items: center; gap: 5px; color: var(--muted); font-size: 12px; }
.qr-privacy svg { flex: none; }
</style>
