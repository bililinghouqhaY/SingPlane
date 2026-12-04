<script setup lang="ts">
import { computed, ref } from 'vue'
import { Clock3 } from 'lucide-vue-next'
import { size } from '../../lib/display'
import type { PeakHourItem } from '../../types'
const props = defineProps<{ hours: PeakHourItem[] }>()
const zone = Intl.DateTimeFormat().resolvedOptions().timeZone
const offset = -new Date().getTimezoneOffset()
const pad = (n: number) => String(n).padStart(2, '0')
const bars = computed(() => {
  const data = new Map(props.hours.map(h => [h.hour, h]))
  return Array.from({ length: 24 }, (_, utc) => {
    const start = (utc * 60 + offset + 1440) % 1440
    return { ...(data.get(utc) ?? { hour: utc, total_bytes: 0, avg_bytes: 0 }),
      start, label: pad(Math.floor(start / 60)) + ':' + pad(start % 60) }
  }).sort((a, b) => a.start - b.start)
})
const peak = computed(() => bars.value.reduce((a, b) => a.total_bytes >= b.total_bytes ? a : b))
const active = ref<number | null>(null)
const selected = computed(() => active.value === null ? undefined : bars.value[active.value])
</script>
<template>
  <section class="glass panel peak-card">
    <header class="card-head wrap"><div class="card-title"><Clock3 :size="19" /><h2>时段活跃度</h2></div>
      <span class="pill violet">{{ peak.total_bytes ? '峰值 ' + peak.label : '暂无峰值' }}</span></header>
    <small>本地时间 · {{ zone }}</small>
    <div class="hour-chart">
      <button v-for="(h, i) in bars" :key="h.hour" type="button" :class="{ peak: h === peak && h.total_bytes > 0 }"
        :aria-label="h.label + '，平均 ' + size(h.avg_bytes) + '，合计 ' + size(h.total_bytes)"
        @focus="active = i" @blur="active = null" @pointerenter="active = i" @pointerleave="active = null" @click="active = i">
        <i :style="{ height: Math.max(3, 100 * h.total_bytes / (peak.total_bytes || 1)) + '%' }" />
      </button>
      <div v-if="selected" class="hour-tip" role="status" :class="{ 'align-end': (active ?? 0) > 11 }">
        <b>{{ selected.label }}</b><span>平均 {{ size(selected.avg_bytes) }}</span><span>合计 {{ size(selected.total_bytes) }}</span>
      </div>
    </div>
    <div class="hour-ticks"><span v-for="i in [0, 6, 12, 18, 23]" :key="i" :style="{ gridColumn: i + 1 }">{{ bars[i].label.slice(0, 2) }}</span></div>
    <div class="peak-summary"><span>最繁忙时段总流量</span><strong>{{ size(peak.total_bytes) }}</strong></div>
  </section>
</template>
<style scoped>
.peak-card .card-head { margin-bottom:8px }
.hour-chart, .hour-ticks { display:grid; grid-template-columns:repeat(24,minmax(0,1fr)) }
.hour-chart { height:125px; position:relative; margin:18px 0 5px; border-bottom:1px solid var(--line); background:repeating-linear-gradient(to top,transparent 0 calc(33.33% - 1px),var(--line) calc(33.33% - 1px) 33.33%) }
.hour-chart button { height:100%; display:flex; align-items:flex-end; padding:0 8%; min-width:0 }
.hour-chart i { display:block; width:100%; border-radius:4px 4px 1px 1px; background:linear-gradient(0deg,#9185c8,#afa0e2) }
.hour-chart .peak i { background:linear-gradient(0deg,#6951bd,#9884e8) }
.hour-chart button:hover i, .hour-chart button:focus-visible i { filter:brightness(1.15) }
.hour-ticks { color:var(--quiet); font-size:10px; text-align:center }
.hour-tip { display:grid; position:absolute; pointer-events:none; top:0; right:0; background:var(--solid); color:var(--ink); border:1px solid var(--line); border-radius:10px; box-shadow:var(--shadow); font-size:11px; padding:6px 10px }
.hour-tip.align-end { right:auto; left:0 }
.peak-summary { display:flex; align-items:center; justify-content:space-between; gap:8px; border-top:1px solid var(--line); margin-top:18px; padding-top:12px; color:var(--muted); font-size:12px }
.peak-summary strong { color:var(--ink); font-size:16px }
</style>
