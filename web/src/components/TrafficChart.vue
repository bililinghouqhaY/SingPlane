<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue'
import { Activity, ArrowDownLeft, ArrowUpRight } from 'lucide-vue-next'
import { size } from '../lib/display'
import { bucketLabel, rangeLabels } from '../lib/analytics'
import type { AnalyticsRange, TrafficBucket } from '../types'

const props = withDefaults(defineProps<{
  rows: TrafficBucket[]; title?: string; subtitle?: string; range?: AnalyticsRange; compact?: boolean
}>(), { title: '流量趋势', range: '24h' })
const active = ref<number | null>(null)
const gradient = useId()
const rows = computed(() => [...props.rows].sort((a, b) => a.hour_ts - b.hour_ts))
watch(rows, () => { active.value = null })
const selection = computed(() => active.value === null ? undefined : rows.value[active.value])
const max = computed(() => Math.max(1, ...rows.value.map(r => Math.max(r.up_bytes, r.down_bytes))))
const x = (i: number) => rows.value.length < 2 ? 300 : i * 600 / (rows.value.length - 1)
const y = (n: number) => 156 - 150 * n / max.value
const series = computed(() => (['down_bytes', 'up_bytes'] as const).map((key) => {
  const points = rows.value.map((r, i) => ({ x: x(i), y: y(r[key]) }))
  let line = ''
  points.forEach((point, i) => {
    if (!i) line = 'M' + point.x + ',' + point.y
    else {
      const previous = points[i - 1], mid = (previous.x + point.x) / 2
      line += ' C' + mid + ',' + previous.y + ' ' + mid + ',' + point.y + ' ' + point.x + ',' + point.y
    }
  })
  return { key, line, fill: line + ' V156 H' + (points[0]?.x ?? 0) + ' Z',
    color: key === 'down_bytes' ? '#889dff' : '#60debd',
    total: rows.value.reduce((sum, r) => sum + r[key], 0) }
}))
const ticks = computed(() => {
  const last = rows.value.length - 1
  if (last < 0) return []
  return [...new Set([0, Math.round(last / 2), last])]
})
function hover(event: PointerEvent) {
  const box = (event.currentTarget as HTMLElement).getBoundingClientRect()
  const last = rows.value.length - 1
  active.value = Math.max(0, Math.min(last, Math.round((event.clientX - box.left) / box.width * last)))
}
function step(direction: number) {
  const last = rows.value.length - 1
  active.value = Math.min(last, Math.max(0, (active.value ?? (direction > 0 ? -1 : last + 1)) + direction))
}
</script>
<template>
  <section class="traffic-card curve-card" :class="{ 'curve-compact': compact }">
    <header class="card-head">
      <div><div class="card-title"><Activity :size="19" /><h2>{{ title }}</h2></div>
        <small v-if="subtitle" class="curve-subtitle">{{ subtitle }}</small></div>
      <span class="chart-period">{{ rangeLabels[range] }}</span>
    </header>
    <div class="curve-totals">
      <div v-for="s in series" :key="s.key">
        <small><component :is="s.key === 'down_bytes' ? ArrowDownLeft : ArrowUpRight" :size="14"
          :style="{ color: s.color }" />{{ s.key === 'down_bytes' ? '下载' : '上传' }}</small>
        <strong>{{ size(s.total) }}</strong>
      </div>
    </div>
    <div v-if="rows.length" class="chart-grid">
      <div class="curve-axis"><span v-for="fraction in [1, .5, 0]" :key="fraction">{{ size(max * fraction) }}</span></div>
      <div class="curve-body">
        <div class="curve-plot" tabindex="0" role="group" aria-label="流量曲线，使用左右方向键查看"
          @keydown.left.prevent="step(-1)" @keydown.right.prevent="step(1)" @keydown.esc="active = null"
          @pointerdown="hover" @pointermove="hover" @pointerleave="active = null" @blur="active = null">
          <svg viewBox="0 0 600 162" preserveAspectRatio="none" role="img" :aria-label="title">
            <defs>
              <linearGradient v-for="s in series" :key="s.key" :id="gradient + s.key" x1="0%" x2="0%" y1="0%" y2="100%">
                <stop :stop-color="s.color" stop-opacity=".32" />
                <stop offset="1" :stop-color="s.color" stop-opacity=".015" />
              </linearGradient>
            </defs>
            <path v-for="pos in [6, 81, 156]" :key="pos" :d="'M0 ' + pos + 'H600'"
              stroke="currentColor" stroke-opacity=".19" stroke-dasharray="3 5" />
            <path v-for="s in series" :key="s.key" :d="s.fill" :fill="'url(#' + gradient + s.key + ')'" />
            <g v-for="s in series" :key="s.key">
              <path :d="s.line" fill="none" :stroke="s.color" stroke-width="2.5" vector-effect="non-scaling-stroke" />
              <circle v-if="rows.length === 1" :cx="x(0)" :cy="y(rows[0][s.key])" r="3" :fill="s.color" />
            </g>
            <line v-if="active !== null" :x1="x(active)" :x2="x(active)" y1="2" y2="158" stroke="#e9e6ff" stroke-dasharray="3 3" />
          </svg>
          <div v-if="selection && active !== null" class="curve-tip" role="status"
            :style="{ [x(active) < 300 ? 'left' : 'right']: 'min(' + (Math.min(x(active), 600 - x(active)) / 6) + '% + 6px, max(0px, 100% - 124px))' }">
            <b>{{ bucketLabel(selection.hour_ts, range) }}</b>
            <span>下载 <strong>{{ size(selection.down_bytes) }}</strong></span>
            <span>上传 <strong>{{ size(selection.up_bytes) }}</strong></span>
            <span>合计 <strong>{{ size(selection.up_bytes + selection.down_bytes) }}</strong></span>
          </div>
        </div>
        <div class="chart-times"><span v-for="i in ticks" :key="i">{{ bucketLabel(rows[i].hour_ts, range) }}</span></div>
      </div>
    </div>
    <div v-else class="curve-subtitle">暂无流量记录</div>
  </section>
</template>
<style scoped>
.curve-card { display:flex; flex-direction:column; justify-content:space-between; min-width:0 }
.curve-card .card-head { margin-bottom:14px }
.chart-period { white-space:nowrap }
.curve-subtitle { color:#cecadc; margin-top:5px }
.curve-totals { display:flex; flex-wrap:wrap; gap:10px; margin-bottom:20px }
.curve-totals > div { background:#ffffff09; border:1px solid #ffffff1e; border-radius:14px; padding:8px 14px; min-width:90px }
.curve-totals small { display:flex; align-items:center; gap:4px; color:#dedcec }
.curve-totals strong { font-size:clamp(17px,2vw,23px); letter-spacing:-.04em }
.curve-axis { display:flex; flex-direction:column; justify-content:space-between; height:var(--plot-height); color:#c8c6d8; font-size:10px }
.chart-grid { --plot-height:170px; align-items:start }
.curve-body { min-width:0 }
.curve-plot { position:relative; height:var(--plot-height); touch-action:pan-y }
.curve-plot > svg { display:block; width:100%; height:100% }
.curve-tip { position:absolute; top:5px; pointer-events:none; background:#202134f5; border:1px solid #ffffff38; border-radius:10px; padding:7px 9px; color:#fff; font-size:11px; width:123px; max-width:100%; box-shadow:0 4px 14px #13132655 }
.curve-tip span { display:flex; justify-content:space-between; gap:4px; color:#d6d6e9 }
.chart-times { gap:4px; font-size:clamp(8px,1.6vw,10px) }
.curve-compact .chart-grid { --plot-height:115px }
.curve-compact .curve-totals { margin-bottom:12px }
@media (max-width:620px) { .chart-grid { --plot-height:135px } }
</style>
