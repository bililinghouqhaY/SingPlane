<script setup lang="ts">
import { computed, ref, useId } from 'vue'
import type { UptimeBar } from '../types'

const props = defineProps<{ bars: UptimeBar[]; granularity: 'hour' | 'day' }>()
const labels = { up: '正常运行', minor: '轻微波动', degraded: '服务降级', down: '服务中断', none: '暂无监测数据' } as const
const tooltipId = useId()
const active = ref<number | null>(null)
const tabStop = ref(0)
const row = ref<HTMLElement>()
const detail = computed(() => active.value === null ? undefined : props.bars[active.value])
const position = computed(() => ((active.value ?? 0) + 0.5) / Math.max(1, props.bars.length) * 100 + '%')

function windowLabel(ts: number) {
  const date = new Date(ts * 1000).toISOString()
  return props.granularity === 'day' ? date.slice(0, 10) : date.slice(5, 10).replace('-', '/') + ' ' + date.slice(11, 16)
}

function endHover() {
  active.value = row.value?.contains(document.activeElement) ? tabStop.value : null
}

function navigate(event: KeyboardEvent, index: number) {
  const last = props.bars.length - 1
  const targets: Record<string, number> = { ArrowLeft: Math.max(0, index - 1), ArrowRight: Math.min(last, index + 1), Home: 0, End: last }
  if (event.key === 'Escape') active.value = null
  if (!(event.key in targets)) return
  event.preventDefault()
  row.value?.querySelectorAll('button')[targets[event.key]]?.focus()
}
</script>

<template>
  <div class="uptime" @mouseleave="endHover">
    <div v-if="bars.length" ref="row" class="ticks" role="group" :aria-label="granularity === 'hour' ? '逐时可用率' : '每日可用率'">
      <button v-for="(bar, i) in bars" :key="bar.ts" type="button" class="tick" :class="[bar.status, { active: active === i }]"
        :tabindex="i === Math.min(tabStop, bars.length - 1) ? 0 : -1"
        :aria-label="windowLabel(bar.ts) + ' UTC，' + labels[bar.status]"
        :aria-describedby="active === i ? tooltipId : undefined"
        @mouseenter="active = i" @focus="active = i; tabStop = i" @click="active = i"
        @blur="active = null" @keydown="navigate($event, i)" />
    </div>
    <small v-else>暂无监测数据</small>
    <div v-if="detail" :id="tooltipId" role="tooltip" class="detail" :style="{ '--anchor': position }">
      <small>{{ windowLabel(detail.ts) }} UTC</small>
      <strong>{{ labels[detail.status] }}</strong>
      <span>可用率 {{ detail.pct.toFixed(2) }}%</span>
      <span>成功 {{ detail.ok }} / 异常 {{ detail.fail }}</span>
    </div>
  </div>
</template>

<style scoped>
.uptime { position: relative; min-width: 0; width: 100%; }
.ticks { display: flex; gap: clamp(1px, .35vw, 3px); padding-block: 4px; }
.tick { flex: 1 1 0; min-width: 0; height: 26px; padding: 0; border: 0; border-radius: 4px; transition: transform .15s, filter .15s; }
.tick.active { transform: scaleY(1.12); filter: brightness(1.1); }
.up { background: #10b981; }
.minor { background: #eab308; }
.degraded { background: #f97316; }
.down { background: #ef4444; }
.none { background: var(--uptime-none, rgba(148,163,184,.22)); }
.detail { position: absolute; z-index: 4; bottom: 100%; left: clamp(0px, calc(var(--anchor) - 5.75rem), max(0px, 100% - 11.5rem)); display: grid; gap: 2px; width: min(11.5rem, 100%); padding: 10px 13px; border: 1px solid var(--line); border-radius: 12px; background: var(--solid); box-shadow: var(--shadow); color: var(--ink); font-size: 12px; }
@media (prefers-reduced-motion: reduce) { .tick { transition: none; } }
</style>
