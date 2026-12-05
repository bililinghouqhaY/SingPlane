<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, shallowRef } from 'vue'
import { LoaderCircle, RotateCw } from 'lucide-vue-next'
import LoadState from './LoadState.vue'
import { api, errorText, notify } from '../lib/api'
import { date, flag } from '../lib/display'
import type { NodeProbeMatrixItem, ProbeMatrixResponse, ProbeResult, ProbeService, ProbeStatus } from '../types'

const names: Record<ProbeService, string> = {
  openai: 'OpenAI', claude: 'Claude', gemini: 'Gemini', netflix: 'Netflix', youtube: 'YouTube', google: 'Google',
}
const colors: Record<ProbeStatus, string> = { ok: 'mint', restricted: 'amber', blocked: 'red', error: 'neutral' }
const labels = { ok: '解锁', restricted: '受限', blocked: '封锁', error: '异常', pending: '待测' } as const
const states = ['ok', 'restricted', 'blocked', 'error', 'pending'] as const
const matrix = shallowRef<ProbeMatrixResponse>()
const error = ref('')
const loading = ref(false)
const sending = ref(new Set<number>())
const sendingAll = ref(false)
const localRequests = ref(new Map<number, number>())
let mounted = false
let timer: number | undefined

function pending(node: NodeProbeMatrixItem) {
  const requested = Math.max(localRequests.value.get(node.node_id) ?? 0, node.probe_requested_at)
  return requested > 0 && matrix.value!.services.some(s => (node.probes[s]?.checked_at ?? 0) < requested)
}
const active = computed(() => matrix.value?.nodes.filter(n => n.status === 'active') ?? [])
const allPending = computed(() => active.value.length > 0 && active.value.every(pending))

async function refresh() {
  if (loading.value) return
  loading.value = true
  try {
    const next = await api<ProbeMatrixResponse>('admin/probes')
    matrix.value = next
    for (const node of next.nodes) {
      if (node.probe_requested_at >= (localRequests.value.get(node.node_id) ?? 0))
        localRequests.value.delete(node.node_id)
    }
    error.value = ''
  } catch (e) {
    error.value = errorText(e)
  } finally {
    loading.value = false
    window.clearTimeout(timer)
    if (mounted) timer = window.setTimeout(refresh, matrix.value?.nodes.some(pending) ? 5000 : 60000)
  }
}

async function trigger(node?: NodeProbeMatrixItem) {
  if (sendingAll.value || (node && (pending(node) || sending.value.has(node.node_id)))) return
  if (node) sending.value.add(node.node_id)
  else sendingAll.value = true
  try {
    const path = node ? 'admin/nodes/' + node.node_id + '/probe' : 'admin/probes/run-all'
    const { accepted_at } = await api<{ accepted_at: number }>(path, 'POST')
    for (const target of node ? [node] : active.value) localRequests.value.set(target.node_id, accepted_at)
    await refresh()
  } catch (e) {
    notify(errorText(e), true)
  } finally {
    if (node) sending.value.delete(node.node_id)
    else sendingAll.value = false
  }
}

function summaryText(s: ProbeService) {
  return states.map(state => labels[state] + ' ' + matrix.value!.summary[s][state]).join(' · ')
}
function statusText(p: ProbeResult) {
  const text = p.service === 'netflix' && p.status === 'restricted' ? '仅自制' : labels[p.status]
  return (p.status === 'ok' || p.status === 'restricted') && p.region ? text + ' ' + p.region : text
}
function detail(p: ProbeResult) {
  return [p.detail, p.latency_ms + ' ms', date(p.checked_at, true)].filter(Boolean).join(' · ')
}

defineExpose({ refresh })
onMounted(() => { mounted = true; void refresh() })
onBeforeUnmount(() => { mounted = false; window.clearTimeout(timer) })
</script>

<template>
  <section class="glass panel unlock-panel" aria-label="服务解锁巡检">
    <header class="unlock-head">
      <div><h2>服务解锁巡检</h2><small v-if="matrix" class="muted">更新于 {{ date(matrix.generated_at, true) }}</small></div>
      <button type="button" class="btn" :disabled="!active.length || sendingAll || !!sending.size || allPending" @click="trigger()">
        <component :is="sendingAll ? LoaderCircle : RotateCw" :class="{ spin: sendingAll }" :size="15" aria-hidden="true" />全部重新巡检
      </button>
    </header>
    <LoadState v-if="!matrix" :loading="loading" :error="error" @retry="refresh" />
    <template v-else>
      <p v-if="error" class="refresh-error" role="alert">{{ error }} <button type="button" class="btn mini" @click="refresh">重试</button></p>
      <ul class="service-summary" aria-label="各服务解锁节点数">
        <li v-for="s in matrix.services" :key="s" :title="summaryText(s)">
          <b>{{ names[s] }}</b>
          <span><strong>{{ matrix.summary[s].ok }}</strong> / {{ matrix.nodes.length }} 解锁</span>
          <div class="summary-track" role="img" :aria-label="summaryText(s)">
            <i v-for="state in states" :key="state" :class="state" :style="{ flexGrow: matrix.summary[s][state] }" />
          </div>
        </li>
      </ul>
      <LoadState :empty="!matrix.nodes.length" empty-text="暂无物理节点">
        <div class="matrix-scroll" tabindex="0" role="region" aria-label="节点巡检结果">
          <table>
            <thead><tr><th scope="col">物理节点</th><th v-for="s in matrix.services" :key="s" scope="col">{{ names[s] }}</th><th scope="col">操作</th></tr></thead>
            <tbody>
              <tr v-for="node in matrix.nodes" :key="node.node_id">
                <th scope="row">
                  <span class="node-name"><span aria-hidden="true">{{ flag(node.region, node.code) }}</span> {{ node.name }}</span>
                  <small>{{ node.code }} · {{ node.online ? '在线' : '离线' }}</small>
                </th>
                <td v-for="s in matrix.services" :key="s">
                  <template v-if="node.probes[s]">
                    <span class="pill" :class="colors[node.probes[s]!.status]" tabindex="0" :title="detail(node.probes[s]!)"
                      :aria-label="statusText(node.probes[s]!) + ' · ' + detail(node.probes[s]!)">{{ statusText(node.probes[s]!) }}</span>
                    <small>{{ node.probes[s]!.latency_ms }} ms</small>
                  </template>
                  <span v-else class="unmeasured" aria-label="待测" title="待测">—</span>
                </td>
                <td>
                  <button type="button" class="btn mini" :disabled="sendingAll || sending.has(node.node_id) || pending(node)"
                    :aria-label="node.name + (pending(node) ? ' 等待同步' : ' 巡检')" @click="trigger(node)">
                    <LoaderCircle v-if="sending.has(node.node_id) || pending(node)" class="spin" :size="13" aria-hidden="true" />
                    {{ pending(node) ? '待同步' : '巡检' }}
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </LoadState>
    </template>
  </section>
</template>

<style scoped>
.unlock-panel { min-width: 0; }
.unlock-head { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px; }
.unlock-head h2 { margin: 0; }
.service-summary { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 14px; list-style: none; padding: 16px 0; margin: 12px 0 0; border-block: 1px solid var(--line); }
.service-summary li { min-width: 0; }
.service-summary b, .service-summary span { display: block; }
.service-summary b { font-size: 13px; }
.service-summary span, td small, th small { color: var(--muted); font-size: 11px; font-variant-numeric: tabular-nums; }
.service-summary strong { font-size: 18px; color: var(--ink); }
.summary-track { height: 4px; display: flex; overflow: hidden; border-radius: 3px; background: var(--hover); margin-top: 6px; }
.summary-track i { flex-basis: 0; }
.summary-track .ok { background: var(--green); }
.summary-track .restricted { background: var(--amber); }
.summary-track .blocked { background: var(--red); }
.summary-track .error { background: var(--quiet); }
.summary-track .pending { background: var(--line); }
.matrix-scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
th, td { padding: 12px 8px; text-align: start; white-space: nowrap; }
thead th { color: var(--muted); font-size: 12px; font-weight: 550; }
tbody tr { border-top: 1px solid var(--line); }
td small, th small { display: block; margin-top: 3px; font-weight: normal; }
.node-name { display: block; white-space: normal; min-width: 8em; overflow-wrap: anywhere; }
.unmeasured { color: var(--quiet); padding-inline: 5px; }
.refresh-error { color: var(--red); }
@media (max-width: 800px) { .service-summary { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
@media (max-width: 420px) { .service-summary { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
@media (prefers-reduced-motion: reduce) { .spin { animation: none; } }
</style>
