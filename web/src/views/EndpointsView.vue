<script setup lang="ts">
import { computed, ref } from 'vue'
import { Plus, Search, Pencil, Trash2, Workflow, ArrowRight, Cable } from 'lucide-vue-next'
import { api, items, useResource, useAction } from '../lib/api'
import { tierFields } from '../lib/endpoints'
import type { Endpoint, PhysicalNode } from '../types'
import PageHead from '../components/PageHead.vue'
import EndpointEditor from '../components/EndpointEditor.vue'
import LoadState from '../components/LoadState.vue'
const { data, loading, error, load } = useResource(
  async () => {
    const [endpoints, nodes] = await Promise.all([
      items<Endpoint>('endpoints'),
      items<PhysicalNode>('nodes'),
    ])
    return { endpoints, nodes }
  },
  { endpoints: [] as Endpoint[], nodes: [] as PhysicalNode[] },
)
const query = ref(''),
  filter = ref(''),
  open = ref(false),
  editing = ref<Endpoint | null>(null)
const { run, busy } = useAction()
const visible = computed(() =>
  data.value.endpoints.filter(
    (e) =>
      (!filter.value || e.protocol === filter.value) &&
      [e.name, e.physical_node_code, e.relay_node_code, e.tag_suffix, e.client_host]
        .join(' ')
        .toLowerCase()
        .includes(query.value.trim().toLowerCase()),
  ),
)
function edit(row: Endpoint | null = null) {
  editing.value = row
  open.value = true
}
function toggle(row: Endpoint, key: 'enabled' | 'allow_normal' | 'allow_silver' | 'allow_gold') {
  run(async () => {
    await api('admin/endpoints/' + row.id, 'PUT', { [key]: !row[key] })
    await load()
  }, '线路权限已更新')
}
function remove(row: Endpoint) {
  if (confirm('删除订阅线路「' + row.name + '」？'))
    run(async () => {
      await api('admin/endpoints/' + row.id, 'DELETE')
      await load()
    }, '线路已删除')
}
function saved() {
  open.value = false
  load()
}
</script>
<template>
  <PageHead title="线路与中转" description="管理节点间的中转关系、入站参数与订阅可见性。"
    ><button class="btn primary" :disabled="!data.nodes.length || loading" @click="edit()">
      <Plus :size="17" />创建线路
    </button></PageHead
  >
  <section class="glass panel">
    <header class="card-head wrap">
      <div class="card-title">
        <Workflow :size="19" />
        <h2>线路矩阵</h2>
        <span class="count">{{ data.endpoints.length }}</span>
      </div>
      <div class="filters">
        <label class="search"
          ><Search :size="16" /><input
            v-model="query"
            aria-label="搜索线路"
            placeholder="搜索线路或节点" /></label
        ><select v-model="filter" aria-label="筛选协议">
          <option value="">全部协议</option>
          <option value="vless">VLESS Reality</option>
          <option value="hysteria2">Hysteria 2</option>
        </select>
      </div>
    </header>
    <LoadState
      :loading="loading"
      :error="error"
      :empty="!visible.length"
      :empty-text="
        data.endpoints.length
          ? '没有匹配的线路'
          : data.nodes.length
            ? '暂无订阅线路'
            : '请先添加物理节点，再创建订阅线路'
      "
      @retry="load"
      ><div class="endpoint-list">
        <article v-for="e in visible" :key="e.id" class="endpoint">
          <div class="endpoint-top">
            <div class="identity">
              <span class="tile" :class="e.protocol === 'vless' ? 'violet' : 'blue'"
                ><Cable :size="19"
              /></span>
              <div>
                <h3>{{ e.name }}</h3>
                <small>{{ e.inbound_tag }} · #{{ e.tag_suffix }}</small>
              </div>
            </div>
            <span class="pill" :class="e.protocol === 'vless' ? 'violet' : 'blue'">{{
              e.protocol === 'vless' ? 'VLESS Reality' : 'Hysteria 2'
            }}</span>
            <div class="endpoint-actions">
              <button
                class="switch"
                role="switch"
                :aria-checked="!!e.enabled"
                :aria-label="'启用 ' + e.name"
                :disabled="busy"
                @click="toggle(e, 'enabled')"
              >
                <i /></button
              ><button class="icon" aria-label="编辑线路" title="编辑线路" @click="edit(e)">
                <Pencil /></button
              ><button
                class="icon danger-text"
                aria-label="删除线路"
                title="删除线路"
                :disabled="busy"
                @click="remove(e)"
              >
                <Trash2 />
              </button>
            </div>
          </div>
          <div class="endpoint-detail">
            <div>
              <small>中转路径</small
              ><b class="route"
                >{{ e.relay_node_code ? e.relay_node_code.toUpperCase() + ' 中转' : '直连'
                }}<ArrowRight :size="14" />{{ e.physical_node_code.toUpperCase() }}</b
              >
            </div>
            <div>
              <small>内部监听</small><code>{{ e.listen_addr }} · {{ e.listen_port }}</code>
            </div>
            <div>
              <small>客户端地址</small><code>{{ e.client_host }}:{{ e.client_port }}</code>
            </div>
            <div>
              <small>计费倍率</small
              ><b
                >{{
                  Number.isInteger(e.rate_multiplier)
                    ? e.rate_multiplier.toFixed(1)
                    : e.rate_multiplier
                }}×</b
              >
            </div>
            <div>
              <small>订阅可见性</small>
              <div class="tier-buttons">
                <button
                  v-for="t in tierFields"
                  :key="t.key"
                  :aria-label="e.name + ' · ' + t.label"
                  :aria-pressed="!!e[t.key]"
                  :disabled="busy"
                  @click="toggle(e, t.key)"
                >
                  {{ t.label }}
                </button>
              </div>
            </div>
          </div>
        </article>
      </div></LoadState
    >
  </section>
  <EndpointEditor
    v-if="open"
    :row="editing"
    :nodes="data.nodes"
    @close="open = false"
    @saved="saved"
  />
</template>
