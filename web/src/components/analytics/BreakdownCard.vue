<script setup lang="ts">
import { Globe2 } from 'lucide-vue-next'
import type { ProtocolBreakdown, RouteBreakdown, RegionBreakdown } from '../../types'
import { flag, size } from '../../lib/display'
import { share } from '../../lib/analytics'
import UsageBar from '../UsageBar.vue'
import ShareSegments from './ShareSegments.vue'
defineProps<{ regions: RegionBreakdown[]; protocols: ProtocolBreakdown[]; routes: RouteBreakdown[] }>()
</script>
<template>
  <section class="glass panel">
    <header class="card-head"><div class="card-title"><Globe2 :size="19" /><h2>地区流量分布</h2></div></header>
    <div class="region-list" v-if="regions.length">
      <div v-for="r in regions" :key="r.region">
        <div class="rank-title"><b><span class="region-flag">{{ flag(r.region, '') }}</span> {{ r.region || '未知地区' }}</b>
          <strong>{{ size(r.total_bytes) }}</strong></div>
        <UsageBar :value="r.share_percent" />
        <small>{{ r.active_users }} 人使用 · {{ r.endpoint_count }} 条线路 <span>{{ share(r.share_percent) }}</span></small>
      </div>
    </div>
    <p v-else class="analytics-empty">暂无地区流量记录</p>
    <div class="share-pair">
      <ShareSegments title="协议占比" :items="protocols.map(p => ({ ...p, label: p.protocol === 'vless' ? 'VLESS' : 'Hysteria 2' }))" />
      <ShareSegments title="链路类型占比" :items="routes.map(r => ({ ...r, label: r.kind === 'relay' ? '中转' : '直连' }))" />
    </div>
  </section>
</template>
