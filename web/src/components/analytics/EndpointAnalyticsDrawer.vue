<script setup lang="ts">
import type { AnalyticsRange, EndpointAnalytics } from '../../types'
import { date, flag, size, tiers } from '../../lib/display'
import { endpointName, protocolName, share, useAnalytics } from '../../lib/analytics'
import LoadState from '../LoadState.vue'
import TrafficChart from '../TrafficChart.vue'
import UsageBar from '../UsageBar.vue'
import RangeSwitch from './RangeSwitch.vue'
import AnalyticsRank from './AnalyticsRank.vue'
const props = defineProps<{ id: number; name: string }>()
defineEmits<{ user: [id: number, name: string] }>()
const drawerRange = defineModel<AnalyticsRange>('range', { required: true })
const { data: detail, error, loading, load } = useAnalytics<EndpointAnalytics>(
  () => 'admin/analytics/endpoints/' + props.id + '?range=' + drawerRange.value)
</script>
<template>
  <div class="analytics-detail">
    <header class="detail-header">
      <span v-if="detail" class="avatar region-flag">{{ flag(detail.endpoint.region, detail.endpoint.physical_node_code) }}</span>
      <div class="detail-identity">
        <h3>{{ endpointName(detail?.endpoint.name ?? name) }}</h3>
        <div v-if="detail" class="rank-meta">
          <span class="pill blue">{{ protocolName(detail.endpoint.protocol) }}</span>
          <span class="pill neutral">{{ detail.endpoint.physical_node_name }}</span>
          <span class="pill neutral">{{ detail.endpoint.is_relay ? '中转 ' + (detail.endpoint.relay_node_name ?? '') : '直连' }}</span>
          <span class="pill violet">{{ detail.endpoint.rate_multiplier }}×</span>
          <span class="pill" :class="detail.endpoint.online ? 'mint' : 'amber'">{{ detail.endpoint.online ? '在线' : '离线' }}</span>
        </div>
      </div>
      <RangeSwitch v-model="drawerRange" compact />
    </header>
    <LoadState :loading="loading" :error="error" @retry="load">
      <template v-if="detail">
        <div class="detail-kpis endpoint-kpis">
          <div><small>区间总流量</small><strong>{{ size(detail.summary.period_total_bytes) }}</strong></div>
          <div><small>占全网流量</small><strong>{{ share(detail.summary.share_of_fleet_percent) }}</strong></div>
          <div><small>使用人数</small><strong>{{ detail.summary.active_users }}</strong></div>
        </div>
        <TrafficChart :rows="detail.series" :range="drawerRange" title="线路流量走势" compact />
        <section><h3 class="detail-section-title">消费用户分布</h3>
          <AnalyticsRank v-for="(u, i) in detail.users" :key="u.id" :rank="i + 1" clickable
            :name="u.username" :value="size(u.total_bytes)" @click="$emit('user', u.id, u.username)">
            <span class="rank-meta"><span class="pill" :class="u.tier">{{ tiers[u.tier] }}</span>
              <span>{{ share(u.share_percent) }}</span><span>↑ {{ size(u.up_bytes) }} · ↓ {{ size(u.down_bytes) }}</span></span>
            <UsageBar :value="u.share_percent" /><small>最近活跃 {{ date(u.last_active_ts, true) }}</small>
          </AnalyticsRank>
          <p v-if="!detail.users.length" class="analytics-empty">本区间暂无用户流量记录</p>
        </section>
      </template>
    </LoadState>
  </div>
</template>
