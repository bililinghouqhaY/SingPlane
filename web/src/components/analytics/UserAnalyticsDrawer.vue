<script setup lang="ts">
import { computed } from 'vue'
import { UserRound } from 'lucide-vue-next'
import type { AnalyticsRange, UserAnalytics } from '../../types'
import { date, flag, size, statuses, tiers } from '../../lib/display'
import { endpointName, protocolName, share, useAnalytics } from '../../lib/analytics'
import LoadState from '../LoadState.vue'
import TrafficChart from '../TrafficChart.vue'
import UsageBar from '../UsageBar.vue'
import RangeSwitch from './RangeSwitch.vue'
import AnalyticsRank from './AnalyticsRank.vue'
import ShareSegments from './ShareSegments.vue'
const props = defineProps<{ id: number; name: string }>()
defineEmits<{ endpoint: [id: number, name: string] }>()
const drawerRange = defineModel<AnalyticsRange>('range', { required: true })
const { data: detail, error, loading, load } = useAnalytics<UserAnalytics>(
  () => 'admin/analytics/users/' + props.id + '?range=' + drawerRange.value)
const kpis = computed(() => {
  if (!detail.value) return []
  const { summary: s, user } = detail.value
  return [
    { label: '区间总流量', value: size(s.period_total_bytes), note: '占全网 ' + share(s.share_of_fleet_percent) },
    { label: '日均流量', value: size(s.avg_daily_bytes) },
    { label: '预计周期总用量', value: size(s.projected_cycle_bytes), warning: s.will_exceed_quota,
      note: s.will_exceed_quota ? '预计超额' : user.traffic_limit_bytes ? '配额 ' + size(user.traffic_limit_bytes) : '不限量' },
    { label: '活跃线路数', value: s.active_endpoints_count, note: '最近活跃 ' + date(s.last_active_ts, true) },
  ]
})
</script>
<template>
  <div class="analytics-detail">
    <header class="detail-header">
      <span class="avatar"><UserRound :size="21" /></span>
      <div class="detail-identity"><h3>{{ detail?.user.username ?? name }}</h3>
        <div v-if="detail" class="rank-meta"><span class="pill" :class="detail.user.tier">{{ tiers[detail.user.tier] }}</span>
          <span class="pill" :class="detail.user.status === 'active' ? 'mint' : 'amber'">{{ statuses[detail.user.status] }}</span></div>
      </div>
      <RangeSwitch v-model="drawerRange" compact />
    </header>
    <LoadState :loading="loading" :error="error" @retry="load">
      <template v-if="detail">
        <div class="detail-kpis">
          <div v-for="k in kpis" :key="k.label" :class="{ warning: k.warning }">
            <small>{{ k.label }}</small><strong>{{ k.value }}</strong><small v-if="k.note">{{ k.note }}</small>
          </div>
        </div>
        <TrafficChart :rows="detail.series" :range="drawerRange" title="用户流量走势" compact />
        <section>
          <h3 class="detail-section-title">常用线路排行</h3>
          <AnalyticsRank v-for="(e, i) in detail.endpoints" :key="e.id" :rank="i + 1" clickable
            :name="endpointName(e.name)" :flag="flag(e.region, '')" :value="size(e.total_bytes)" @click="$emit('endpoint', e.id, e.name)">
            <span class="rank-meta"><span class="pill blue">{{ protocolName(e.protocol) }}</span>
              <span class="pill neutral">{{ e.is_relay ? '中转' : '直连' }}</span><span>{{ share(e.share_percent) }}</span></span>
            <UsageBar :value="e.share_percent" /><small>↑ {{ size(e.up_bytes) }} · ↓ {{ size(e.down_bytes) }}</small>
          </AnalyticsRank>
          <p v-if="!detail.endpoints.length" class="analytics-empty">本区间暂无线路使用记录</p>
        </section>
        <div class="share-pair">
          <ShareSegments title="地区分布" :items="detail.regions.map(r => ({ ...r, label: flag(r.region, '') + ' ' + (r.region || '未知地区') }))" />
          <ShareSegments title="协议分布" :items="detail.protocols.map(p => ({ ...p, label: protocolName(p.protocol) }))" />
        </div>
      </template>
    </LoadState>
  </div>
</template>
