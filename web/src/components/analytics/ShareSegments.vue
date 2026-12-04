<script setup lang="ts">
import { share } from '../../lib/analytics'
import { size } from '../../lib/display'
defineProps<{ title: string; items: { label: string; total_bytes: number; share_percent: number }[] }>()
const colors = ['#8072d4', '#3ba88f', '#539cda', '#ce9666', '#bf7fa3', '#5da7b1']
</script>
<template>
  <section class="share-section">
    <h3>{{ title }}</h3>
    <div class="share-track" aria-hidden="true"><i v-for="(item, i) in items" :key="item.label"
      :style="{ width: Math.min(100, item.share_percent) + '%', background: colors[i % colors.length] }" /></div>
    <div v-if="items.length" class="share-legend">
      <div v-for="(item, i) in items" :key="item.label" :title="size(item.total_bytes)">
        <i :style="{ background: colors[i % colors.length] }" /><span class="region-flag">{{ item.label }}</span><b>{{ share(item.share_percent) }}</b>
      </div>
    </div>
    <small v-else>暂无流量记录</small>
  </section>
</template>
