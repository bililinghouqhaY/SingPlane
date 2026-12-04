<script setup lang="ts">
import type { AnalyticsRange } from '../../types'
import { rangeLabels } from '../../lib/analytics'
defineProps<{ compact?: boolean }>()
const range = defineModel<AnalyticsRange>({ required: true })
</script>
<template>
  <div class="segments analytics-switch" role="group" aria-label="统计区间">
    <button v-for="(label, key) in rangeLabels" :key="key" type="button"
      :aria-pressed="range === key" @click="range = key">{{ compact ? key.toUpperCase() : label }}</button>
  </div>
</template>
