<script setup lang="ts">
import { ChevronRight } from 'lucide-vue-next'
defineProps<{ rank: number; name: string; value: string; clickable?: boolean; flag?: string }>()
</script>
<template>
  <component :is="clickable ? 'button' : 'div'" class="analytics-rank" :type="clickable ? 'button' : undefined">
    <span class="rank-number">{{ String(rank).padStart(2, '0') }}</span>
    <span class="rank-content">
      <span class="rank-title"><b><span v-if="flag" class="region-flag">{{ flag }} </span>{{ name }}</b><strong>{{ value }}</strong></span>
      <slot />
    </span>
    <ChevronRight v-if="clickable" :size="14" class="rank-chevron" />
  </component>
</template>
