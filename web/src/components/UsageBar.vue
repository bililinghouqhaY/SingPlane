<script setup lang="ts">
defineProps<{ value: number; tone?: string }>()
</script>
<template>
  <div class="meter" :class="tone">
    <i :style="{ width: Math.max(0, Math.min(100, value)) + '%' }" />
  </div>
</template>
