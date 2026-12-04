<script setup lang="ts">
import { LoaderCircle, CircleAlert, Inbox } from 'lucide-vue-next'
defineProps<{ loading?: boolean; error?: string; empty?: boolean; emptyText?: string }>()
defineEmits<{ retry: [] }>()
</script>
<template>
  <div v-if="error" class="state" role="alert">
    <CircleAlert /><span>{{ error }}</span
    ><button class="btn" @click="$emit('retry')">重新加载</button>
  </div>
  <div v-else-if="loading" class="state" role="status"><LoaderCircle class="spin" />正在加载</div>
  <div v-else-if="empty" class="state">
    <Inbox /><span>{{ emptyText || '暂无记录' }}</span>
  </div>
  <slot v-else />
</template>
