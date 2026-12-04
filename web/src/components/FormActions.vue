<script setup lang="ts">
defineProps<{ busy: boolean }>()
defineEmits<{ cancel: [] }>()
</script>
<template>
  <footer class="form-actions">
    <button type="button" class="btn" :disabled="busy" @click="$emit('cancel')">取消</button
    ><button class="btn primary" :disabled="busy">{{ busy ? '保存中…' : '保存' }}</button>
  </footer>
</template>
