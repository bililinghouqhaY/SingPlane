<script setup lang="ts">
import { ref, onMounted, onBeforeUnmount } from 'vue'
import { X } from 'lucide-vue-next'
import { notice } from '../lib/api'
defineProps<{ title: string; wide?: boolean; busy?: boolean }>()
const emit = defineEmits<{ close: [] }>()
const dialog = ref<HTMLDialogElement>()
onMounted(() => {
  notice.value = null
  dialog.value?.showModal()
})
onBeforeUnmount(() => dialog.value?.close())
</script>
<template>
  <Teleport to="body"
    ><dialog
      ref="dialog"
      class="modal"
      :class="{ wide }"
      aria-labelledby="modal-title"
      @cancel.prevent="!busy && emit('close')"
      @click="$event.target === dialog && !busy && emit('close')"
    >
      <section class="modal-inner">
        <header>
          <h2 id="modal-title">{{ title }}</h2>
          <button
            type="button"
            class="icon"
            aria-label="关闭"
            :disabled="busy"
            @click="emit('close')"
          >
            <X :size="18" />
          </button>
        </header>
        <slot />
        <div v-if="notice" class="modal-notice" :class="{ failed: notice.error }" role="status">
          {{ notice.message }}
        </div>
      </section>
    </dialog></Teleport
  >
</template>
