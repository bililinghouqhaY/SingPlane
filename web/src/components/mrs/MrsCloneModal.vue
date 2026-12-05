<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { Copy } from 'lucide-vue-next'
import Modal from '../Modal.vue'
import { errorText } from '../../lib/api'
import { copyOverrides, copySections, copySource, fetchMrsDraft, type SectionId } from '../../lib/mrsDraft'
import { useSecretLifetime } from '../../lib/secrets'
import type { UserMRSOverride, UserMRSSummary } from '../../types'

const props = defineProps<{ variant?: 'mrs' | 'sub'; users: UserMRSSummary[]; target: UserMRSOverride; username: string; targetUid: string }>()
const emit = defineEmits<{ close: []; apply: [value: UserMRSOverride] }>()
const sources = computed(() => props.users.filter(item => item.uid && item.uid !== props.targetUid))
const sourceUid = ref('')
const source = computed(() => sources.value.find(item => item.uid === sourceUid.value))
const override = ref<UserMRSOverride>()
const loading = ref(false)
const error = ref('')
const selected = ref<SectionId[]>(copySections.map(section => section.id))
const replace = ref(false)
const retry = ref(0)
const { guard } = useSecretLifetime(() => { override.value = undefined; emit('close') })
watch([source, retry], async ([item], _, onCleanup) => {
  let active = true
  onCleanup(() => { active = false })
  const current = guard()
  override.value = undefined
  error.value = ''
  loading.value = !!item
  if (!item) return
  try {
    const draft = await fetchMrsDraft(item.user_id, item.uid, props.variant ?? 'mrs')
    if (active && current()) override.value = copySource(draft)
  } catch (e) {
    if (active && current()) error.value = errorText(e)
  } finally {
    if (active && current()) loading.value = false
  }
}, { flush: 'sync' })
function apply() {
  if (source.value && override.value && selected.value.length)
    emit('apply', copyOverrides(props.target, override.value, selected.value, replace.value))
}
</script>

<template>
  <Modal title="从其他用户复制配置" @close="emit('close')">
    <form class="clone-form" @submit.prevent="apply">
      <label>来源用户<select v-model="sourceUid" required>
        <option disabled value="">选择用户</option>
        <option v-for="item in sources" :key="item.uid" :value="item.uid">{{ item.username }} · {{ item.mode === 'custom' ? '独立' : '继承' }}</option>
      </select></label>
      <p v-if="loading" role="status" class="fine">正在读取来源配置…</p>
      <p v-if="error" role="alert" class="danger-text">{{ error }} <button type="button" class="btn mini" @click="retry++">重试</button></p>
      <fieldset class="sections"><legend>复制区块</legend>
        <label v-for="section in copySections" :key="section.id" class="check-row">
          <input v-model="selected" type="checkbox" :value="section.id" />{{ section.label }}
          <span class="count">{{ override ? section.keys.reduce((n, key) => n + (override![key]?.length ?? 0), 0) : '—' }}</span>
        </label>
      </fieldset>
      <fieldset><legend>复制方式</legend>
        <label class="check-row"><input v-model="replace" type="radio" name="merge" :value="false" />追加合并（跳过完全重复项）</label>
        <label class="check-row"><input v-model="replace" type="radio" name="merge" :value="true" />替换勾选区块</label>
      </fieldset>
      <p class="fine">复制到 {{ username }} 的当前草稿，保存后生效。{{ replace ? '勾选的空区块也会清空目标内容。' : '' }}</p>
      <div class="form-actions"><button type="button" class="btn" @click="emit('close')">取消</button>
        <button class="btn primary" :disabled="!override || !selected.length"><Copy :size="15" />确认复制</button></div>
    </form>
  </Modal>
</template>

<style scoped>
.clone-form { display: grid; gap: 15px; }
fieldset { border: none; min-width: 0; padding: 0; margin: 0; }
legend { margin-bottom: 6px; font-weight: 650; font-size: 13px; }
.sections { padding: 0 12px 6px; background: var(--field); border: 1px solid var(--line); border-radius: 14px; }
.sections legend { padding: 0 5px; margin: 0; }
.clone-form .check-row { min-height: 34px; cursor: pointer; }
.sections label + label { border-top: 1px solid var(--line); }
.count { margin-left: auto; color: var(--muted); font-variant-numeric: tabular-nums; }
input[type='radio'] { appearance: auto; width: auto; box-shadow: none; accent-color: var(--accent); }
</style>
