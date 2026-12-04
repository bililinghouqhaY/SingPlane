<script setup lang="ts">
import { computed, ref } from 'vue'
import { Archive, CheckCircle2, Download, Eye, EyeOff, FileUp, History, LockKeyhole, RotateCcw, ShieldCheck, Trash2, Upload } from 'lucide-vue-next'
import LoadState from '../components/LoadState.vue'
import Modal from '../components/Modal.vue'
import PageHead from '../components/PageHead.vue'
import { api, createBackupSnapshot, errorText, exportBackup, items, notify, useAction, useResource } from '../lib/api'
import { date, size } from '../lib/display'
import { useSecretLifetime } from '../lib/secrets'
import type { BackupInspectResult, BackupRestoreResult, BackupSnapshot, BackupStats } from '../types'

type Scope = BackupSnapshot['scope']
const scopeText = { full: '全量配置', mrs: '仅 MRS 配置' }
const kinds = {
  manual: { text: '手动快照', color: 'violet' },
  auto_pre_restore: { text: '恢复前自动快照', color: 'amber' },
  scheduled: { text: '定时快照', color: 'blue' },
}
const statLabels: Record<keyof BackupStats, string> = {
  users: '用户', nodes: '节点', endpoints: '线路', mrs_overrides: 'MRS 覆写', settings: '设置',
}
const safetyNote = '恢复前系统将自动创建一份「恢复前自动快照」，且不会覆盖您的 Passkey 登录密钥。'
const { data: snapshots, loading, error, load } = useResource(() => items<BackupSnapshot>('backups/snapshots'), [])
const { busy, run } = useAction()
const label = ref('')
const scope = ref<Scope>('full')
const exportPass = ref('')
const showPass = ref(false)
const shortPass = computed(() => exportPass.value !== '' && Array.from(exportPass.value).length < 8)
const picker = ref<HTMLInputElement>()
const dragOver = ref(false)
const fileName = ref('')
const fileData = ref('')
const decryptPass = ref('')
const inspection = ref<BackupInspectResult>()
const inspectError = ref('')
const inspecting = ref(false)
const importScope = ref<Scope>('full')
const confirmed = ref(false)
const pending = ref<{ snapshot: BackupSnapshot; action: 'restore' | 'delete' }>()
const rollbackScope = ref<Scope>('full')
function resetUpload() {
  fileName.value = fileData.value = decryptPass.value = inspectError.value = ''
  inspection.value = undefined
  confirmed.value = false
  if (picker.value) picker.value.value = ''
}
const { guard } = useSecretLifetime(() => {
  resetUpload()
  exportPass.value = ''
  showPass.value = false
})
function saveSnapshot() {
  return run(async () => {
    await createBackupSnapshot(label.value.trim(), scope.value)
    label.value = ''
    await load()
  }, '服务端快照已保存')
}
function download(snapshot?: BackupSnapshot) {
  return run(async () => {
    const current = guard()
    const { blob, filename } = await exportBackup(snapshot
      ? { snapshot_id: snapshot.id }
      : { scope: scope.value, passphrase: exportPass.value || undefined })
    if (!current()) return
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = filename
    document.body.appendChild(link)
    link.click()
    link.remove()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    if (!snapshot) {
      exportPass.value = ''
      showPass.value = false
    }
  })
}
function base64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => resolve(String(reader.result).split(',')[1])
    reader.onerror = () => reject(new Error('无法读取文件，请重新选择'))
    reader.readAsDataURL(file)
  })
}
function inspect(file?: File) {
  return run(async () => {
    if (file) {
      resetUpload()
      fileName.value = file.name
    }
    inspecting.value = true
    inspectError.value = ''
    confirmed.value = false
    const current = guard()
    try {
      if (file) {
        if (!file.size || file.size > 10 * 1024 * 1024) throw new Error('请选择非空且不超过 10 MiB 的备份文件')
        const encoded = await base64(file)
        if (!current()) return
        fileData.value = encoded
      }
      const result = await api<BackupInspectResult>('admin/backups/inspect', 'POST', {
        data_base64: fileData.value, passphrase: decryptPass.value || undefined,
      })
      if (!current()) return
      inspection.value = result
      if (result.valid) importScope.value = result.scope
      else if (!result.needs_passphrase) inspectError.value = '文件未通过校验，请检查备份内容'
    } catch (e) {
      if (current()) inspectError.value = errorText(e)
    } finally {
      inspecting.value = false
    }
  })
}
function pick(file?: File) {
  dragOver.value = false
  if (file && !busy.value) void inspect(file)
}
function restored(result: BackupRestoreResult) {
  notify('恢复完成，已保存恢复前自动快照 #' + result.pre_restore_snapshot.id)
}
function importBackup() {
  if (!inspection.value?.valid || !confirmed.value) return
  return run(async () => {
    const result = await api<BackupRestoreResult>('admin/backups/import', 'POST', {
      data_base64: fileData.value, passphrase: decryptPass.value || undefined, scope: importScope.value, confirm: true,
    })
    resetUpload()
    restored(result)
    await load()
  })
}
function openAction(snapshot: BackupSnapshot, action: 'restore' | 'delete') {
  rollbackScope.value = snapshot.scope
  pending.value = { snapshot, action }
}
function applyAction() {
  const selection = pending.value
  if (!selection) return
  return run(async () => {
    const path = 'admin/backups/snapshots/' + selection.snapshot.id
    if (selection.action === 'delete') {
      await api(path, 'DELETE')
      notify('快照已删除')
    } else {
      const result = await api<BackupRestoreResult>(path + '/restore', 'POST', { confirm: true, scope: rollbackScope.value })
      restored(result)
    }
    pending.value = undefined
    await load()
  })
}
</script>

<template>
  <PageHead title="备份与快照" description="保存当前配置，或从本地备份与历史快照中恢复。" />
  <div class="backup-grid">
    <section class="glass panel backup-panel">
      <header class="backup-heading"><span class="tile violet"><Archive :size="19" /></span><h2>创建快照 &amp; 导出到本地</h2></header>
      <fieldset :disabled="busy" class="backup-fields">
        <label>快照标签（可选）<input v-model="label" placeholder="调整配置前备份" /></label>
        <label>备份范围<select v-model="scope">
          <option value="full">全量配置（节点/线路/用户/MRS/设置）</option><option value="mrs">仅 MRS 配置</option>
        </select></label>
        <button class="btn primary" :disabled="loading" @click="saveSnapshot"><Archive :size="16" />保存服务端快照</button>
        <div class="export-fields">
          <label for="export-pass">导出口令（可选）</label>
          <div class="with-action">
            <input id="export-pass" v-model="exportPass" :type="showPass ? 'text' : 'password'" autocomplete="new-password"
              aria-describedby="export-hint" :aria-invalid="shortPass" />
            <button class="icon" :aria-label="showPass ? '隐藏导出口令' : '显示导出口令'" @click="showPass = !showPass">
              <component :is="showPass ? EyeOff : Eye" />
            </button>
          </div>
          <small id="export-hint" :class="{ 'danger-text': shortPass }">留空则导出 .json.gz，填 ≥8 位口令则使用 AES-256-GCM 加密导出 .enc.json。</small>
          <button class="btn" :disabled="shortPass" @click="download()"><Download :size="16" />导出下载到本地</button>
        </div>
      </fieldset>
    </section>
    <section class="glass panel backup-panel" :class="{ 'awaiting-upload': !fileName }">
      <header class="backup-heading"><span class="tile blue"><FileUp :size="19" /></span><h2>从本地上传备份并恢复</h2></header>
      <input ref="picker" hidden type="file" accept=".gz,.json,.enc.json" aria-label="选择备份文件" :disabled="busy"
        @change="pick(($event.target as HTMLInputElement).files?.[0])" />
      <button type="button" class="drop-zone" :class="{ dragging: dragOver }" :disabled="busy"
        @click="picker?.click()" @dragover.prevent="dragOver = !busy" @dragleave="dragOver = false"
        @drop.prevent="pick($event.dataTransfer?.files[0])">
        <span class="upload-icon"><Upload :size="23" /></span>
        <strong>{{ fileName || '选择或拖入备份文件' }}</strong>
        <small>{{ inspecting ? '正在校验文件…' : fileName ? '点击更换文件' : '.json.gz、.json 或 .enc.json · 最大 10 MiB' }}</small>
      </button>
      <p v-if="inspectError" class="inline-alert" role="alert">{{ inspectError }}</p>
      <form v-if="inspection?.needs_passphrase" class="backup-fields" @submit.prevent="inspect()">
        <label>解密口令<input v-model="decryptPass" type="password" required autocomplete="off" :disabled="busy" /></label>
        <button class="btn" :disabled="busy || !decryptPass"><LockKeyhole :size="15" />解密校验</button>
      </form>
      <div v-if="inspection?.valid" class="verified" role="status">
        <strong><CheckCircle2 :size="17" />备份校验通过</strong>
        <span>{{ scopeText[inspection.scope] }} · {{ date(inspection.created_at, true) }}</span>
        <code :title="inspection.sha256">SHA-256 {{ inspection.sha256.slice(0, 12) }}</code>
        <div class="stats"><span v-for="(text, key) in statLabels" :key="key">{{ text }} {{ inspection.stats[key] }}</span></div>
      </div>
      <ul v-if="inspection?.warnings?.length" class="warnings">
        <li v-for="(warning, i) in inspection.warnings" :key="i">{{ warning }}</li>
      </ul>
      <p class="safety"><ShieldCheck :size="17" />{{ safetyNote }}</p>
      <fieldset v-if="inspection?.valid" class="backup-fields" :disabled="busy">
        <label>恢复范围<select v-model="importScope" @change="confirmed = false">
          <option v-if="inspection.scope === 'full'" value="full">全量配置</option><option value="mrs">仅 MRS 配置</option>
        </select></label>
        <label class="check-row"><input v-model="confirmed" type="checkbox" />我确认覆盖所选范围的现有配置</label>
        <button class="btn primary" :disabled="!confirmed || loading" @click="importBackup"><RotateCcw :size="16" />确认恢复此备份</button>
      </fieldset>
    </section>
  </div>

  <section class="glass panel backup-history">
    <header class="backup-heading"><span class="tile violet"><History :size="19" /></span><h2>服务端历史快照列表</h2>
      <span v-if="!loading && !error" class="count">{{ snapshots.length }}</span></header>
    <LoadState :loading="loading" :error="error" :empty="!snapshots.length" empty-text="暂无服务端快照" @retry="load">
      <ul class="snapshots">
        <li v-for="s in snapshots" :key="s.id">
          <div class="snapshot-info">
            <div class="snapshot-name"><strong>{{ s.label || '快照 #' + s.id }}</strong>
              <span class="pill" :class="kinds[s.kind].color">{{ kinds[s.kind].text }}</span>
              <span class="pill neutral">{{ scopeText[s.scope] }}</span>
            </div>
            <div class="snapshot-meta"><span>{{ date(s.created_at, true) }}</span><span>{{ size(s.size_bytes) }}</span>
              <code :title="s.sha256">SHA-256 {{ s.sha256.slice(0, 12) }}</code></div>
            <div class="stats"><span v-for="(text, key) in statLabels" :key="key">{{ text }} {{ s.stats[key] }}</span></div>
          </div>
          <div class="snapshot-actions">
            <button class="btn mini" :disabled="busy" @click="download(s)"><Download :size="14" />下载到本地</button>
            <button class="btn mini" :disabled="busy" @click="openAction(s, 'restore')"><RotateCcw :size="14" />回滚恢复</button>
            <button class="btn mini danger-text" :disabled="busy" @click="openAction(s, 'delete')"><Trash2 :size="14" />删除</button>
          </div>
        </li>
      </ul>
    </LoadState>
  </section>
  <Modal v-if="pending" :title="pending.action === 'restore' ? '回滚恢复快照' : '删除快照'" :busy="busy" @close="pending = undefined">
    <p class="selected-snapshot">{{ pending.snapshot.label || '快照 #' + pending.snapshot.id }} · {{ date(pending.snapshot.created_at, true) }}</p>
    <template v-if="pending.action === 'restore'">
      <label>覆盖当前配置的范围<select v-model="rollbackScope" :disabled="busy">
        <option v-if="pending.snapshot.scope === 'full'" value="full">全量配置</option><option value="mrs">仅 MRS 配置</option>
      </select></label>
      <p class="safety"><ShieldCheck :size="17" />{{ safetyNote }}</p>
    </template>
    <p v-else>删除后将无法从此服务端快照恢复。</p>
    <div class="form-actions">
      <button class="btn" :disabled="busy" @click="pending = undefined">取消</button>
      <button class="btn" :class="pending.action === 'restore' ? 'primary' : 'danger-text'" :disabled="busy" @click="applyAction">
        {{ pending.action === 'restore' ? '确认回滚恢复' : '确认删除' }}</button>
    </div>
  </Modal>
</template>

<style scoped>
.backup-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; margin-bottom: 16px; }
.backup-panel, .backup-fields, .export-fields, .snapshot-info, .verified { display: grid; min-width: 0; align-content: start; gap: 14px; }
.backup-heading, .snapshot-name, .snapshot-meta, .stats, .snapshot-actions, .verified strong, .safety {
  display: flex; align-items: center; gap: 8px;
}
.backup-heading { gap: 10px; }
.backup-heading .tile { flex: 0 0 34px; }
.backup-fields { border: 0; padding: 0; margin: 0; }
.backup-fields select { min-width: 0; max-width: 100%; text-overflow: ellipsis; }
.backup-fields .btn { justify-self: start; }
.export-fields { border-top: 1px solid var(--line); padding-top: 16px; gap: 6px; }
.export-fields .btn { margin-top: 6px; }
.drop-zone {
  display: grid; justify-items: center; gap: 7px; min-width: 0; width: 100%; padding: 28px 12px;
  border: 1px dashed color-mix(in srgb, var(--accent) 48%, var(--line)); border-radius: 15px;
  background: var(--hover); color: var(--ink); overflow-wrap: anywhere;
}
.drop-zone:hover:not(:disabled), .drop-zone.dragging { background: var(--accent-bg); border-color: var(--accent); }
.awaiting-upload { grid-template-rows: auto 1fr auto; }
.awaiting-upload .drop-zone { align-content: center; }
.upload-icon { padding: 11px; border-radius: 14px; background: var(--card); border: 1px solid var(--line); color: var(--accent); }
.verified { padding: 14px; gap: 5px; border-radius: 13px; background: var(--green-bg); color: var(--green); font-size: 12px; }
.warnings { list-style: disc; padding: 10px 12px 10px 28px; border-radius: 10px; color: var(--amber); background: var(--amber-bg); font-size: 12px; overflow-wrap: anywhere; }
.safety { align-items: flex-start; color: var(--muted); font-size: 12px; line-height: 1.65; }
.safety svg { color: var(--green); margin-top: 2px; }
.selected-snapshot { margin-bottom: 14px; overflow-wrap: anywhere; }
.modal label + .safety { margin-top: 12px; }
.snapshots { margin-top: 12px; }
.snapshots li { display: flex; align-items: center; flex-wrap: wrap; gap: 12px; padding: 16px 0; border-top: 1px solid var(--line); }
.snapshots li:last-child { padding-bottom: 0; }
.snapshot-info { flex: 1 1 310px; gap: 7px; }
.snapshot-name, .snapshot-meta, .stats, .snapshot-actions { flex-wrap: wrap; }
.snapshot-name strong { overflow-wrap: anywhere; }
.snapshot-meta, .snapshot-meta code { font-size: 12px; color: var(--muted); }
.stats { gap: 4px 6px; }
.stats span { font-size: 11px; border: 1px solid var(--line); border-radius: 6px; padding: 1px 6px; white-space: nowrap; }
@media (max-width: 940px) and (min-width: 821px), (max-width: 680px) {
  .backup-grid { grid-template-columns: minmax(0, 1fr); }
}
</style>
