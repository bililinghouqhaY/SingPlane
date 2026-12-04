<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref } from 'vue'
import {
  Plus,
  Search,
  Pencil,
  RotateCw,
  KeyRound,
  Copy,
  Trash2,
  UserRound,
  UsersRound,
  SlidersHorizontal,
} from 'lucide-vue-next'
import { api, ApiError, items, useResource, useAction, copyText } from '../lib/api'
import { size, GiB, percent, tiers, statuses, date, dateInput, timestamp } from '../lib/display'
import type { User, UserStatus, Tier, Settings } from '../types'
import PageHead from '../components/PageHead.vue'
import Modal from '../components/Modal.vue'
import LoadState from '../components/LoadState.vue'
import UsageBar from '../components/UsageBar.vue'
import FormActions from '../components/FormActions.vue'
import SubscriptionLink from '../components/SubscriptionLink.vue'
import { useSecretLifetime } from '../lib/secrets'
const loginUrl = ref(window.location.origin + '/')
function portalUrl(domain: string) {
  if (domain && /^[a-z0-9.-]+(?::[0-9]+)?$/i.test(domain)) {
    try { return new URL('https://' + domain).origin + '/' } catch { /* Use this portal's origin. */ }
  }
  return window.location.origin + '/'
}
const { data, loading, error, load } = useResource(async () => {
  const [users, settings] = await Promise.all([
    items<User>('users'),
    api<Settings>('admin/settings?fields=panel_domain'),
  ])
  loginUrl.value = portalUrl(settings.panel_domain?.trim())
  return users.map(({ id, uid, username, tier, traffic_limit_bytes, upload_bytes, download_bytes,
    reset_day, expire_at, status, remark }) => ({
    id, uid, username, tier, traffic_limit_bytes, upload_bytes, download_bytes, reset_day, expire_at, status, remark,
  }))
}, [])
const { run, busy } = useAction()
const query = ref(''),
  filter = ref(''),
  editing = ref<User | null>(),
  open = ref(false)
const visible = computed(() =>
  data.value.filter(
    (u) =>
      (!filter.value || u.tier === filter.value) &&
      (u.username + ' ' + u.uid).toLowerCase().includes(query.value.trim().toLowerCase()),
  ),
)
const blank = () => ({
  username: '',
  tier: 'normal' as Tier,
  quota: 0,
  reset_day: 1,
  expiry: '',
  status: 'active' as UserStatus,
  remark: '',
})
const form = ref(blank())
const calibrationOnly = ref(false)
const uploadBytes = ref(0)
const downloadBytes = ref(0)
const preferredUpload = ref(0)
const uploadEdited = ref(false)
const downloadEdited = ref(false)
const unlimitedMax = ref(1000)
const usedGB = computed(() => (uploadBytes.value + downloadBytes.value) / GiB)
const percentage = computed(() => form.value.quota > 0 ? 100 * usedGB.value / form.value.quota : 0)
const sliderMax = computed(() => form.value.quota || unlimitedMax.value)
function setUsage(gb: number, resize = false) {
  if (!Number.isFinite(gb) || gb < 0) return
  const total = Math.round(gb * GiB)
  uploadBytes.value = Math.min(preferredUpload.value, total)
  downloadBytes.value = total - uploadBytes.value
  uploadEdited.value = downloadEdited.value = true
  if (resize) unlimitedMax.value = Math.max(1000, usedGB.value * 2)
}
function setDirection(direction: 'upload' | 'download', gb: number) {
  if (!Number.isFinite(gb) || gb < 0) return
  const bytes = Math.round(gb * GiB)
  if (direction === 'upload') {
    uploadBytes.value = preferredUpload.value = bytes
    uploadEdited.value = true
  } else {
    downloadBytes.value = bytes
    downloadEdited.value = true
  }
  unlimitedMax.value = Math.max(1000, usedGB.value * 2)
}
function edit(u: User | null = null, calibration = false) {
  editing.value = u
  calibrationOnly.value = calibration
  uploadBytes.value = preferredUpload.value = u?.upload_bytes ?? 0
  downloadBytes.value = u?.download_bytes ?? 0
  uploadEdited.value = downloadEdited.value = false
  unlimitedMax.value = Math.max(1000, 2 * usedGB.value)
  form.value = u
    ? {
        username: u.username,
        tier: u.tier,
        quota: u.traffic_limit_bytes / GiB,
        reset_day: u.reset_day,
        expiry: dateInput(u.expire_at),
        status: u.status,
        remark: u.remark,
      }
    : blank()
  open.value = true
}
function save() {
  if (calibrationOnly.value && !uploadEdited.value && !downloadEdited.value) {
    open.value = false
    return
  }
  run(async () => {
    const f = form.value,
      u = editing.value
    const settings = calibrationOnly.value ? {} : {
      tier: f.tier,
      traffic_limit_bytes: Math.round(f.quota * GiB),
      reset_day: f.reset_day,
      expire_at: u && dateInput(u.expire_at) === f.expiry ? u.expire_at : timestamp(f.expiry),
      ...(u?.status !== f.status && { status: f.status }),
      remark: f.remark,
    }
    const body = {
      ...settings,
      ...(uploadEdited.value && { upload_bytes: uploadBytes.value }),
      ...(downloadEdited.value && { download_bytes: downloadBytes.value }),
    }
    const changed = u ? Object.fromEntries(Object.entries(body).filter(([key, value]) =>
      u[key as keyof User] !== value)) : body
    if (u && Object.keys(changed).length) {
      const live = (await items<User>('users')).find(item => item.uid === u.uid && item.id === u.id)
      if (!live || Object.keys(changed).some(key => live[key as keyof User] !== u[key as keyof User]))
        throw new Error('用户资料已更新，请重新加载后再编辑')
    }
    if (u && !Object.keys(changed).length) {
      open.value = false
      return
    }
    await api(
      u ? 'admin/users/' + u.id : 'admin/users',
      u ? 'PUT' : 'POST',
      u ? changed : { ...body, username: f.username.trim() },
    )
    open.value = false
    await load()
  }, '用户已保存')
}
function runUserAction(user: User, perform: () => Promise<void>, success?: string) {
  return run(async () => {
    if (!user.uid) throw new Error('用户身份不可用，请刷新列表')
    try {
      await perform()
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 409)) throw e
      await load()
      throw new Error(error.value ? '用户列表已变化，刷新失败，请重试' : '用户列表已变化，已自动刷新')
    }
  }, success)
}
const menuUser = ref<User | null>(null)
const menu = ref<HTMLElement>()
const menuPosition = ref({ left: 0, top: 0 })
let trigger: HTMLButtonElement | null = null
function closeMenu() {
  menuUser.value = null
  trigger = null
  document.removeEventListener('click', outsideMenu, true)
  document.removeEventListener('keydown', escapeMenu)
  window.removeEventListener('scroll', closeMenu, true)
  window.removeEventListener('resize', closeMenu)
}
function outsideMenu(event: MouseEvent) {
  if (event.target instanceof Node && !menu.value?.contains(event.target) && !trigger?.contains(event.target)) closeMenu()
}
function escapeMenu(event: KeyboardEvent) {
  if (event.key === 'Escape') {
    trigger?.focus({ preventScroll: true })
    closeMenu()
  }
}
async function toggleMenu(user: User, event: MouseEvent) {
  const button = event.currentTarget as HTMLButtonElement
  const alreadyOpen = button === trigger
  closeMenu()
  if (alreadyOpen) return
  trigger = button
  menuUser.value = user
  document.addEventListener('click', outsideMenu, true)
  document.addEventListener('keydown', escapeMenu)
  window.addEventListener('scroll', closeMenu, true)
  window.addEventListener('resize', closeMenu)
  await nextTick()
  if (!menu.value || trigger !== button) return
  const anchor = button.getBoundingClientRect()
  const { width, height } = menu.value.getBoundingClientRect()
  const gap = 6
  const bottom = document.documentElement.clientHeight - gap
  const below = anchor.bottom + gap
  menuPosition.value = {
    left: Math.max(gap, Math.min(anchor.right - width, document.documentElement.clientWidth - width - gap)),
    top: Math.max(gap, below + height <= bottom ? below : anchor.top - height - gap),
  }
  menu.value.querySelector('button')?.focus({ preventScroll: true })
}
onBeforeUnmount(closeMenu)
function action(u: User, op: 'delete' | 'rotate-token' | 'reset-traffic') {
  trigger?.focus({ preventScroll: true })
  closeMenu()
  const title = {
    delete: '删除用户及其订阅',
    'rotate-token': '轮换标准订阅链接（旧标准链接将失效，MRS 链接保持不变）',
    'reset-traffic': '清零本期流量',
  }[op]
  if (!window.confirm('为「' + u.username + '」' + title + '？')) return
  return runUserAction(u, async () => {
    await api(
      'admin/users/' + u.id + (op === 'delete' ? '' : '/' + op) +
        (op === 'rotate-token' ? '' : '?expected_uid=' + encodeURIComponent(u.uid)),
      op === 'delete' ? 'DELETE' : 'POST',
      op === 'rotate-token' ? { scope: 'sub', expected_uid: u.uid } : undefined,
    )
    await load()
  }, '操作已完成')
}
const issued = ref<{ username: string; init_password: string } | null>(null)
const { guard } = useSecretLifetime(() => { issued.value = null })
function issuePassword(u: User) {
  return runUserAction(u, async () => {
    const current = guard()
    const result = await api<{ username: string; init_password: string }>(
      'admin/users/' + u.id + '/init-password', 'POST', { expected_uid: u.uid },
    )
    if (current() && result.username === u.username) issued.value = result
  })
}
function copyIssued(value: string) {
  run(() => copyText(value), '已复制到剪贴板')
}
</script>
<template>
  <PageHead title="用户管理" description="管理订阅权限、流量配额与用户生命周期。"
    ><button class="btn primary" @click="edit()"><Plus :size="17" />创建用户</button></PageHead
  >
  <section class="glass panel">
    <header class="card-head wrap">
      <div class="card-title">
        <UsersRound :size="19" />
        <h2>订阅用户</h2>
        <span class="count">{{ data.length }}</span>
      </div>
      <div class="filters">
        <label class="search"
          ><Search :size="16" /><input
            v-model="query"
            aria-label="搜索用户"
            placeholder="搜索用户名或 UID" /></label
        ><select v-model="filter" aria-label="筛选用户等级">
          <option value="">全部等级</option>
          <option v-for="(label, k) in tiers" :value="k" :key="k">{{ label }}</option>
        </select>
      </div>
    </header>
    <LoadState
      :loading="loading"
      :error="error"
      :empty="!visible.length"
      :empty-text="data.length ? '没有匹配的用户' : '暂无订阅用户'"
      @retry="load"
      ><div class="table-scroll">
        <table>
          <thead>
            <tr>
              <th>用户</th>
              <th>等级 / 状态</th>
              <th>流量使用</th>
              <th>重置与到期</th>
              <th>标准订阅链接</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="u in visible" :key="u.uid">
              <td>
                <div class="identity">
                  <span class="avatar"><UserRound :size="17" /></span>
                  <div>
                    <b>{{ u.username }}</b
                    ><small>{{ u.uid }}</small>
                  </div>
                </div>
              </td>
              <td>
                <div class="badges">
                  <span class="pill" :class="u.tier">{{ tiers[u.tier] }}</span
                  ><span class="pill" :class="u.status === 'active' ? 'mint' : 'red'">{{
                    statuses[u.status]
                  }}</span>
                </div>
              </td>
              <td class="usage">
                <b>{{ size(u.upload_bytes + u.download_bytes) }}</b>
                <small class="inline"
                  >/ {{ u.traffic_limit_bytes ? size(u.traffic_limit_bytes) : '不限量' }}</small
                ><UsageBar
                  :value="percent(u.upload_bytes + u.download_bytes, u.traffic_limit_bytes)"
                />
              </td>
              <td>
                每月 {{ u.reset_day }} 日<small>{{
                  u.expire_at ? date(u.expire_at) + ' 到期' : '长期有效'
                }}</small>
              </td>
              <td><SubscriptionLink v-if="u.status === 'active'" :label="u.username + ' 的标准订阅链接'" :user-id="u.id" :uid="u.uid" kind="standard" /><span v-else>不可用</span></td>
              <td>
                <div class="actions">
                  <button class="btn mini" :disabled="busy" @click="edit(u, true)">
                    <SlidersHorizontal :size="15" />校准流量
                  </button>
                  <button class="btn mini" :disabled="busy" @click="issuePassword(u)">
                    <KeyRound :size="15" />生成初始密码
                  </button>
                  <button class="icon" title="编辑用户" aria-label="编辑用户" @click="edit(u)">
                    <Pencil /></button>
                  <button class="icon" aria-label="更多用户操作" :disabled="busy"
                    :aria-expanded="menuUser?.uid === u.uid" :aria-controls="menuUser?.uid === u.uid ? 'user-row-menu' : undefined"
                    @click.stop="toggleMenu(u, $event)">•••</button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div></LoadState
    >
  </section>
  <Teleport to="body">
    <div v-if="menuUser" id="user-row-menu" ref="menu" class="row-menu" role="group"
      :aria-label="menuUser.username + ' 的操作'" :style="{ left: menuPosition.left + 'px', top: menuPosition.top + 'px' }">
      <button :disabled="busy" @click="action(menuUser, 'rotate-token')"><KeyRound />轮换标准订阅链接</button>
      <button :disabled="busy" @click="action(menuUser, 'reset-traffic')"><RotateCw />重置流量</button>
      <button class="danger-text" :disabled="busy" @click="action(menuUser, 'delete')"><Trash2 />删除用户</button>
    </div>
  </Teleport>
  <Modal v-if="issued" title="一次性初始密码" @close="issued = null">
    <div class="issued-password">
      <p>用户名 <strong>{{ issued.username }}</strong></p>
      <label>初始密码<input class="mono" :value="issued.init_password" readonly /></label>
      <button class="btn" @click="copyIssued(issued.init_password)"><Copy :size="15" />复制初始密码</button>
      <p>登录地址：{{ loginUrl }}</p>
      <button class="btn" @click="copyIssued(loginUrl)"><Copy :size="15" />复制登录地址</button>
      <p class="help-box">此初始密码仅显示一次、24 小时内有效，用户首次登录绑定 Passkey/FIDO2 后自动销毁</p>
    </div>
  </Modal>
  <Modal v-if="open" :title="calibrationOnly ? '校准流量 · ' + editing?.username : editing ? '编辑用户' : '创建用户'" :busy="busy" @close="open = false"
    ><form @submit.prevent="save">
      <div v-if="!calibrationOnly" class="form-grid">
        <label>用户名<input v-model="form.username" required :disabled="!!editing" /></label
        ><label
          >订阅等级<select v-model="form.tier">
            <option v-for="(s, k) in tiers" :key="k" :value="k">{{ s }}</option>
          </select></label
        ><label
          >套餐总额度（GB，0 表示不限）<input
            v-model.number="form.quota"
            type="number"
            min="0"
            step="any"
            required /></label
        ><label
          >每月重置日<input
            v-model.number="form.reset_day"
            type="number"
            min="1"
            max="31"
            required /></label
        ><label>到期日期<input v-model="form.expiry" type="date" /></label
        ><label
          >账户状态<select v-model="form.status">
            <option
              v-for="k in ['active', 'disabled', 'exceeded', 'expired'] as const"
              :key="k"
              :value="k"
            >
              {{ statuses[k] }}
            </option>
          </select></label
        ><label class="full">备注<textarea v-model="form.remark" rows="2" /></label>
      </div>
      <section v-if="editing" class="traffic-calibration" aria-label="流量校准">
        <header class="calibration-head">
          <h3>本期已用流量</h3><strong>{{ usedGB.toFixed(2) }} GB</strong>
        </header>
        <div class="calibration-summary">
          <span>套餐总额度 {{ form.quota > 0 ? form.quota + ' GB' : '不限量' }}</span>
          <template v-if="form.quota > 0">
            <span>已用 {{ percentage.toFixed(2) }}%</span>
            <span>剩余 {{ Math.max(0, form.quota - usedGB).toFixed(2) }} GB</span>
          </template>
        </div>
        <input
          type="range" class="traffic-slider" aria-label="调整已用总流量"
          min="0" :max="sliderMax" :step="sliderMax < 0.1 ? sliderMax / 100 : 0.1"
          :value="Math.min(sliderMax, usedGB)" :aria-valuetext="usedGB.toFixed(2) + ' GB'"
          :style="{ '--filled': Math.min(100, 100 * usedGB / sliderMax) + '%' }"
          @input="setUsage(($event.target as HTMLInputElement).valueAsNumber)"
          @change="unlimitedMax = Math.max(1000, usedGB * 2)"
        />
        <div class="calibration-presets">
          <button
            v-for="p in (form.quota > 0 ? [0, 25, 50, 80] : [0])"
            :key="p" type="button" class="btn mini"
            :aria-pressed="Math.round(usedGB * GiB) === Math.round(form.quota * GiB * p / 100)"
            @click="setUsage(form.quota * p / 100, true)"
          >{{ p }}%{{ p === 0 ? '（清零）' : '' }}</button>
        </div>
        <div class="form-grid">
          <label>已用总流量（GB）<input type="number" min="0" step="0.01" required
            :value="Number(usedGB.toFixed(2))"
            @input="setUsage(($event.target as HTMLInputElement).valueAsNumber, true)" /></label>
          <label v-if="form.quota > 0">配额占比（%）<input type="number" min="0" max="100" step="0.01" required
            :value="Math.min(100, Number(percentage.toFixed(2)))"
            @input="setUsage(form.quota * Math.min(100, ($event.target as HTMLInputElement).valueAsNumber) / 100, true)" /></label>
          <label>已用上传（GB）<input type="number" min="0" step="0.01" required
            :value="Number((uploadBytes / GiB).toFixed(2))"
            @input="setDirection('upload', ($event.target as HTMLInputElement).valueAsNumber)" /></label>
          <label>已用下载（GB）<input type="number" min="0" step="0.01" required
            :value="Number((downloadBytes / GiB).toFixed(2))"
            @input="setDirection('download', ($event.target as HTMLInputElement).valueAsNumber)" /></label>
        </div>
        <small>调整总量时优先保留上传，其余计入下载。1 GB = 1,024³ 字节。</small>
      </section>
      <FormActions :busy="busy" @cancel="open = false" /></form
  ></Modal>
</template>
