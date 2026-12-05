<script setup lang="ts">
import { computed, ref, onMounted, onBeforeUnmount } from 'vue'
import {
  Activity,
  LayoutDashboard,
  UsersRound,
  Server,
  Workflow,
  FileCode2,
  Layers,
  Archive,
  SlidersHorizontal,
  LogOut,
  Sun,
  Moon,
  Monitor,
  ChevronRight,
  CheckCircle2,
  CircleAlert,
  Menu,
  X,
  PanelLeft,
  ShieldAlert,
  ShieldCheck,
  UserRound,
} from 'lucide-vue-next'
import Brand from './components/Brand.vue'
import PasskeyLogin from './views/PasskeyLogin.vue'
import DashboardView from './views/DashboardView.vue'
import StatusView from './views/StatusView.vue'
import UsersView from './views/UsersView.vue'
import NodesView from './views/NodesView.vue'
import EndpointsView from './views/EndpointsView.vue'
import SubConfigView from './views/SubConfigView.vue'
import MrsView from './views/MrsView.vue'
import SubAuditView from './views/SubAuditView.vue'
import SecurityView from './views/SecurityView.vue'
import BackupsView from './views/BackupsView.vue'
import SettingsView from './views/SettingsView.vue'
import MemberLogin from './views/MemberLogin.vue'
import MemberPortal from './views/MemberPortal.vue'
import LoadState from './components/LoadState.vue'
import { api, errorText, notice, notify } from './lib/api'
import type { AuthStatus, MemberStatus } from './types'
const adminMode = /^\/admin(?:\/|$)/.test(window.location.pathname)
document.title = adminMode ? 'SingPlane · 管理控制台' : 'SingPlane · 成员入口'
const member = ref<MemberStatus>()
const links = [
  { id: 'dashboard', label: '仪表盘', icon: LayoutDashboard, view: DashboardView },
  { id: 'status', label: '服务状态', icon: Activity, view: StatusView },
  { id: 'users', label: '用户管理', icon: UsersRound, view: UsersView },
  { id: 'nodes', label: '物理节点', icon: Server, view: NodesView },
  { id: 'endpoints', label: '线路与中转', icon: Workflow, view: EndpointsView },
  { id: 'sub', label: '标准订阅', icon: FileCode2, view: SubConfigView },
  { id: 'mrs', label: 'MRS 配置', icon: Layers, view: MrsView },
  { id: 'audit', label: '订阅审计', icon: ShieldAlert, view: SubAuditView },
  { id: 'security', label: '安全中心', icon: ShieldCheck, view: SecurityView },
  { id: 'backups', label: '备份与快照', icon: Archive, view: BackupsView },
  { id: 'settings', label: '系统设置', icon: SlidersHorizontal, view: SettingsView },
]
const hash = ref(location.hash.slice(1)),
  current = computed(() => links.find((x) => x.id === hash.value) || links[0])
const session = ref<AuthStatus>(),
  checking = ref(true),
  statusError = ref(''),
  drawer = ref(false),
  signingOut = ref(false)
const media = matchMedia('(prefers-color-scheme: dark)')
const theme = ref(localStorage.getItem('singplane-theme') || 'system')
const themeOptions = [
  { id: 'system', label: '跟随系统', icon: Monitor },
  { id: 'light', label: '浅色', icon: Sun },
  { id: 'dark', label: '深色', icon: Moon },
]
const selectedTheme = computed(
  () => themeOptions.find((t) => t.id === theme.value) || themeOptions[0],
)
function applyTheme() {
  document.documentElement.dataset.theme =
    theme.value === 'system' ? (media.matches ? 'dark' : 'light') : theme.value
}
function cycleTheme() {
  theme.value = themeOptions[(themeOptions.indexOf(selectedTheme.value) + 1) % 3].id
  localStorage.setItem('singplane-theme', theme.value)
  applyTheme()
}
applyTheme()
function changeHash() {
  hash.value = location.hash.slice(1)
  drawer.value = false
  window.scrollTo(0, 0)
}
let statusRequest = 0
async function check(recovery = false) {
  const request = ++statusRequest
  checking.value = true
  statusError.value = ''
  try {
    if (!adminMode) {
      const status = await api<MemberStatus>('user-auth/status')
      if (request !== statusRequest) return
      if (
        typeof status.authenticated !== 'boolean' ||
        (status.authenticated && typeof status.must_enroll_passkey !== 'boolean')
      )
        throw new Error('成员会话状态无效，请重新加载')
      member.value = status
      return
    }
    const status = await api<AuthStatus>('auth/status')
    if (request !== statusRequest) return
    session.value = status
    if (recovery && session.value.authenticated) {
      location.hash = 'settings'
      notify('已通过恢复令牌登录，可在此绑定通行密钥')
    }
  } catch (e) {
    if (request === statusRequest) {
      session.value = undefined
      statusError.value = '无法确认会话：' + errorText(e)
    }
  } finally {
    if (request === statusRequest) checking.value = false
  }
}
const sessionKey = 'singplane-session-' + (adminMode ? 'admin' : 'member')
function signalSession(change: 'login' | 'logout') {
  localStorage.setItem(sessionKey, change + ':' + crypto.randomUUID())
}
function loggedIn(recovery = false) {
  signalSession('login')
  void check(recovery)
}
function otherSessionChanged(event: StorageEvent) {
  if (event.key !== sessionKey && event.key !== null) return
  window.dispatchEvent(new Event('singplane-session-ended'))
  if (event.newValue?.startsWith('login:')) void check()
}
async function logout() {
  signingOut.value = true
  notice.value = null
  window.dispatchEvent(new Event('singplane-clear-secrets'))
  try {
    await api(adminMode ? 'auth/logout' : 'user-auth/logout', 'POST')
    window.dispatchEvent(new Event('singplane-session-ended'))
    signalSession('logout')
  } catch (e) {
    notify(errorText(e), true)
  } finally {
    signingOut.value = false
  }
}
function endSession() {
  ++statusRequest
  checking.value = false
  statusError.value = ''
  notice.value = null
  if (!adminMode) {
    member.value = { authenticated: false }
    return
  }
  session.value = { initialized: true, authenticated: false, admin: null }
  drawer.value = false
  location.hash = ''
}
function keydown(e: KeyboardEvent) {
  if (e.key === 'Escape') drawer.value = false
}
function requireEnrollment() {
  member.value = { authenticated: true, must_enroll_passkey: true }
}
function revalidateAdmin() {
  if (adminMode && !document.hidden && session.value?.authenticated && !checking.value && !signingOut.value)
    void check()
}
function restored(event: PageTransitionEvent) {
  if (event.persisted) revalidateAdmin()
}
onMounted(() => {
  check()
  window.addEventListener('hashchange', changeHash)
  media.addEventListener('change', applyTheme)
  window.addEventListener('singplane-session-ended', endSession)
  window.addEventListener('storage', otherSessionChanged)
  window.addEventListener('singplane-enrollment-required', requireEnrollment)
  window.addEventListener('keydown', keydown)
  document.addEventListener('visibilitychange', revalidateAdmin)
  window.addEventListener('pageshow', restored)
})
onBeforeUnmount(() => {
  window.removeEventListener('hashchange', changeHash)
  media.removeEventListener('change', applyTheme)
  window.removeEventListener('singplane-session-ended', endSession)
  window.removeEventListener('storage', otherSessionChanged)
  window.removeEventListener('singplane-enrollment-required', requireEnrollment)
  window.removeEventListener('keydown', keydown)
  document.removeEventListener('visibilitychange', revalidateAdmin)
  window.removeEventListener('pageshow', restored)
})
</script>
<template>
  <div v-if="adminMode && session?.authenticated && !signingOut" class="shell">
    <button v-if="drawer" class="scrim" aria-label="关闭导航" @click="drawer = false"></button>
    <aside class="sidebar glass" :class="{ opened: drawer }">
      <div class="sidebar-brand">
        <Brand /><button class="icon only-mobile" aria-label="关闭导航" @click="drawer = false">
          <X :size="18" />
        </button>
      </div>
      <div class="sidebar-sub">网络控制台</div>
      <nav aria-label="主导航">
        <a
          v-for="item in links"
          :key="item.id"
          :href="'#' + item.id"
          :aria-current="current.id === item.id ? 'page' : undefined"
          @click="drawer = false"
          ><component :is="item.icon" :size="19" />{{ item.label }}<i
        /></a>
      </nav>
      <div class="sidebar-user">
        <span class="avatar"><UserRound :size="19" /></span>
        <div>
          <strong>{{ session.admin?.display_name || session.admin?.username || '管理员' }}</strong
          ><small>控制台管理员</small>
        </div>
        <button
          class="icon"
          title="退出登录"
          aria-label="退出登录"
          :disabled="signingOut"
          @click="logout"
        >
          <LogOut :size="17" />
        </button>
      </div>
    </aside>
    <main class="main">
      <div class="workspace-bar">
        <div>
          <button class="icon only-mobile" aria-label="打开导航" @click="drawer = true">
            <Menu :size="20" /></button
          ><PanelLeft class="desktop-icon" :size="15" />工作空间<ChevronRight :size="13" /><b>{{
            current.label
          }}</b>
        </div>
        <button
          class="theme-button"
          :title="'当前主题：' + selectedTheme.label + '，点击切换'"
          @click="cycleTheme"
        >
          <component :is="selectedTheme.icon" :size="16" /><span>{{ selectedTheme.label }}</span>
        </button>
      </div>
      <component :is="current.view" :key="current.id + '-' + session.admin?.id" />
    </main>
  </div>
  <div
    v-else
    :class="
      !adminMode && member?.authenticated && !member.must_enroll_passkey
        ? 'member-workspace'
        : 'auth-page'
    "
  >
    <header class="auth-bar">
      <Brand />
      <div class="member-controls">
        <button
          class="theme-button"
          :title="'当前主题：' + selectedTheme.label + '，点击切换'"
          @click="cycleTheme"
        >
          <component :is="selectedTheme.icon" :size="16" />{{ selectedTheme.label }}
        </button>
        <button
          v-if="!adminMode && member?.authenticated"
          class="btn"
          :disabled="signingOut"
          @click="logout"
        >
          <LogOut :size="15" />退出登录
        </button>
      </div>
    </header>
    <PasskeyLogin
      v-if="adminMode"
      :checking="checking"
      :initialized="session?.initialized"
      :status-error="statusError"
      @logged-in="loggedIn"
      @retry="check()"
    />
    <LoadState
      v-else-if="checking || signingOut || statusError"
      :loading="checking || signingOut"
      :error="statusError"
      @retry="check()"
    />
    <MemberLogin
      v-else-if="!member?.authenticated || member.must_enroll_passkey"
      :key="member?.authenticated ? 'enroll' : 'login'"
      :enroll="!!member?.authenticated"
      @authenticated="loggedIn()"
    />
    <MemberPortal v-else :uid="member.user?.uid ?? ''" />
    <footer v-if="adminMode" class="auth-footer">
      <ShieldCheck :size="15" /> SingPlane 管理员入口 · <a href="/">成员入口</a>
    </footer>
  </div>
  <Teleport to="body"
    ><div
      v-if="notice"
      class="toast"
      :class="{ danger: notice.error }"
      role="status"
      @click="notice = null"
    >
      <component :is="notice.error ? CircleAlert : CheckCircle2" :size="18" />{{ notice.message }}
    </div></Teleport
  >
</template>
