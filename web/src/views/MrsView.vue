<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, reactive, ref, watch } from 'vue'
import { Archive, Copy, Eye, FileUp, RotateCw, Save } from 'lucide-vue-next'
import LoadState from '../components/LoadState.vue'
import Modal from '../components/Modal.vue'
import SubscriptionLink from '../components/SubscriptionLink.vue'
import MrsProvidersTab from '../components/mrs/MrsProvidersTab.vue'
import MrsGroupsTab from '../components/mrs/MrsGroupsTab.vue'
import MrsRulesTab from '../components/mrs/MrsRulesTab.vue'
import MrsRuleProvidersTab from '../components/mrs/MrsRuleProvidersTab.vue'
import MrsNetworkDnsTab from '../components/mrs/MrsNetworkDnsTab.vue'
import MrsPreviewModal from '../components/mrs/MrsPreviewModal.vue'
import MrsCloneModal from '../components/mrs/MrsCloneModal.vue'
import MrsScopeNav from '../components/mrs/MrsScopeNav.vue'
import { api, ApiError, createBackupSnapshot, errorText, importMrsYaml, items, notify, previewMrs, useAction, useResource } from '../lib/api'
import { explicitRuleUrls, mergeByName, providerError, redactPreviewText, redactPreviewYaml, reorderByName, templateProviderError } from '../lib/mrs'
import { fetchMrsDraft } from '../lib/mrsDraft'
import { useSecretLifetime } from '../lib/secrets'
import type { MRSConfig, MRSGlobalResponse, MRSPreviewResponse, MRSUserDetailResponse, UserMRSOverride, UserMRSSummary } from '../types'

const props = withDefaults(defineProps<{ variant?: 'mrs' | 'sub' }>(), { variant: 'mrs' })
const isSub = computed(() => props.variant === 'sub')
const apiBase = computed(() => isSub.value ? 'admin/sub-config' : 'admin/mrs')
const usersResource = computed(() => isSub.value ? 'sub-config/users' : 'mrs/users')
const studioName = computed(() => isSub.value ? '标准订阅' : 'MRS')
const modes = [{ id: 'inherit', label: '继承全局' }, { id: 'custom', label: '完全独立' }] as const
const tabs = computed(() => [
  ['providers', isSub.value ? '节点与订阅源' : '订阅源与节点'], ['groups', '策略组'], ['rules', '分流规则'],
  ['ruleProviders', isSub.value ? '规则集' : 'MRS 规则集'], ['network', 'DNS / 网络覆写'],
] as const)
const tab = ref<'providers' | 'groups' | 'rules' | 'ruleProviders' | 'network'>('providers')
const scope = ref<'global' | 'user'>('global')
const { busy, run } = useAction()
function saveSnapshot() {
  return run(async () => { await createBackupSnapshot(studioName.value + ' 快照', props.variant) }, '已为服务端订阅配置保存快照')
}
const savedConfig = ref<MRSConfig>()
const savedGlobal = ref('')
const savedUsers = reactive<Record<string, string>>({})
const globalConflict = ref(false)
function cloneConfig(config: MRSConfig): MRSConfig {
  return JSON.parse(JSON.stringify(config))
}
const { data: global, loading, error, load } = useResource(async () => {
  const value = await api<MRSGlobalResponse>(apiBase.value + '/global')
  value.config = explicitRuleUrls(value.config)
  savedConfig.value = cloneConfig(value.config)
  savedGlobal.value = globalSnapshot(value)
  globalConflict.value = false
  return value
}, null)
const { data: users, loading: loadingUsers, error: usersError, load: loadUsers } =
  useResource(async () => (await items<UserMRSSummary>(usersResource.value)).map(({
    user_id, uid, username, enabled, mode, node_prefix, tier, status,
    extra_providers_count, extra_proxies_count, extra_rules_count, extra_groups_count,
  }) => ({
    user_id, uid, username, enabled, mode, node_prefix, tier, status,
    extra_providers_count, extra_proxies_count, extra_rules_count, extra_groups_count,
  })), [])
const selectedUid = ref<string>()
const drafts = reactive<Record<number, MRSUserDetailResponse>>({})
const selectedSummary = computed(() => users.value.find(item => item.uid === selectedUid.value))
const user = computed(() => {
  const summary = selectedSummary.value
  if (summary && drafts[summary.user_id]?.uid === summary.uid) return drafts[summary.user_id]
})
const conflicts = reactive(new Set<number>())
const loadingUser = ref(false)
const userError = ref('')
const linkVersion = ref(0)
function rotateMrsLink() {
  const profile = selectedSummary.value
  const confirmMsg = isSub.value
    ? '为「' + profile?.username + '」轮换标准订阅链接？旧标准订阅链接将失效，MRS 链接保持不变。'
    : '为「' + profile?.username + '」轮换 MRS 聚合订阅链接？旧 MRS 链接将失效，标准订阅链接保持不变。'
  if (!profile?.uid || !window.confirm(confirmMsg)) return
  return run(async () => {
    await api('admin/users/' + profile.user_id + '/rotate-token', 'POST', { scope: isSub.value ? 'sub' : 'mrs', expected_uid: profile.uid })
    linkVersion.value++
    await loadUsers()
  }, studioName.value + ' 订阅链接已轮换')
}
let detailRequest = 0
async function selectUser(id: number, reload = false) {
  const summary = users.value.find(item => item.user_id === id)
  if (!summary) return
  const request = ++detailRequest
  selectedUid.value = summary.uid
  userError.value = ''
  loadingUser.value = reload || drafts[id]?.uid !== summary.uid
  if (!loadingUser.value) return
  try {
    const value = await fetchMrsDraft(id, summary.uid, props.variant)
    if (request === detailRequest) {
      drafts[id] = value
      savedUsers[value.uid] = JSON.stringify(userPayload(drafts[id]))
      summary.enabled = value.enabled
      conflicts.delete(id)
    }
  } catch (e) {
    if (request !== detailRequest) return
    if (e instanceof ApiError && e.status === 409) {
      await loadUsers()
      if (request !== detailRequest) return
      if (!selectedSummary.value) {
        notify('用户列表已变化，请重新选择用户', true)
        return
      }
    }
    userError.value = errorText(e)
  } finally {
    if (request === detailRequest) loadingUser.value = false
  }
}
watch(() => [user.value, user.value?.mode, savedConfig.value] as const, ([profile, mode, config]) => {
  if (profile && mode === 'custom' && !profile.override.custom_config && config)
    profile.override.custom_config = cloneConfig(config)
}, { flush: 'sync' })

const full = computed(() => scope.value === 'global' ? global.value?.config :
  user.value?.mode === 'custom' ? user.value.override.custom_config : null)
const inherited = computed(() => scope.value === 'user' && user.value?.mode === 'inherit' ? user.value.override : null)
const counts = computed(() => {
  const config = full.value
  const overlay = inherited.value
  const dns = config?.dns
  const dnsCount = dns
    ? (dns.fake_ip_filter ?? []).length + (dns.nameserver_policy ?? []).length + (dns.hosts ?? []).length +
      (dns.default_nameserver ?? []).length + (dns.proxy_server_nameserver ?? []).length +
      (dns.nameserver ?? []).length + (dns.direct_nameserver ?? []).length
    : (overlay?.extra_fake_ip_filter ?? []).length + (overlay?.extra_nameserver_policy ?? []).length + (overlay?.extra_hosts ?? []).length
  return {
    providers: (config?.builtin_provider ? 1 : 0) + (config?.proxy_providers ?? overlay?.proxy_providers ?? []).length +
      (config?.custom_proxies ?? overlay?.custom_proxies ?? []).length,
    groups: (config?.proxy_groups ?? overlay?.extra_groups ?? []).length,
    rules: (config?.rules ?? overlay?.extra_rules ?? []).length,
    ruleProviders: (config?.rule_providers ?? overlay?.extra_rule_providers ?? []).length,
    network: dnsCount,
  }
})
const urlError = computed(() => {
  const providers = full.value?.proxy_providers ?? inherited.value?.proxy_providers ?? []
  const rules = full.value?.rule_providers ?? inherited.value?.extra_rule_providers ?? []
  return providerError(providers, rules, full.value?.builtin_provider)
})
const groupNames = computed(() => {
  const overlay = inherited.value
  const groups = full.value
    ? (full.value.proxy_groups ?? [])
    : reorderByName(
        mergeByName(savedConfig.value?.proxy_groups ?? [], overlay?.extra_groups ?? [], g => g.name),
        overlay?.group_order,
        g => g.name,
      ).filter(group => !overlay?.disabled_groups?.includes(group.name))
  return [...new Set(groups.filter(g => g.enabled).map(g => g.name))]
})
const customProxyNames = computed(() => {
  const overlay = inherited.value
  const proxies = full.value
    ? (full.value.custom_proxies ?? [])
    : reorderByName(
        mergeByName(savedConfig.value?.custom_proxies ?? [], overlay?.custom_proxies ?? [], p => p.name),
        overlay?.custom_proxy_order,
        p => p.name,
      ).filter(p => !overlay?.disabled_custom_proxies?.includes(p.name))
  return [...new Set(proxies.filter(p => p.enabled && p.name).map(p => p.name))]
})
const providerNames = computed(() => {
  const config = full.value ?? savedConfig.value
  const overlay = inherited.value
  const merged = overlay
    ? mergeByName(config?.proxy_providers ?? [], overlay.proxy_providers ?? [], p => p.name)
      .filter(p => !overlay.disabled_providers?.includes(p.name))
    : (config?.proxy_providers ?? [])
  const names = merged.filter(p => p.enabled).map(p => p.name)
  if (!isSub.value && config?.builtin_provider?.enabled) names.unshift(config.builtin_provider.name)
  return [...new Set(names)]
})
function userPayload(profile: MRSUserDetailResponse) {
  const { enabled, mode, node_prefix, override } = profile
  return { enabled, mode, node_prefix, override: { ...override, custom_config: mode === 'custom' ? override.custom_config : null } }
}
function panelRouting(value: MRSGlobalResponse) {
  const { panel_domain, panel_proxy_group, panel_node_filter } = value
  return { panel_domain, panel_proxy_group, panel_node_filter }
}
function globalSnapshot(value: MRSGlobalResponse) {
  return JSON.stringify([value.config, panelRouting(value)])
}
const dirty = computed(() => scope.value === 'global'
  ? !!global.value && globalSnapshot(global.value) !== savedGlobal.value
  : !!user.value && JSON.stringify(userPayload(user.value)) !== savedUsers[user.value.uid])
const ruleEditor = ref<InstanceType<typeof MrsRulesTab>>()
const editor = ref<HTMLElement>()
const cloneOpen = ref(false)
function applyCopy(value: UserMRSOverride) {
  if (!user.value || !inherited.value) return
  const changed = JSON.stringify(inherited.value) !== JSON.stringify(value)
  user.value.override = value
  cloneOpen.value = false
  notify(changed ? '复制完成，请检查草稿后保存' : '勾选的内容与当前草稿相同')
}
let switchRequest = 0
let retainedScroll = 0
function canLeaveText() {
  return !ruleEditor.value?.pending || window.confirm('批量规则文本尚未应用，离开将放弃这些文本修改。继续？')
}
async function switchScope(id?: number) {
  if (id === undefined ? scope.value === 'global' : scope.value === 'user' && id === selectedSummary.value?.user_id) return
  if (!canLeaveText() || (dirty.value && !window.confirm('当前配置有未保存的修改，切换后将保留此草稿。继续切换？'))) return
  const request = ++switchRequest
  if (!loadingUser.value) retainedScroll = editor.value?.scrollTop ?? 0
  if (id === undefined) {
    ++detailRequest
    loadingUser.value = false
    scope.value = 'global'
  } else {
    scope.value = 'user'
    await selectUser(id)
  }
  await nextTick()
  if (request === switchRequest && editor.value) editor.value.scrollTop = retainedScroll
}
function switchTab(id: typeof tab.value) {
  if (id === tab.value || !canLeaveText()) return
  tab.value = id
  if (editor.value) editor.value.scrollTop = 0
}
const saveBlocked = computed(() => !!urlError.value || (scope.value === 'global'
  ? globalConflict.value || global.value?.updated_at == null
  : loadingUser.value || !!userError.value || user.value?.updated_at == null ||
    user.value.uid !== selectedSummary.value?.uid || conflicts.has(user.value.user_id)))
function save() {
  if (saveBlocked.value) return
  return run(async () => {
    if (scope.value === 'global' && global.value) {
      const draft = global.value
      try {
        const result = await api<{ updated_at: number }>(apiBase.value + '/global', 'PUT', {
          expected_updated_at: draft.updated_at, config: draft.config, ...panelRouting(draft),
        })
        draft.updated_at = result.updated_at
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 409)) throw e
        globalConflict.value = true
        return
      }
      savedConfig.value = cloneConfig(draft.config)
      savedGlobal.value = globalSnapshot(draft)
      notify('全局' + studioName.value + '模板已保存')
    } else if (user.value) {
      const profile = user.value
      try {
        const live = (await items<UserMRSSummary>(usersResource.value)).find(row => row.user_id === profile.user_id)
        if (!live || live.uid !== profile.uid) throw new ApiError(409, '用户已变更')
        const enabled = live.status !== 'disabled' && profile.enabled
        const result = await api<{ updated_at: number }>(apiBase.value + '/users/' + profile.user_id + '?expected_uid=' + encodeURIComponent(profile.uid), 'PUT', {
          ...userPayload(profile), enabled, expected_uid: profile.uid, expected_updated_at: profile.updated_at,
        })
        profile.updated_at = result.updated_at
        profile.enabled = enabled
        savedUsers[profile.uid] = JSON.stringify(userPayload(profile))
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 409)) throw e
        conflicts.add(profile.user_id)
        await loadUsers()
        if (!users.value.some(row => row.uid === profile.uid)) notify('用户列表已变化，请重新选择用户', true)
        return
      }
      notify('用户配置已保存')
    }
    await loadUsers()
  })
}
const importOpen = ref(false)
const yamlInput = ref('')
const importWarnings = ref<string[]>([])
const importLifetime = useSecretLifetime(() => {
  importOpen.value = false
  yamlInput.value = ''
})
function readFile(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  if (file) run(async () => {
    if (file.size > 512 * 1024) throw new Error('模板文件超过 512 KB 大小限制')
    const current = importLifetime.guard()
    const text = await file.text()
    if (current()) yamlInput.value = text
  })
  input.value = ''
}
function importYaml() {
  run(async () => {
    if (!global.value) return
    const current = importLifetime.guard()
    const yamlError = templateProviderError(yamlInput.value)
    if (yamlError) throw new Error(yamlError)
    try {
      const result = await importMrsYaml(yamlInput.value, props.variant)
      if (!current()) return
      const { proxy_providers, rule_providers, builtin_provider } = result.config
      const error = providerError(proxy_providers ?? [], rule_providers ?? [], builtin_provider)
      if (error) throw new Error(error)
      global.value.config = explicitRuleUrls(result.config)
      importWarnings.value = (result.warnings ?? []).map(redactPreviewText)
      importOpen.value = false
      yamlInput.value = ''
      notify(importWarnings.value.length ? 'YAML 已导入 · ' + importWarnings.value.join('；') : 'YAML 已载入编辑器，请检查后保存')
    } catch (e) {
      throw new Error(redactPreviewText(errorText(e)))
    }
  })
}
const previewOpen = ref(false)
const previewLoading = ref(false)
const preview = ref<MRSPreviewResponse>()
const previewError = ref('')
let previewRequest = 0
function closePreview() {
  ++previewRequest
  previewOpen.value = false
  preview.value = undefined
  previewError.value = ''
}
useSecretLifetime(closePreview)
onBeforeUnmount(() => { ++detailRequest })
async function showPreview() {
  if (urlError.value || !global.value) return
  const request = ++previewRequest
  previewOpen.value = true
  previewLoading.value = true
  previewError.value = ''
  preview.value = undefined
  try {
    const profile = user.value
    const draft = scope.value === 'user' && profile
      ? { user_id: profile.user_id, expected_uid: profile.uid, mode: profile.mode, node_prefix: profile.node_prefix, user_override: userPayload(profile).override }
      : { global_config: global.value.config, ...panelRouting(global.value) }
    const result = await previewMrs(draft, props.variant)
    if (request === previewRequest) preview.value = { stats: result.stats, yaml: redactPreviewYaml(result.yaml), warnings: (result.warnings ?? []).map(redactPreviewText) }
  } catch (e) {
    if (request === previewRequest) previewError.value = redactPreviewText(errorText(e))
  } finally {
    if (request === previewRequest) previewLoading.value = false
  }
}
</script>

<template>
  <LoadState :loading="loading" :error="error" @retry="load">
    <fieldset v-if="global" class="mrs-fieldset" :disabled="busy" :aria-label="studioName + ' 配置工作区'">
      <div class="mrs-studio">
      <MrsScopeNav :users="users" :drafts="drafts" :selected-uid="selectedSummary?.uid" :global-active="scope === 'global'"
        :loading="loadingUsers" :error="usersError" @select="switchScope" @retry="loadUsers" />
      <div class="workspace">
        <header class="workspace-head glass">
          <div class="action-bar">
            <h1>{{ scope === 'global' ? (isSub ? '标准订阅 · 全局默认模板' : 'MRS · 全局默认模板') : '用户：' + (selectedSummary?.username ?? '用户已变更') }}</h1>
            <div v-if="scope === 'global' || (user && !loadingUser && !userError)" class="actions">
              <button v-if="scope === 'global'" class="btn mini" @click="importOpen = true"><FileUp :size="15" />导入 YAML</button>
              <button class="btn mini" title="为服务端已保存的订阅配置创建快照" @click="saveSnapshot"><Archive :size="15" />保存快照</button>
              <button v-if="inherited" class="btn mini" :disabled="users.length < 2 || ruleEditor?.pending" @click="cloneOpen = true"><Copy :size="15" />从其他用户复制</button>
              <button class="btn mini" :disabled="!!urlError || ruleEditor?.pending" @click="showPreview"><Eye :size="15" />实时预览</button>
              <button class="btn mini primary" :title="dirty || ruleEditor?.pending ? '当前有未保存的修改' : '保存当前配置'"
                :disabled="saveBlocked || ruleEditor?.pending" @click="save">
                <Save :size="15" />保存<span v-if="dirty || ruleEditor?.pending" class="dirty-dot" aria-label="有未保存的修改" />
              </button>
            </div>
          </div>
          <div v-if="scope === 'user' && user && !loadingUser && !userError" class="settings-bar">
            <label class="check-row enable"><input type="checkbox" :checked="selectedSummary?.status !== 'disabled' && user.enabled"
              :disabled="selectedSummary?.status === 'disabled'" @change="user.enabled = ($event.target as HTMLInputElement).checked" />启用</label>
            <div class="mode-switch" role="group" aria-label="配置模式">
              <button v-for="option in modes" :key="option.id" :aria-pressed="user.mode === option.id"
                @click="user.mode !== option.id && canLeaveText() && (user.mode = option.id)">{{ option.label }}</button>
            </div>
            <div v-if="selectedSummary?.enabled && selectedSummary.status === 'active'" class="link-actions">
              <SubscriptionLink :key="user.uid + '-' + linkVersion" :label="user.username + (isSub ? ' 的标准订阅链接' : ' 的 MRS 链接')"
                :user-id="user.user_id" :uid="user.uid" :kind="isSub ? 'standard' : 'mrs'" />
              <button class="icon" :title="'轮换' + studioName + '链接'" :aria-label="'轮换' + studioName + '链接'" @click="rotateMrsLink"><RotateCw :size="15" /></button>
            </div>
          </div>
          <div class="studio-tabs" role="group" aria-label="配置分类">
            <button v-for="[id, title] in tabs" :key="id" :aria-pressed="tab === id" @click="switchTab(id)">
              {{ title }}<span class="count">{{ loadingUser && scope === 'user' ? '…' : counts[id] }}</span>
            </button>
          </div>
        </header>
        <div ref="editor" class="editor-scroll" tabindex="0" aria-label="配置编辑区">
          <div v-if="scope === 'global' && (globalConflict || global.updated_at == null)" class="help-box" role="alert">
            {{ globalConflict ? '全局模板或面板路由已被修改，当前草稿已保留。' : '服务器未提供全局配置版本，暂时无法保存。' }}
            <button class="btn mini" @click="load">放弃草稿并重新加载</button>
          </div>
          <div v-if="scope === 'user' && user && (conflicts.has(user.user_id) || user.updated_at == null)" class="help-box" role="alert">
            {{ conflicts.has(user.user_id) ? '其他管理员已修改此用户的配置。当前草稿已保留。' : '未取得配置版本，暂时无法保存。' }}
            <button class="btn mini" @click="selectUser(user.user_id, true)">放弃草稿并重新加载</button>
          </div>
          <details v-if="scope === 'global'" class="routing glass">
            <summary>隐身面板与订阅地址</summary>
            <div class="form-grid">
              <label>隐身面板域名<input v-model.trim="global.panel_domain" placeholder="dash.example.com" /></label>
              <label>面板专线分组名<input v-model.trim="global.panel_proxy_group" placeholder="SingPlane 面板专线" /></label>
              <label>面板专线节点正则<input v-model="global.panel_node_filter" class="mono" spellcheck="false" placeholder="(?i)panel|control|edge-1" /></label>
            </div>
            <p>标准节点订阅 <code>https://{{ global.sub_domain || '{sub_domain}' }}/sub/{token}</code><br>
              MRS 聚合订阅 <code>https://{{ global.sub_domain || '{sub_domain}' }}/mrs/{token}</code></p>
          </details>
          <p v-if="urlError" class="danger-text" role="alert">{{ urlError }}</p>
          <details v-if="scope === 'global' && importWarnings.length" class="routing glass">
            <summary>导入提示（{{ importWarnings.length }}）</summary>
            <ul><li v-for="(warning, i) in importWarnings" :key="i">{{ warning }}</li></ul>
          </details>
          <LoadState :loading="scope === 'user' && loadingUser" :error="scope === 'user' ? userError : ''"
            :empty="scope === 'user' && !user" empty-text="请选择有效用户" @retry="selectedSummary && selectUser(selectedSummary.user_id, true)">
            <div :key="scope === 'global' ? 'global' : user?.uid + '-' + user?.mode">
              <label v-if="scope === 'user' && user?.mode === 'custom' && tab === 'providers'" class="glass prefix">
                此用户的 SingPlane 节点前缀<input v-model="user.node_prefix" />
              </label>
              <template v-if="full">
                <MrsProvidersTab v-if="tab === 'providers'" :variant="variant" mode="global" v-model:builtin-provider="full.builtin_provider"
                  v-model:proxy-providers="full.proxy_providers" v-model:custom-proxies="full.custom_proxies" />
                <MrsGroupsTab v-else-if="tab === 'groups'" mode="global" v-model:groups="full.proxy_groups"
                  :available-group-names="groupNames" :available-provider-names="providerNames" :available-proxy-names="customProxyNames" />
                <MrsRulesTab ref="ruleEditor" v-else-if="tab === 'rules'" mode="global" v-model:rules="full.rules" :target-groups="groupNames" />
                <MrsRuleProvidersTab v-else-if="tab === 'ruleProviders'" v-model:providers="full.rule_providers" />
                <MrsNetworkDnsTab v-else mode="global" v-model:basic="full.basic" v-model:dns="full.dns" />
              </template>
              <template v-else-if="inherited && user && savedConfig">
                <MrsProvidersTab v-if="tab === 'providers'" :variant="variant" mode="user" v-model:node-prefix="user.node_prefix"
                  v-model:proxy-providers="inherited.proxy_providers" :global-proxy-providers="savedConfig.proxy_providers"
                  v-model:disabled-providers="inherited.disabled_providers"
                  v-model:custom-proxies="inherited.custom_proxies" :global-custom-proxies="savedConfig.custom_proxies"
                  v-model:disabled-custom-proxies="inherited.disabled_custom_proxies" v-model:custom-proxy-order="inherited.custom_proxy_order" />
                <MrsGroupsTab v-else-if="tab === 'groups'" mode="user" v-model:groups="inherited.extra_groups"
                  :global-groups="savedConfig.proxy_groups" v-model:disabled-groups="inherited.disabled_groups"
                  v-model:group-order="inherited.group_order" :available-group-names="groupNames"
                  :available-provider-names="providerNames" :available-proxy-names="customProxyNames" />
                <MrsRulesTab ref="ruleEditor" v-else-if="tab === 'rules'" mode="user" v-model:rules="inherited.extra_rules"
                  :global-rules="savedConfig.rules" v-model:disabled-rules="inherited.disabled_rules" :target-groups="groupNames" />
                <MrsRuleProvidersTab v-else-if="tab === 'ruleProviders'" mode="user" v-model:providers="inherited.extra_rule_providers"
                  :global-providers="savedConfig.rule_providers" v-model:disabled-providers="inherited.disabled_rule_providers" />
                <MrsNetworkDnsTab v-else mode="user" v-model:extra-fake-ip-filter="inherited.extra_fake_ip_filter"
                  v-model:extra-nameserver-policy="inherited.extra_nameserver_policy" v-model:extra-hosts="inherited.extra_hosts" />
              </template>
            </div>
          </LoadState>
        </div>
      </div>
      </div>
    </fieldset>
  </LoadState>
  <MrsCloneModal v-if="cloneOpen && inherited && user" :key="user.uid" :variant="variant" :users="users" :target="inherited"
    :username="user.username" :target-uid="user.uid" @close="cloneOpen = false" @apply="applyCopy" />
  <Modal v-if="importOpen" wide title="导入 YAML" :busy="busy" @close="importLifetime.invalidate">
    <form class="import-form" @submit.prevent="importYaml">
      <label>选择 Mihomo / MRS 文件<input type="file" accept=".yaml,.yml" :disabled="busy" @change="readFile" /></label>
      <label>YAML 内容<textarea v-model="yamlInput" class="mono" rows="13" spellcheck="false" required :disabled="busy" placeholder="粘贴 YAML，或选择文件载入内容" /></label>
      <p class="fine">导入会替换编辑器中的全局模板草稿。保存全局模板后生效。</p>
      <div class="form-actions"><button class="btn primary" :disabled="busy || !yamlInput.trim()"><FileUp :size="16" />载入编辑器</button></div>
    </form>
  </Modal>
  <MrsPreviewModal v-if="previewOpen" :loading="previewLoading" :yaml="preview?.yaml ?? ''"
    :warnings="previewError ? [previewError] : preview?.warnings ?? []" :stats="preview?.stats ?? null"
    :title="scope === 'global' ? '全局' + studioName + '模板预览' : (user?.username ?? '') + ' 的 ' + studioName + ' 预览'"
    @close="closePreview" @refresh="showPreview" />
</template>

<style scoped>
.mrs-fieldset { display: block; border: 0; margin: 0; padding: 0; min-width: 0; min-inline-size: 0; width: 100%; max-width: 100%; }
.mrs-studio { display: grid; grid-template-columns: clamp(208px, 20vw, 248px) minmax(0, 1fr); gap: 14px; width: 100%; max-width: 100%; min-width: 0; }
.workspace { display: flex; flex-direction: column; min-width: 0; width: 100%; max-width: 100%; height: calc(100dvh - 116px); min-height: 360px; overflow-x: hidden; }
.workspace-head { position: sticky; top: 0; z-index: 10; border-radius: 18px; flex: none; min-width: 0; max-width: 100%; background: color-mix(in srgb, var(--solid) 82%, transparent); }
.action-bar, .actions, .settings-bar, .mode-switch, .link-actions, .studio-tabs { display: flex; align-items: center; }
.action-bar, .actions, .settings-bar { flex-wrap: wrap; gap: 8px; min-width: 0; max-width: 100%; }
.action-bar { justify-content: space-between; padding: 13px 15px; }
.action-bar h1 { min-width: 0; overflow-wrap: anywhere; font-size: clamp(17px, 1.5vw, 22px); line-height: 1.25; }
.settings-bar { padding: 0 15px 10px; gap: 8px 14px; }
.enable, .mode-switch button { white-space: nowrap; }
.mode-switch { border: 1px solid var(--line); border-radius: 9px; padding: 2px; background: var(--field); }
.mode-switch button { color: var(--muted); border-radius: 6px; padding: 3px 8px; font-size: 12px; }
.mode-switch button[aria-pressed='true'] { background: var(--accent-bg); color: var(--accent); font-weight: 650; }
.link-actions { margin-left: auto; max-width: 100%; }
.link-actions :deep(.subscription-link) { min-width: 0; }
.link-actions :deep(code) { min-width: 0; max-width: 14rem; font-size: 11px; }
.link-actions :deep(.icon) { width: 28px; height: 28px; flex-shrink: 0; }
.dirty-dot { width: 7px; height: 7px; background: currentColor; border-radius: 50%; }
.studio-tabs { overflow-x: auto; gap: 4px; padding: 6px 9px; border-top: 1px solid var(--line); scrollbar-width: thin; }
.studio-tabs button { display: flex; align-items: center; gap: 5px; padding: 6px 8px; border-radius: 8px; white-space: nowrap; color: var(--muted); font-size: 12px; }
.studio-tabs button[aria-pressed='true'] { color: var(--accent); background: var(--accent-bg); font-weight: 650; }
.count { background: var(--hover); color: inherit; border-radius: 5px; padding: 0 4px; font-size: 10px; }
.editor-scroll { flex: 1; min-height: 0; min-width: 0; max-width: 100%; overflow-y: auto; overflow-x: hidden; overflow-anchor: none; scrollbar-width: thin; padding: 12px 2px 4px; }
.editor-scroll > * { min-width: 0; max-width: 100%; }
.editor-scroll > * + *, .prefix + * { margin-top: 12px; }
.routing { border-radius: 13px; padding: 9px 14px; color: var(--muted); font-size: 13px; overflow-wrap: anywhere; }
.routing summary { font-weight: 600; cursor: pointer; }
.routing[open] > * + * { margin-top: 12px; }
.prefix, .import-form { display: grid; gap: 10px; min-width: 0; }
.prefix { padding: 12px; }
.help-box { flex-wrap: wrap; }
@media (max-width: 1023px) {
  .mrs-studio { grid-template-columns: minmax(0, 1fr); gap: 8px; }
  .workspace { height: calc(100dvh - 148px); }
}
@media (max-width: 640px) {
  .action-bar { gap: 7px; padding: 9px 10px; }
  .action-bar h1 { font-size: 17px; }
  .actions { gap: 5px; }
  .actions .btn { gap: 4px; padding: 5px 7px; }
  .settings-bar { padding: 0 10px 7px; gap: 5px 8px; }
  .link-actions { margin-left: 0; }
  .studio-tabs { padding: 4px 6px; }
}
</style>
