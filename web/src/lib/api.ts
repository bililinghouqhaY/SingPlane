import { ref, onMounted } from 'vue'
import type { BackupSnapshot, MRSConfig, MRSPreviewResponse, MRSUserDetailResponse, PhysicalNode, UserMRSOverride } from '../types'

export class ApiError extends Error {
  constructor(readonly status: number, message: string) {
    super(message)
  }
}

async function request(
  path: string,
  method = 'GET',
  payload?: unknown,
  accept = 'application/json',
) {
  const response = await fetch('/api/v1/' + path, {
    method,
    credentials: 'same-origin',
    cache: 'no-store',
    headers: {
      Accept: accept,
      ...(payload === undefined ? {} : { 'Content-Type': 'application/json' }),
    },
    body: payload === undefined ? undefined : JSON.stringify(payload),
  })
  if (!response.ok) {
    const data = await response.json().catch(() => null)
    if (response.status === 401 && /^(admin\/|portal\/|user-auth\/passkey\/register\/)/.test(path))
      window.dispatchEvent(new Event('singplane-session-ended'))
    if (response.status === 403 && path.startsWith('portal/') && data?.error === 'passkey enrollment required')
      window.dispatchEvent(new Event('singplane-enrollment-required'))
    if (response.status === 429) throw new Error('请求过于频繁，请稍后重试')
    throw new ApiError(response.status,
      typeof data?.error === 'string'
        ? data.error
        : data?.message || '请求失败（HTTP ' + response.status + '）',
    )
  }
  return response
}
export async function api<T = unknown>(path: string, method = 'GET', payload?: unknown): Promise<T> {
  const response = await request(path, method, payload)
  const raw = await response.text()
  try {
    return (raw ? JSON.parse(raw) : null) as T
  } catch {
    throw new Error('服务返回了无效的 JSON')
  }
}
export function createBackupSnapshot(label: string, scope: BackupSnapshot['scope']) {
  return api<{ snapshot: BackupSnapshot }>('admin/backups/snapshots', 'POST', { label, scope })
}
export async function exportBackup(payload: { scope?: BackupSnapshot['scope']; snapshot_id?: number; passphrase?: string }) {
  const response = await request('admin/backups/export', 'POST', payload, 'application/gzip, application/octet-stream')
  const disposition = response.headers.get('Content-Disposition') || ''
  const match = /\bfilename=(?:"([^"]+)"|([^;\s]+))/i.exec(disposition)
  const filename = match?.[1] || match?.[2]
  if (!filename) throw new Error('服务未返回备份文件名，请重试')
  return { blob: await response.blob(), filename }
}
export async function items<T>(resource: string) {
  return (await api<{ items: T[] }>('admin/' + resource)).items || []
}
export async function getUserSubscriptionLink(id: number, uid: string, kind: 'standard' | 'mrs') {
  if (!uid) throw new Error('用户身份不可用，请刷新列表')
  const links = await api<{ sub_url: string; sub_enabled?: boolean; mrs_url: string; mrs_enabled: boolean }>(
    'admin/users/' + id + '/subscription-links?expected_uid=' + encodeURIComponent(uid),
  )
  if (kind === 'mrs' && links.mrs_enabled && links.mrs_url) return links.mrs_url
  if (kind === 'standard' && links.sub_enabled !== false && links.sub_url) return links.sub_url
  throw new Error(kind === 'mrs' ? '该用户尚无可用 MRS 链接' : '订阅链接暂不可用')
}
export function importMrsYaml(yaml: string, variant: 'mrs' | 'sub' = 'mrs') {
  const base = variant === 'sub' ? 'admin/sub-config' : 'admin/mrs'
  return api<{ config: MRSConfig; warnings: string[] }>(base + '/import-yaml', 'POST', { yaml })
}
export function previewMrs(draft: {
  user_id?: number
  expected_uid?: string
  global_config?: MRSConfig
  user_override?: UserMRSOverride
  mode?: MRSUserDetailResponse['mode']
  node_prefix?: string
  panel_domain?: string
  panel_proxy_group?: string
  panel_node_filter?: string
}, variant: 'mrs' | 'sub' = 'mrs') {
  const base = variant === 'sub' ? 'admin/sub-config' : 'admin/mrs'
  return api<MRSPreviewResponse>(base + '/preview', 'POST', { ...draft, redact_token: true })
}
export function generateReality() {
  return api<{ public_key: string; private_key: string; short_id: string }>(
    'admin/tools/generate-reality', 'POST',
  )
}
export function generateHy2Cert(sni: string) {
  return api<{ sni: string; tls_cert_pem: string; tls_key_pem: string }>(
    'admin/tools/generate-hy2-cert', 'POST', { sni },
  )
}
export function reorderNodes(ids: number[]) {
  return api<{ ok: boolean; ids: number[] }>('admin/nodes/reorder', 'POST', { ids })
}
export function upgradeNodeCore(id: number, version: string) {
  return api('admin/nodes/' + id + '/upgrade', 'POST', { version })
}
export function upgradeAllNodes(payload: {
  version: string
  sha256_amd64: string
  sha256_arm64: string
  release_base?: string
}) {
  return api('admin/nodes/upgrade-all', 'POST', payload)
}
export function getNodeInstallCmd(node: Pick<PhysicalNode, 'id' | 'code'>, withRealm = false) {
  if (!node.code) throw new Error('节点标识不可用，请刷新列表')
  return api<{ command: string; node_token: string; panel_url: string }>(
    'admin/nodes/' + node.id + '/install-cmd?expected_code=' + encodeURIComponent(node.code) +
      (withRealm ? '&with_realm=1' : ''),
  )
}
// Keep the credential out of the copied command, including its shell history.
// Only accept the server's environment-variable installer command.
export function nodeInstallCommand(command: string, token: string) {
  const quoted = "'" + token.replaceAll("'", "'\"'\"'") + "'"
  const binding = 'SINGPLANE_NODE_TOKEN=' + quoted + ' '
  if (!token || !command.includes(binding) || /(?:^|\s)--(?:node-)?token(?:=|\s|$)/.test(command))
    throw new Error('安装接口未提供安全的环境变量命令，请更新控制台服务')
  const safeCommand = command.replace(binding, () => 'SINGPLANE_NODE_TOKEN="${SINGPLANE_NODE_TOKEN:?请先设置节点令牌}" ')
  if (safeCommand.includes(token) || safeCommand.includes(quoted))
    throw new Error('无法移除安装命令中的节点令牌')
  return safeCommand
}
export function errorText(err: unknown) {
  if (err instanceof Error && err.name === 'NotAllowedError') return '通行密钥操作已取消或超时'
  return err instanceof Error ? err.message : '操作失败，请重试'
}
export const notice = ref<{ message: string; error: boolean } | null>(null)
let noticeTimer = 0
export function notify(message: string, error = false) {
  notice.value = { message, error }
  clearTimeout(noticeTimer)
  noticeTimer = window.setTimeout(
    () => {
      notice.value = null
    },
    error ? 8000 : 3400,
  )
}
export function useResource<T>(get: () => Promise<T>, initial: T) {
  const data = ref(initial) as import('vue').Ref<T>
  const loading = ref(false),
    error = ref('')
  async function load() {
    loading.value = true
    error.value = ''
    try {
      data.value = await get()
    } catch (e) {
      error.value = errorText(e)
    } finally {
      loading.value = false
    }
  }
  onMounted(load)
  return { data, loading, error, load }
}
export function useAction() {
  const busy = ref(false)
  async function run(fn: () => Promise<void>, success?: string) {
    if (busy.value) return
    busy.value = true
    try {
      await fn()
      if (success) notify(success)
    } catch (e) {
      notify(errorText(e), true)
    } finally {
      busy.value = false
    }
  }
  return { busy, run }
}
export async function copyText(value: string) {
  if (!navigator.clipboard?.writeText) throw new Error('请在 HTTPS 或 localhost 中使用剪贴板')
  await navigator.clipboard.writeText(value)
}
