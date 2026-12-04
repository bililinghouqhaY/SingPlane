import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { createServer } from 'vite'
import { createRenderer, createSSRApp, h, ssrContextKey } from 'vue'
import { renderToString } from 'vue/server-renderer'

// Use Vite's in-process module transform. No HTTP listener or backend is needed.
const vite = await createServer({
  appType: 'custom',
  server: { middlewareMode: true, hmr: false, ws: false, watch: null },
  optimizeDeps: { noDiscovery: true },
})
after(() => vite.close())
const mrs = await vite.ssrLoadModule('/src/lib/mrs.ts')
const { nodeInstallCommand, notice } = await vite.ssrLoadModule('/src/lib/api.ts')

async function withAdminView(view, fetch, check) {
  const { default: component } = await vite.ssrLoadModule('/src/views/' + view + '.vue')
  const originalFetch = globalThis.fetch
  const window = Object.assign(new EventTarget(), {
    confirm: () => true, location: { origin: 'https://example.invalid' },
    setTimeout: () => 0, setInterval: () => 0, clearInterval() {},
  })
  Object.assign(globalThis, { fetch, window, document: new EventTarget() })
  const app = createRenderer({
    createElement: () => ({}), insert() {}, remove() {}, parentNode() {}, nextSibling() {},
  }).createApp({ ...component, render: () => h('div') })
  app.provide(ssrContextKey, {})
  try {
    const state = app.mount({}).$.setupState
    await new Promise(resolve => setImmediate(resolve))
    await check(state)
  } finally {
    app.unmount()
    globalThis.fetch = originalFetch
    delete globalThis.document
    delete globalThis.window
  }
}

test('admin user actions bind the displayed UID and refresh on conflict', async () => {
  const user = { id: 5, uid: 'fixture/+1', username: 'fixture' }
  let loads = 0
  const writes = []
  await withAdminView('UsersView', async (url, options) => {
    if (url === '/api/v1/admin/users') {
      loads++
      return Response.json({ items: [user] })
    }
    if (options.method === 'GET') return Response.json({})
    writes.push([options.method, url, options.body && JSON.parse(options.body)])
    return Response.json({}, { status: 409 })
  }, async state => {
    for (const op of ['rotate-token', 'init-password', 'reset-traffic', 'delete']) {
      const before = loads
      if (op === 'init-password') await state.issuePassword(state.data[0])
      else await state.action(state.data[0], op)
      assert.equal(loads, before + 1)
      assert.deepEqual(notice.value, { message: '用户列表已变化，已自动刷新', error: true })
    }
    assert.equal(state.issued, null)
    const path = '/api/v1/admin/users/5'
    assert.deepEqual(writes, [
      ['POST', path + '/rotate-token', { scope: 'sub', expected_uid: user.uid }],
      ['POST', path + '/init-password', { expected_uid: user.uid }],
      ['POST', path + '/reset-traffic?expected_uid=fixture%2F%2B1', undefined],
      ['DELETE', path + '?expected_uid=fixture%2F%2B1', undefined],
    ])
  })
})

test('installer open, Realm toggle and token copy bind the displayed node code', async () => {
  let loads = 0, conflict = false
  const requests = []
  await withAdminView('NodesView', async url => {
    if (url === '/api/v1/admin/nodes') {
      loads++
      return Response.json({ items: [{ id: 3, code: 'fixture/+1' }] })
    }
    if (!url.includes('/install-cmd')) return Response.json({})
    requests.push(url)
    return conflict ? Response.json({}, { status: 409 }) :
      Response.json({ command: "SINGPLANE_NODE_TOKEN='test-token' sh install", node_token: 'test-token' })
  }, async state => {
    const flush = () => new Promise(resolve => setImmediate(resolve))
    state.command(state.data[0])
    await flush()
    assert.ok(state.install)
    state.withRealm = true
    state.toggleRealm()
    await flush()
    conflict = true
    state.copyNodeToken()
    await flush()
    assert.equal(state.install, null)
    assert.equal(notice.value.error, true)
    assert.match(notice.value.message, /节点列表已变化/)
    state.command(state.data[0])
    await flush()
    assert.equal(loads, 3)
    assert.equal(state.install, null)
    const base = '/api/v1/admin/nodes/3/install-cmd?expected_code=fixture%2F%2B1'
    assert.deepEqual(requests, [base, base + '&with_realm=1', base + '&with_realm=1', base])
  })
})

test('the provider editor renders sparse saved overrides and conceals a masked URL', async () => {
  const { default: Providers } = await vite.ssrLoadModule('/src/components/mrs/MrsProvidersTab.vue')
  const draft = mrs.normalizeOverride({ proxy_providers: null, custom_proxies: null, extra_rules: [{ enabled: true }] })
  const render = () => renderToString(createSSRApp(Providers, {
    mode: 'user', proxyProviders: draft.proxy_providers, customProxies: draft.custom_proxies,
  }))
  assert.match(await render(), /暂无订阅源/)
  draft.proxy_providers.push({ name: 'feed', url: 'https://example.invalid/private-fixture' })
  assert.doesNotMatch(await render(), /private-fixture/)
  assert.equal(draft.extra_rules.length, 1)
})

test('only canonical public rule files change mirrors', () => {
  const base = 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/'
  const publicFile = base + 'geo/geosite/cn.mrs'
  assert.equal(mrs.mirrorUrl(publicFile, 'jsdelivr'),
    'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs')
  for (const url of [publicFile + '?key=fixture', publicFile + '?', publicFile + '#',
    base + 'geo/geosite/%63n.mrs', base + 'geo/other/cn.mrs', base + 'private/cn.mrs']) {
    assert.equal(mrs.mirrorUrl(url, 'jsdelivr'), url)
    const draft = mrs.explicitRuleUrls({ cdn_mirror: 'jsdelivr', rule_providers: [{ url }] })
    assert.equal(draft.rule_providers[0].url, url)
    assert.equal(draft.cdn_mirror, '')
  }
})

test('provider YAML checks effective HTTPS addresses and removes nested URLs from previews', () => {
  const yaml = 'defaults: &provider {type: http, url: http://example.invalid/feed}\nproxy-providers: {external: {<<: *provider}}'
  assert.match(mrs.templateProviderError(yaml), /HTTPS/)
  assert.equal(mrs.templateProviderError(yaml.replace('http://', 'https://')), '')
  assert.match(mrs.templateProviderError('rule-providers: {r: {type: http, url: /rules}}'), /HTTPS/)
  assert.equal(mrs.templateProviderError('rule-providers: {r: {type: file, path: ./rules}}'), '')
  const safe = mrs.redactPreviewYaml('dns: {nameserver: [https://example.invalid/private-fixture]}\n' +
    'proxy-groups: [{name: test, url: https://example.invalid/private-fixture}]\n' +
    'proxies: [{name: test, type: direct, credentials: private-fixture}]')
  assert.doesNotMatch(safe, /private-fixture/)
  assert.match(safe, /<REDACTED>/)
})

test('the displayed installer requires a separate token and retains installer options', () => {
  const token = 'node-fixture'
  const safe = nodeInstallCommand("SINGPLANE_NODE_TOKEN='node-fixture' sh install --with-realm", token)
  assert.match(safe, /SINGPLANE_NODE_TOKEN=.*\$\{SINGPLANE_NODE_TOKEN:/)
  assert.match(safe, /--with-realm/)
  assert.doesNotMatch(safe, /node-fixture/)
  assert.throws(() => nodeInstallCommand('sh install --node-token node-fixture', token))
})

test('hidden pages, ended sessions and unmount invalidate pending reveals', async () => {
  const { useSecretLifetime } = await vite.ssrLoadModule('/src/lib/secrets.ts')
  const window = new EventTarget()
  const document = new EventTarget()
  Object.assign(globalThis, { window, document })
  let secret = '', lifetime
  const app = createRenderer({
    createElement: () => ({}), insert() {}, remove() {}, parentNode() {}, nextSibling() {},
  }).createApp({
    setup() {
      lifetime = useSecretLifetime(() => { secret = '' })
      return () => h('div')
    },
  })
  try {
    app.mount({})
    for (const event of ['visibilitychange', 'pagehide', 'singplane-session-ended', 'singplane-clear-secrets']) {
      const current = lifetime.guard()
      secret = 'fixture'
      if (event === 'visibilitychange') {
        document.hidden = true
        document.dispatchEvent(new Event(event))
        document.hidden = false
      } else window.dispatchEvent(new Event(event))
      assert.equal(secret, '')
      assert.equal(current(), false)
    }
    const pending = lifetime.guard()
    app.unmount()
    assert.equal(pending(), false)
  } finally {
    delete globalThis.document
    delete globalThis.window
  }
})

test('member rotation confirms one scope, refreshes both link pairs and masks the rotated link', async () => {
  const { default: Portal } = await vite.ssrLoadModule('/src/views/MemberPortal.vue')
  const user = { uid: 'member-fixture', username: 'fixture' }
  const profile = { user, endpoints: [], passkeys: [], mrs_enabled: true,
    sub_url: 'https://example.invalid/sub/first', mrs_url: 'https://example.invalid/mrs/first',
    clash_import_url: 'sub-import-first', mrs_clash_import_url: 'mrs-import-first' }
  const writes = [], messages = []
  let confirmed = false
  const window = Object.assign(new EventTarget(), {
    confirm(message) { messages.push(message); return confirmed },
    setTimeout: () => 0, clearTimeout() {}, setInterval: () => 0, clearInterval() {},
  })
  const originalFetch = globalThis.fetch
  Object.assign(globalThis, { window, document: new EventTarget() })
  globalThis.fetch = async (url, options) => {
    if (url === '/api/v1/user-auth/status') return Response.json({ authenticated: true, user })
    if (url === '/api/v1/portal/rotate-token') {
      const body = JSON.parse(options.body)
      writes.push([options.method, body])
      if (body.scope === 'sub') {
        profile.sub_url = 'https://example.invalid/sub/next'
        profile.clash_import_url = 'sub-import-next'
      } else {
        profile.mrs_url = 'https://example.invalid/mrs/next'
        profile.mrs_clash_import_url = 'mrs-import-next'
      }
      const { user, endpoints, passkeys, ...links } = profile
      return Response.json(links)
    }
    return Response.json(profile)
  }
  const app = createRenderer({
    createElement: () => ({}), insert() {}, remove() {}, parentNode() {}, nextSibling() {},
  }).createApp({ ...Portal, render: () => h('div') }, { uid: user.uid })
  app.provide(ssrContextKey, {})
  try {
    const state = app.mount({}).$.setupState
    await new Promise(resolve => setImmediate(resolve))
    await state.rotate('sub')
    assert.equal(writes.length, 0)
    confirmed = true
    for (const scope of ['sub', 'mrs']) {
      state.subscriptionAction(scope, 'reveal')
      await new Promise(resolve => setImmediate(resolve))
      assert.equal(state.revealed.url, profile[scope + '_url'])
      const otherUrl = scope === 'sub' ? 'mrs_url' : 'sub_url'
      const previous = profile[otherUrl]
      await state.rotate(scope)
      assert.deepEqual(writes.at(-1), ['POST', { expected_uid: user.uid, scope }])
      assert.match(messages.at(-1), scope === 'sub' ? /仅轮换标准节点订阅链接/ : /仅轮换 MRS 聚合订阅链接/)
      assert.equal(state.revealed, undefined)
      assert.deepEqual(state.data, profile)
      assert.equal(state.data[otherUrl], previous)
    }
    assert.deepEqual(state.subscriptions.map(item => item.id), ['sub', 'mrs'])
    profile.mrs_url = ''
    await state.load()
    assert.deepEqual(state.subscriptions.map(item => item.id), ['sub'])
  } finally {
    app.unmount()
    globalThis.fetch = originalFetch
    delete globalThis.document
    delete globalThis.window
  }
})

test('Studio refreshes the scope list on detail and save identity conflicts', async () => {
  const member = { user_id: 1, uid: 'first/+1', username: 'fixture', mode: 'inherit', enabled: true }
  const requests = []
  await withAdminView('MrsView', async (url, options) => {
    if (url.endsWith('/global')) return Response.json({ config: { builtin_provider: {} } })
    if (url.endsWith('/users')) return Response.json({ items: [member] })
    requests.push([url, options.method, options.body && JSON.parse(options.body)])
    if (member.uid === 'first/+1' || options.method === 'PUT') {
      member.uid = options.method === 'GET' ? 'second' : 'third'
      return Response.json({}, { status: 409 })
    }
    return Response.json({ ...member, updated_at: 0, override: {} })
  }, async state => {
    await state.switchScope(1)
    assert.equal(state.users[0].uid, 'second')
    assert.equal(state.selectedSummary, undefined)
    await state.switchScope(1)
    assert.equal(state.user.uid, 'second')
    await state.save()
    assert.equal(state.users[0].uid, 'third')
    assert.equal(state.user, undefined)
    assert.equal(state.saveBlocked, true)
    assert.equal(requests[0][0], '/api/v1/admin/mrs/users/1?expected_uid=first%2F%2B1')
    assert.equal(requests[1][0], '/api/v1/admin/mrs/users/1?expected_uid=second')
    assert.equal(requests[2][1], 'PUT')
    assert.equal(requests[2][2].expected_uid, 'second')
  })
})

test('global and user save paths retain conflicting drafts and never enable a disabled account', async () => {
  const { default: Editor } = await vite.ssrLoadModule('/src/views/MrsView.vue')
  const originalFetch = globalThis.fetch
  const window = Object.assign(new EventTarget(), { setTimeout: () => 0, clearTimeout() {} })
  Object.assign(globalThis, { window, document: new EventTarget() })
  let globalVersion = 7, userVersion = 3
  const writes = []
  const member = { user_id: 1, uid: 'member-fixture', username: 'fixture', enabled: true, mode: 'inherit', status: 'disabled' }
  globalThis.fetch = async (url, options) => {
    const path = new URL(url, 'https://example.invalid').pathname
    if (options.method === 'PUT') {
      const body = JSON.parse(options.body)
      writes.push(body)
      const global = path.endsWith('/global')
      if (body.expected_updated_at !== (global ? globalVersion : userVersion))
        return Response.json({ error: 'conflict' }, { status: 409 })
      return Response.json({ updated_at: global ? ++globalVersion : ++userVersion })
    }
    if (path.endsWith('/global')) return Response.json({ updated_at: globalVersion, panel_domain: 'panel.example',
      config: { proxy_providers: [], rule_providers: [], builtin_provider: { name: 'singplane_nodes', prefix: 'SingPlane' } } })
    if (path.endsWith('/users')) return Response.json({ items: [member] })
    return Response.json({ ...member, updated_at: userVersion, override: {} })
  }
  const app = createRenderer({
    createElement: () => ({}), insert() {}, remove() {}, parentNode() {}, nextSibling() {},
  }).createApp({ ...Editor, render: () => h('div') })
  app.provide(ssrContextKey, {})
  try {
    const state = app.mount({}).$.setupState
    await new Promise(resolve => setImmediate(resolve))
    state.global.panel_domain = 'draft.example'
    globalVersion++
    await state.save()
    assert.equal(writes[0].expected_updated_at, 7)
    assert.deepEqual(writes[0].config.builtin_provider, { name: 'singplane_nodes', prefix: 'SingPlane' })
    assert.equal(state.global.panel_domain, 'draft.example')
    assert.equal(state.saveBlocked, true)
    await state.save()
    assert.equal(writes.length, 1)
    await state.load()
    await state.save()
    assert.equal(state.global.updated_at, 9)
    state.scope = 'user'
    await state.selectUser(1)
    state.user.node_prefix = 'draft'
    userVersion++
    await state.save()
    assert.equal(state.user.node_prefix, 'draft')
    assert.equal(writes.at(-1).node_prefix, 'draft')
    assert.equal(state.saveBlocked, true)
    await state.selectUser(1, true)
    await state.save()
    assert.equal(writes.at(-1).enabled, false)
    assert.equal(state.user.updated_at, 5)
  } finally {
    app.unmount()
    globalThis.fetch = originalFetch
    delete globalThis.window
    delete globalThis.document
  }
})
