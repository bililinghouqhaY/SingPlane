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
const { buildEndpointPortChecklist, endpointBody, endpointDefaults } = await vite.ssrLoadModule('/src/lib/endpoints.ts')

test('port checklists distinguish direct NAT, managed TCP/UDP relays and manual Realm', () => {
  const nodes = [{ id: 1, code: 'tw1', name: '台湾' }, { id: 2, code: 'hk1', name: '香港' }]
  const endpoint = { ...endpointDefaults(), name: '测试线路', physical_node_id: 1, listen_port: 443, client_port: 1443 }
  function guide(changes) {
    const result = buildEndpointPortChecklist({ ...endpoint, ...changes }, nodes)
    assert.ok(result.copyText.startsWith('测试线路 · 防火墙 / NAT 端口放行指引'))
    for (const [index, step] of result.steps.entries()) {
      assert.ok(result.copyText.includes(`${index + 1}. ${step.node}\n${step.action}\n${step.detail}`))
    }
    return result.steps
  }
  const direct = guide({})
  assert.equal(direct.length, 1)
  assert.equal(direct[0].node, '落地节点 · TW1 · 台湾')
  assert.match(direct[0].action, /入站 443\/TCP/)
  assert.match(direct[0].detail, /外网 1443\/TCP → 本机 443\/TCP/)
  for (const [protocol, transport] of [['vless', 'TCP'], ['anytls', 'TCP'], ['hysteria2', 'UDP']]) {
    const steps = guide({ protocol, relay_node_id: 2, relay_managed: 1, relay_target_port: 8443 })
    assert.deepEqual(steps.map(step => step.node), ['中转节点 · HK1 · 香港', '落地节点 · TW1 · 台湾'])
    assert.ok(steps[0].action.includes('1443/' + transport))
    assert.match(steps[0].detail, /sing-box.*1 分钟.*无需安装 Realm/)
    assert.ok(steps[1].action.includes('443/' + transport))
    assert.ok(steps[1].detail.includes(`外网 8443/${transport} → 本机 443/${transport}`))
  }
  const fallback = guide({ relay_node_id: 2, relay_managed: true, relay_target_port: 0 })
  assert.match(fallback[1].detail, /外网 443\/TCP/)
  const natRelay = { relay_node_id: 2, client_port: 59425, relay_listen_port: 8444, relay_target_port: 53711 }
  for (const [protocol, transport] of [['vless', 'TCP'], ['hysteria2', 'UDP']]) {
    const [relay, landing] = guide({ ...natRelay, protocol, relay_managed: true })
    assert.ok(relay.action.includes(`入站 8444/${transport}`))
    assert.ok(relay.detail.includes(`客户端入口 59425/${transport} → 中转机本地 8444/${transport}`))
    assert.ok(landing.detail.includes(`外网 53711/${transport} → 本机 443/${transport}`))
  }
  const [realm] = guide({ ...natRelay, relay_managed: false })
  assert.match(realm.action, /入站 8444\/TCP/)
  assert.match(realm.detail, /客户端入口 59425\/TCP → 中转机本地 8444\/TCP/)
  assert.match(realm.detail, /Realm.*0\.0\.0\.0:8444 → 落地IP:外网端口/)
  const manual = guide({ relay_node_id: 2, relay_managed: 0, relay_target_port: 9443 })
  assert.equal(manual.length, 2)
  assert.match(manual[0].action, /入站 1443\/TCP/)
  assert.match(manual[0].detail, /Realm.*0\.0\.0\.0:1443 → 落地IP:外网端口/)
  assert.match(manual[1].action, /入站 443\/TCP/)
  assert.doesNotMatch(manual[1].detail, /9443/)
})

test('managed relay fields normalize SQLite flags, legacy rows and direct routes', () => {
  const defaults = endpointDefaults()
  const { relay_managed, relay_listen_port, relay_target_host, relay_target_port, ...legacy } = defaults
  assert.deepEqual([relay_managed, relay_listen_port, relay_target_host, relay_target_port], [false, 0, '', 0])
  assert.deepEqual(endpointBody({ ...legacy, relay_node_id: 2 }), { ...defaults, relay_node_id: 2 })
  const row = { ...defaults, relay_node_id: 2, relay_listen_port: 8444, relay_target_host: ' nat.example ', relay_target_port: 8443 }
  for (const flag of [0, 1, false, true]) {
    assert.deepEqual(endpointBody({ ...row, relay_managed: flag }), {
      ...row, relay_managed: Boolean(flag), relay_target_host: 'nat.example',
    })
  }
  assert.deepEqual(endpointBody({ ...row, relay_managed: 1, relay_node_id: null }), defaults)
})

test('managed relay editor previews the transport and effective NAT destination', async () => {
  const { default: Editor } = await vite.ssrLoadModule('/src/components/EndpointEditor.vue')
  const nodes = [{ id: 1, code: 'tw1' }, { id: 2, code: 'hk1' }]
  const row = { ...endpointDefaults(), physical_node_id: 1, relay_node_id: 2, relay_managed: 1,
    client_host: 'relay.example', client_port: 1443, relay_target_host: '2001:db8::1' }
  async function render(overrides) {
    const context = {}
    await renderToString(createSSRApp(Editor, { nodes, row: { ...row, ...overrides } }), context)
    return context.teleports.body
  }
  for (const [protocol, port, expected] of [
    ['vless', 0, 'TCP）→ [2001:db8::1]:443'],
    ['anytls', 9443, 'TCP）→ [2001:db8::1]:9443'],
    ['hysteria2', 8443, 'UDP）→ [2001:db8::1]:8443'],
  ]) {
    assert.ok((await render({ protocol, relay_target_port: port })).includes(
      '客户端 → relay.example:1443 → HK1:1443（自动转发 ' + expected + ' → TW1:443'))
  }
  const forwarded = await render({ client_port: 59425, relay_listen_port: 8444, relay_target_port: 53711 })
  assert.ok(forwarded.includes('relay.example:59425 → HK1:8444（自动转发 TCP）→ [2001:db8::1]:53711'))
  const manual = await render({ relay_managed: 0 })
  assert.match(manual, /启用由中转节点 sing-box 自动转发/)
  assert.doesNotMatch(manual, /转发链路/)
  assert.doesNotMatch(await render({ relay_node_id: null }), /中转节点自动转发/)
})

async function withAdminView(view, fetch, check, props = {}) {
  const { default: component } = await vite.ssrLoadModule('/src/views/' + view + '.vue')
  const originalFetch = globalThis.fetch
  const window = Object.assign(new EventTarget(), {
    confirm: () => true, location: { origin: 'https://example.invalid' },
    setTimeout: () => 0, setInterval: () => 0, clearInterval() {},
  })
  Object.assign(globalThis, { fetch, window, document: new EventTarget() })
  const app = createRenderer({
    createElement: () => ({}), insert() {}, remove() {}, parentNode() {}, nextSibling() {},
  }).createApp({ ...component, render: () => h('div') }, props)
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

test('unbanning sends the displayed version and refreshes a stale ban without deleting its replacement', async () => {
  const path = '/api/v1/admin/security/bans/8'
  const deletes = []
  let ban = { id: 8, version: 'old/+1', ip_masked: '192.0.2.x', expires_at: 0 }
  await withAdminView('SecurityView', async (url, options) => {
    if (options.method === 'DELETE') {
      deletes.push(url)
      if (deletes.length === 1) {
        ban = { ...ban, version: 'new' }
        return Response.json({}, { status: 409 })
      }
      ban = null
      return Response.json({})
    }
    if (url.endsWith('/overview')) return Response.json({ bans: ban ? [ban] : [] })
    return Response.json({})
  }, async state => {
    state.tab = 'bans'
    await new Promise(resolve => setImmediate(resolve))
    await state.removeBan(state.activeBans[0])
    assert.deepEqual(deletes, [path + '?expected_version=old%2F%2B1'])
    assert.equal(state.activeBans[0].version, 'new')
    assert.equal(notice.value.error, true)
    assert.match(notice.value.message, /封禁记录已变化，已自动刷新/)
    await state.removeBan(state.activeBans[0])
    assert.deepEqual(state.activeBans, [])
    ban = { id: 8, ip_masked: '192.0.2.x', expires_at: 0 }
    await state.load()
    await state.removeBan(state.activeBans[0])
    assert.deepEqual(deletes.slice(1), [path + '?expected_version=new', path])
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

test('node retirement can be cancelled and force deletion requires explicit confirmation', async () => {
  const node = { id: 3, code: 'edge-1', name: 'Edge' }
  const path = '/api/v1/admin/nodes/3'
  const writes = []
  await withAdminView('NodesView', async (url, options) => {
    if (options.method === 'GET') return Response.json({ items: [node] })
    writes.push([options.method, url])
    return Response.json({ retiring: url === path })
  }, async state => {
    const flush = () => new Promise(resolve => setImmediate(resolve))
    globalThis.confirm = () => true
    try {
      state.act(node, true)
      await flush()
    } finally {
      delete globalThis.confirm
    }
    assert.match(state.retireBanner, /安全退役/)
    state.cancelRetire(node)
    await flush()
    assert.equal(state.retireBanner, '')
    state.openForceRetire(node)
    state.submitForceRetire()
    assert.deepEqual(writes, [['DELETE', path], ['POST', path + '/cancel-retire']])
    state.forceRetireConfirmed = true
    state.submitForceRetire()
    await flush()
    assert.deepEqual(writes.at(-1), ['DELETE', path + '?force=1'])
    assert.equal(state.forceRetireNode, null)
  })
})

test('Standard Subscription Studio scopes its snapshot, loads the displayed UID and redacts its preview', async () => {
  const base = '/api/v1/admin/sub-config'
  const member = { user_id: 2, uid: 'fixture/+2', username: 'fixture', mode: 'inherit', node_prefix: 'Edge' }
  const requests = []
  await withAdminView('MrsView', async (url, options) => {
    requests.push([url, options.method, options.body && JSON.parse(options.body)])
    if (url === base + '/global') return Response.json({ config: { builtin_provider: {} } })
    if (url === base + '/users') return Response.json({ items: [member] })
    if (url === base + '/users/2?expected_uid=fixture%2F%2B2') return Response.json({ ...member, override: {} })
    if (url === base + '/preview') return Response.json({ yaml: 'proxies: [{name: node, type: direct, credential: private-fixture}]' })
    if (url === '/api/v1/admin/backups/snapshots') return Response.json({})
    throw new Error('Unexpected request ' + url)
  }, async state => {
    await state.saveSnapshot()
    assert.deepEqual(requests.at(-1), ['/api/v1/admin/backups/snapshots', 'POST', { label: '标准订阅 快照', scope: 'sub' }])
    await state.switchScope(2)
    assert.equal(state.user.uid, member.uid)
    await state.showPreview()
    const [url, method, payload] = requests.at(-1)
    assert.deepEqual([url, method], [base + '/preview', 'POST'])
    assert.equal(payload.expected_uid, member.uid)
    assert.equal(payload.node_prefix, 'Edge')
    assert.equal(payload.redact_token, true)
    assert.doesNotMatch(state.preview.yaml, /private-fixture/)
  }, { variant: 'sub' })
})

test('snapshot download rejects a short passphrase and clears secrets when the session ends', async () => {
  const requests = []
  await withAdminView('BackupsView', async url => {
    requests.push(url)
    return Response.json({ items: [] })
  }, async state => {
    assert.deepEqual(state.restoreScopes('sub'), ['sub'])
    state.exportPass = 'short'
    state.openAction({ id: 3, scope: 'sub' }, 'download')
    assert.equal(state.snapshotDownloadPass, 'short')
    await state.applyAction()
    assert.deepEqual(requests, ['/api/v1/admin/backups/snapshots'])
    window.dispatchEvent(new Event('singplane-session-ended'))
    assert.equal(state.pending, undefined)
    assert.equal(state.exportPass, '')
    assert.equal(state.snapshotDownloadPass, '')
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

test('provider and rule-provider overrides display the effective per-user enabled state', async () => {
  const item = { name: 'feed', enabled: true, url: 'https://example.invalid/feed' }
  for (const [component, props] of [
    ['MrsProvidersTab', { proxyProviders: [item], globalProxyProviders: [item], customProxies: [] }],
    ['MrsRuleProvidersTab', { providers: [item], globalProviders: [item] }],
  ]) {
    const { default: Editor } = await vite.ssrLoadModule('/src/components/mrs/' + component + '.vue')
    for (const disabled of [false, true]) {
      const html = await renderToString(createSSRApp(Editor, {
        ...props, mode: 'user', disabledProviders: disabled ? [item.name] : [],
      }))
      const toggle = html.match(/<input type="checkbox"[^>]*>启用<\/label>/)?.[0]
      assert.ok(toggle, component)
      assert.equal(toggle.includes(' checked'), !disabled, component)
    }
  }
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
    profile.sub_enabled = false
    await state.load()
    assert.equal(state.subscriptions[0].disabled, true)
    assert.deepEqual(state.qrTargets(profile).map(target => target.id), ['mrs'])
    const writeCount = writes.length
    await state.rotate('sub')
    assert.equal(writes.length, writeCount)
    state.subscriptionAction('sub', 'reveal')
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(state.revealed, undefined)
    assert.match(notice.value.message, /标准订阅已由管理员停用/)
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

test('new VLESS endpoints use the configured SNI and matching Reality handshake server', () => {
  const defaults = endpointDefaults()
  assert.equal(defaults.tls_sni, 'www.cloudflare.com')
  assert.equal(defaults.reality_handshake_server, defaults.tls_sni)
})

const { inferNodeHost, suggestFreePort, suggestEndpointMeta } = await vite.ssrLoadModule('/src/lib/endpoints.ts')
const wizardNodes = [{ id: 1, code: 'TW1', name: '台湾' }, { id: 2, code: 'JP1', name: '日本' }]

test('host suggestions prioritize direct, relay entry, relay target, then an inferred DNS suffix', () => {
  const [node] = wizardNodes
  const rows = [
    { physical_node_id: 9, relay_node_id: null, client_host: '192.0.2.1' },
    { physical_node_id: 1, relay_node_id: 2, client_host: 'jp1.nodes.example.net', relay_target_host: 'target.example' },
    { physical_node_id: 2, relay_node_id: 1, client_host: 'entry.example' },
    { physical_node_id: 1, relay_node_id: null, client_host: 'direct.example' },
  ]
  assert.equal(inferNodeHost(node, rows), 'direct.example')
  rows.pop()
  assert.equal(inferNodeHost(node, rows), 'entry.example')
  rows.pop()
  assert.equal(inferNodeHost(node, rows), 'target.example')
  delete rows[1].relay_target_host
  assert.equal(inferNodeHost(node, rows), 'tw1.nodes.example.net')
  rows.pop()
  assert.equal(inferNodeHost(node, rows), '')
})

test('port suggestions check landing and effective managed relay listeners by node and transport', () => {
  const base = { ...endpointDefaults(), physical_node_id: 2 }
  const rows = [
    { ...base, physical_node_id: 1, listen_port: 8443 },
    { ...base, relay_node_id: 1, relay_managed: 1, relay_listen_port: 8444, client_port: 9000 },
    { ...base, relay_node_id: 1, relay_managed: true, relay_listen_port: 0, client_port: 8445, protocol: 'anytls' },
    { ...base, listen_port: 8446 },
    { ...base, relay_node_id: 1, relay_managed: false, client_port: 8446 },
    { ...base, physical_node_id: 1, listen_port: 8446, protocol: 'hysteria2' },
    { ...base, physical_node_id: 1, listen_port: 65000 },
  ]
  assert.equal(suggestFreePort(1, 'vless', rows, 8443), 8446)
  assert.equal(suggestFreePort(1, 'anytls', rows, 8443), 8446)
  assert.equal(suggestFreePort(1, 'hysteria2', rows, 8443), 8443)
  assert.equal(suggestFreePort(1, 'vless', rows, 9000), 9000)
  assert.equal(suggestFreePort(1, 'vless', rows, 80000), 1024)
  assert.equal(suggestFreePort(1, 'vless', rows, 443), 1024)
})

test('suggested names are global while inbound tags and suffixes are unique on the landing node', () => {
  const [landing, relay] = wizardNodes
  for (const [via, name, base, second, third, fourth] of [
    [null, '台湾直连', 'direct', 'direct2', 'direct3', 'direct4'],
    [relay, '台湾中转(JP1)', 'jp1', 'jp1-2', 'jp1-3', 'jp1-4'],
  ]) {
    const rows = [
      { name, physical_node_id: 2, tag_suffix: fourth, inbound_tag: 'in-tw1-' + fourth },
      { name: name + '-2', physical_node_id: 1, tag_suffix: base, inbound_tag: 'other' },
      { name: 'other', physical_node_id: 1, tag_suffix: third, inbound_tag: 'in-tw1-' + second },
    ]
    assert.deepEqual(suggestEndpointMeta(landing, via, 'vless', rows), {
      name: name + '-3', tag_suffix: fourth, inbound_tag: 'in-tw1-' + fourth,
    })
  }
})

test('wizard uses topology hints and creates each protocol with clean credentials and an immediate saved event', async t => {
  const { default: Wizard } = await vite.ssrLoadModule('/src/components/EndpointWizardModal.vue')
  const endpoints = wizardNodes.map(n => ({
    ...endpointDefaults(), physical_node_id: n.id, client_host: n.code.toLowerCase() + '.example.com', listen_port: 8443,
  }))
  for (const protocol of ['vless', 'hysteria2', 'anytls']) {
    await t.test(protocol, async t => {
      const relay = protocol !== 'vless'
      const events = [], bodies = [], tools = []
      t.mock.method(globalThis, 'fetch', async (url, options) => {
        assert.equal(options.method, 'POST')
        if (url.endsWith('/generate-reality')) {
          tools.push('reality')
          return Response.json({ public_key: 'public', private_key: 'private', short_id: 'short' })
        }
        if (url.endsWith('/generate-hy2-cert')) {
          tools.push(JSON.parse(options.body).sni)
          return Response.json({ sni: 'custom.example', tls_cert_pem: 'cert', tls_key_pem: 'key' })
        }
        assert.equal(url, '/api/v1/admin/endpoints')
        const body = JSON.parse(options.body)
        bodies.push(body)
        return bodies.length === 1 ? Response.json({ error: 'retry' }, { status: 503 }) : Response.json(body)
      })
      globalThis.window = { setTimeout: () => 0 }
      const props = { nodes: wizardNodes, endpoints, initialPhysicalNodeId: 1, initialRelayNodeId: relay ? 2 : null,
        onSaved: checklist => events.push(checklist) }
      const context = {}
      await renderToString(createSSRApp(Wizard, props), context)
      assert.match(context.teleports.body, /已按拓扑连线自动预选/)
      const app = createRenderer({
        createElement: () => ({}), insert() {}, remove() {}, parentNode() {}, nextSibling() {},
      }).createApp({ ...Wizard, render: () => h('div') }, props)
      app.provide(ssrContextKey, {})
      try {
        const state = app.mount({}).$.setupState
        assert.equal(state.isRelay, relay)
        state.advance()
        assert.equal(state.step, 2)
        state.form.protocol = protocol
        if (relay) state.sni = 'custom.example'
        state.advance()
        assert.equal(state.step, 3)
        assert.equal(state.draft.client_host, (relay ? 'jp1' : 'tw1') + '.example.com')
        assert.equal(state.draft.listen_port, protocol === 'hysteria2' ? 8443 : 8444)
        assert.equal(state.draft.client_port, relay ? 8447 : state.draft.listen_port)
        state.listenPort = 52000
        if (relay) {
          state.relayNat = true
          state.landingNat = true
          state.relayListenPort = 53000
          state.targetPort = 54000
          assert.equal(state.draft.relay_target_host, 'tw1.example.com')
        } else {
          assert.equal(state.draft.client_port, 52000)
          state.directNat = true
        }
        state.clientPort = 55000
        state.name = '自定义线路'
        state.advance()
        assert.equal(state.step, 4)
        await state.advance()
        assert.equal(state.saved, null)
        await Promise.all([state.advance(), state.advance()])
        await state.advance()
        assert.equal(bodies.length, 2)
        assert.deepEqual(bodies[0], bodies[1])
        assert.deepEqual(tools, [relay ? 'custom.example' : 'reality'])
        const body = bodies[1]
        assert.equal(body.name, '自定义线路')
        assert.equal(body.allow_gold, true)
        assert.equal(body.client_port, 55000)
        assert.equal(body.listen_port, 52000)
        assert.equal(body.relay_managed, relay)
        assert.equal(body.relay_listen_port, relay ? 53000 : 0)
        assert.equal(body.relay_target_port, relay ? 54000 : 0)
        assert.equal(body.reality_private_key, relay ? '' : 'private')
        assert.equal(body.reality_handshake_server, relay ? '' : 'www.cloudflare.com')
        assert.equal(body.tls_key_pem, relay ? 'key' : '')
        assert.equal(body.tls_alpn, protocol === 'hysteria2' ? 'h3' : '')
        assert.equal(Boolean(body.anytls_padding_scheme), protocol === 'anytls')
        assert.deepEqual(events, [buildEndpointPortChecklist(body, wizardNodes)])
        assert.deepEqual(state.saved, events[0])
      } finally {
        app.unmount()
        notice.value = null
        delete globalThis.window
      }
    })
  }
})
