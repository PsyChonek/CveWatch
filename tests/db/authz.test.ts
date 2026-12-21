import { eq } from 'drizzle-orm'
import { beforeAll, describe, expect, it } from 'vitest'
import { schema, useDb } from '../../server/utils/db'

// Runs against a live server with NUXT_PUBLIC_DEV_LOGIN=true (dev or CI):
//   CVEWATCH_TEST_URL=http://localhost:3000 pnpm test:db
const base = process.env.CVEWATCH_TEST_URL
const run = base ? describe : describe.skip

// The server rate-limits per client address (nuxt-security: 20 sign-ins and 20 token
// requests per 5 minutes, 300 other requests). A real user is behind the proxy with an
// address of their own, so every test user gets one too, and the suite's total request
// count never meets a per-address limit.
const clientAddress = new Map<string, string>()
function addressOf(key: string | null): Record<string, string> {
  key ??= 'anonymous'
  if (!clientAddress.has(key)) clientAddress.set(key, `198.51.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 254) + 1}`)
  return { 'x-forwarded-for': clientAddress.get(key)! }
}

async function login(name: string): Promise<string> {
  const res = await fetch(`${base}/auth/dev?name=${name}`, { redirect: 'manual', headers: addressOf(`login-${name}`) })
  const cookie = res.headers.getSetCookie().find(c => c.startsWith('cvewatch-session='))
  if (!cookie) throw new Error(`dev login failed for ${name}: ${res.status}`)
  return cookie.split(';')[0]!
}

function api(cookie: string | null, path: string, init: RequestInit = {}) {
  return fetch(`${base}${path}`, {
    ...init,
    redirect: 'manual',
    headers: {
      'content-type': 'application/json',
      'origin': base!,
      ...(cookie ? { cookie } : {}),
      ...addressOf(cookie),
      ...(init.headers as Record<string, string> | undefined),
    },
  })
}

const watchBody = (channelIds: string[], routes: unknown[] = []) => JSON.stringify({
  name: 'authz test',
  enabled: false,
  rules: [{ type: 'keyword', value: 'keycloak' }],
  filters: { minCvss: null, includeUnscored: true, kevOnly: false, minEpss: null, exclude: [], notifyKev: true, notifyReleases: true, networkOnly: false, noPrivileges: false, noUserInteraction: false },
  mode: 'instant',
  digestHour: 7,
  channelIds,
  routes,
})

run('two-account authorization', () => {
  const aliceLogin = `alice-${Date.now()}`
  let alice: string
  let bob: string
  let watchId: string
  let channelId: string

  beforeAll(async () => {
    alice = await login(aliceLogin)
    bob = await login(`bob-${Date.now()}`)
    const channel = await api(alice, '/api/channels', { method: 'POST', body: JSON.stringify({ type: 'slack', name: 'A', url: 'https://hooks.slack.com/services/T000/B000/xyz' }) })
    expect(channel.status).toBe(201)
    channelId = (await channel.json()).id
    const watch = await api(alice, '/api/watches', { method: 'POST', body: watchBody([channelId]) })
    expect(watch.status).toBe(201)
    watchId = (await watch.json()).id
  })

  it('rejects anonymous access to owned resources', async () => {
    for (const path of ['/api/watches', `/api/watches/${watchId}`, '/api/channels', '/api/team-stats', '/api/inventory', '/api/account', '/api/account/export']) {
      expect((await api(null, path)).status, path).toBe(401)
    }
  })

  it('hides another user\'s watch from read, update and delete', async () => {
    expect((await api(bob, `/api/watches/${watchId}`)).status).toBe(404)
    expect((await api(bob, `/api/watches/${watchId}/alerts`)).status).toBe(404)
    expect((await api(bob, `/api/watches/${watchId}`, { method: 'PUT', body: watchBody([]) })).status).toBe(404)
    expect((await api(bob, `/api/watches/${watchId}`, { method: 'DELETE' })).status).toBe(404)
    const list = await (await api(bob, '/api/watches')).json() as { id: string }[]
    expect(list.some(w => w.id === watchId)).toBe(false)
    expect((await api(alice, `/api/watches/${watchId}`)).status).toBe(200)
  })

  it('hides another user\'s channel from read, update, test and delete', async () => {
    const list = await (await api(bob, '/api/channels')).json() as { id: string }[]
    expect(list.some(c => c.id === channelId)).toBe(false)
    expect((await api(bob, `/api/channels/${channelId}`, { method: 'PATCH', body: JSON.stringify({ name: 'x' }) })).status).toBe(404)
    expect((await api(bob, `/api/channels/${channelId}/test`, { method: 'POST' })).status).toBe(404)
    // A body that would not validate still gets the 404: ownership is checked first.
    expect((await api(bob, `/api/channels/${channelId}/test`, { method: 'POST', body: JSON.stringify({ template: '{{nope}}' }) })).status).toBe(404)
    expect((await api(bob, `/api/channels/${channelId}/test-checkin`, { method: 'POST', body: JSON.stringify({ sample: 'busy' }) })).status).toBe(404)
    expect((await api(bob, `/api/channels/${channelId}`, { method: 'PATCH', body: JSON.stringify({ checkinTemplate: 'mine {{alerts}}' }) })).status).toBe(404)
    expect((await api(bob, `/api/channels/${channelId}`, { method: 'PATCH', body: JSON.stringify({ template: 'mine {{id}}' }) })).status).toBe(404)
    expect((await api(bob, `/api/channels/${channelId}`, { method: 'DELETE' })).status).toBe(404)
  })

  it('keeps another user\'s watches and channels out of the team statistics', async () => {
    const mine = await (await api(alice, '/api/team-stats?within=7d')).json() as { watches: { id: string }[], channels: { id: string }[] }
    expect(mine.watches.some(w => w.id === watchId)).toBe(true)
    expect(mine.channels.some(c => c.id === channelId)).toBe(true)
    const theirs = await (await api(bob, '/api/team-stats?within=7d')).json() as { watches: { id: string }[], channels: { id: string }[] }
    expect(theirs.watches.some(w => w.id === watchId)).toBe(false)
    expect(theirs.channels.some(c => c.id === channelId)).toBe(false)
    expect((await api(alice, '/api/team-stats?within=5y')).status).toBe(400)
  })

  it('stores a channel\'s default text for its owner and refuses a broken one', async () => {
    expect((await api(alice, `/api/channels/${channelId}`, { method: 'PATCH', body: JSON.stringify({ template: '{{#kev}}open' }) })).status).toBe(400)
    expect((await api(alice, `/api/channels/${channelId}`, { method: 'PATCH', body: JSON.stringify({ template: '<b>{{link}}</b> {{title}}' }) })).status).toBe(200)
    const mine = await (await api(alice, '/api/channels')).json() as { id: string, template: string | null }[]
    expect(mine.find(c => c.id === channelId)?.template).toBe('<b>{{link}}</b> {{title}}')
    expect((await api(alice, `/api/channels/${channelId}`, { method: 'PATCH', body: JSON.stringify({ template: null }) })).status).toBe(200)
    // The check-in text has its own placeholders: an alert one is a typo there.
    expect((await api(alice, `/api/channels/${channelId}`, { method: 'PATCH', body: JSON.stringify({ checkinTemplate: '{{title}}' }) })).status).toBe(400)
    expect((await api(alice, `/api/channels/${channelId}`, { method: 'PATCH', body: JSON.stringify({ checkinTemplate: '{{alertsText}}{{#quiet}} quiet{{/quiet}}' }) })).status).toBe(200)
    expect((await api(alice, `/api/channels/${channelId}`, { method: 'PATCH', body: JSON.stringify({ checkinTemplate: null }) })).status).toBe(200)
  })

  it('keeps inventory items with their team', async () => {
    const add = (cookie: string, items: unknown[]) => api(cookie, '/api/inventory', { method: 'POST', body: JSON.stringify({ items }) })
    const created = await add(alice, [
      { kind: 'product', vendor: 'Keycloak', product: 'Keycloak', versions: ['26.0.5'], note: 'alice secret note' },
      { kind: 'package', ecosystem: 'npm', name: 'lodash' },
    ])
    expect(created.status).toBe(201)
    const { ids } = await created.json() as { ids: string[] }
    expect(ids).toHaveLength(2)
    // The same product again (spelled differently) is skipped, not doubled.
    expect(await (await add(alice, [{ kind: 'product', vendor: 'keycloak', product: 'KEYCLOAK' }])).json()).toMatchObject({ added: 0, skipped: 1 })

    const theirs = await (await api(bob, '/api/inventory')).text()
    expect(theirs).not.toContain('alice secret note')
    for (const id of ids) {
      expect((await api(bob, `/api/inventory/${id}`, { method: 'PATCH', body: JSON.stringify({ note: 'bob was here' }) })).status).toBe(404)
      expect((await api(bob, `/api/inventory/${id}`, { method: 'DELETE' })).status).toBe(404)
    }
    expect((await api(bob, '/api/inventory/not-a-uuid', { method: 'DELETE' })).status).toBe(404)
    expect((await api(null, `/api/inventory/${ids[0]}`, { method: 'DELETE' })).status).toBe(401)

    // Alice sees her items with the watch that covers them (her watch has a keycloak keyword).
    const mine = await (await api(alice, '/api/inventory')).json() as { id: string, note: string | null, watches: { id: string }[] }[]
    const keycloak = mine.find(i => i.id === ids[0])
    expect(keycloak?.note).toBe('alice secret note')
    expect(keycloak?.watches.map(w => w.id)).toContain(watchId)
    expect((await api(alice, `/api/inventory/${ids[0]}`, { method: 'PATCH', body: JSON.stringify({ versions: ['latest'] }) })).status).toBe(400)
    expect((await api(alice, `/api/inventory/${ids[0]}`, { method: 'PATCH', body: JSON.stringify({ versions: ['26.1.0'] }) })).status).toBe(200)
    expect((await api(alice, `/api/inventory/${ids[1]}`, { method: 'DELETE' })).status).toBe(204)
  })

  it('refuses to attach another user\'s channel to a watch', async () => {
    expect((await api(bob, '/api/watches', { method: 'POST', body: watchBody([channelId]) })).status).toBe(422)
  })

  it('keeps channel routes with their owner and refuses routes to channels the watch does not link', async () => {
    const route = { channelId, conditions: [{ field: 'severity', op: 'gte', value: 'high' }], template: 'secret route text {{id}}' }
    const saved = await api(alice, `/api/watches/${watchId}`, { method: 'PUT', body: watchBody([channelId], [route]) })
    expect(saved.status).toBe(200)
    const read = await (await api(alice, `/api/watches/${watchId}`)).json() as { routes: { channelId: string, template: string | null }[] }
    expect(read.routes).toEqual([expect.objectContaining({ channelId, template: 'secret route text {{id}}' })])
    // Bob can neither read the routes nor overwrite them.
    expect((await api(bob, `/api/watches/${watchId}`, { method: 'PUT', body: watchBody([], [route]) })).status).toBe(404)
    const bobList = await (await api(bob, '/api/watches')).text()
    expect(bobList).not.toContain('secret route text')
    expect((await api(alice, `/api/watches/${watchId}/alerts`)).status).toBe(200)

    // A route for a channel the watch does not link is a validation error (400); linking someone else's channel is 422. Neither is stored.
    const bobChannel = await api(bob, '/api/channels', { method: 'POST', body: JSON.stringify({ type: 'slack', name: 'B', url: 'https://hooks.slack.com/services/T111/B111/abc' }) })
    expect(bobChannel.status).toBe(201)
    const bobChannelId = (await bobChannel.json()).id as string
    const foreign = { channelId: bobChannelId, conditions: [], template: 'hijack {{id}}' }
    expect((await api(alice, `/api/watches/${watchId}`, { method: 'PUT', body: watchBody([channelId], [foreign]) })).status).toBe(400)
    expect((await api(alice, `/api/watches/${watchId}`, { method: 'PUT', body: watchBody([channelId, bobChannelId], [foreign]) })).status).toBe(422)
    const after = await (await api(alice, `/api/watches/${watchId}`)).json() as { routes: { channelId: string }[] }
    expect(after.routes.map(r => r.channelId)).toEqual([channelId])
    const unlinked = { channelId: crypto.randomUUID(), conditions: [], template: null }
    expect((await api(alice, `/api/watches/${watchId}`, { method: 'PUT', body: watchBody([channelId], [unlinked]) })).status).toBe(400)
    // An unknown placeholder is refused at save, not turned into a silently empty message.
    expect((await api(alice, `/api/watches/${watchId}`, { method: 'PUT', body: watchBody([channelId], [{ channelId, conditions: [], template: '{{nope}}' }]) })).status).toBe(400)
  })

  it('blocks cross-site mutations', async () => {
    const res = await api(alice, `/api/watches/${watchId}`, { method: 'DELETE', headers: { origin: 'https://evil.example' } })
    expect(res.status).toBe(403)
    // A forwarded host from the client must not make a foreign origin look like ours.
    const spoofed = await api(alice, `/api/watches/${watchId}`, { method: 'DELETE', headers: { 'origin': 'https://evil.example', 'x-forwarded-host': 'evil.example' } })
    expect(spoofed.status).toBe(403)
  })

  it('renames only the caller and keeps the chosen name across sign-ins', async () => {
    const aliceName = `alice-renamed-${Date.now()}`
    expect((await api(null, '/api/account', { method: 'PATCH', body: JSON.stringify({ name: 'x' }) })).status).toBe(401)
    expect((await api(alice, '/api/account', { method: 'PATCH', body: JSON.stringify({ name: 'x' }), headers: { origin: 'https://evil.example' } })).status).toBe(403)
    expect((await api(alice, '/api/account', { method: 'PATCH', body: JSON.stringify({ name: '   ' }) })).status).toBe(400)
    expect((await api(alice, '/api/account', { method: 'PATCH', body: JSON.stringify({ name: 'a'.repeat(65) }) })).status).toBe(400)
    const renamed = await api(alice, '/api/account', { method: 'PATCH', body: JSON.stringify({ name: ` ${aliceName} ` }) })
    expect(renamed.status).toBe(200)
    expect((await (await api(alice, '/api/account')).json()).name).toBe(aliceName)
    expect((await (await api(bob, '/api/account')).json()).name).not.toBe(aliceName)
    // The dev login sends its own name on every sign-in; the chosen one stays.
    const again = await login(aliceLogin)
    expect((await (await api(again, '/api/account')).json()).name).toBe(aliceName)
  })

  it('starts and removes a GitHub link only for the caller', async () => {
    expect((await api(null, '/api/account/github', { method: 'POST' })).status).toBe(401)
    expect((await api(null, '/api/account/github', { method: 'DELETE' })).status).toBe(401)
    expect((await api(alice, '/api/account/github', { method: 'POST', headers: { origin: 'https://evil.example' } })).status).toBe(403)
    // 404 when the instance has no GitHub OAuth app; otherwise the link cookie for the callback.
    const start = await api(alice, '/api/account/github', { method: 'POST' })
    expect([200, 404]).toContain(start.status)
    if (start.status === 200) {
      const cookie = start.headers.getSetCookie().find(c => c.startsWith('cvewatch-link-github='))
      expect(cookie).toMatch(/HttpOnly/i)
      expect(cookie).toMatch(/Path=\/auth\/github/i)
    }
    expect((await api(alice, '/api/account/github', { method: 'DELETE' })).status).toBe(204)
    expect((await (await api(alice, '/api/account')).json()).githubLinked).toBe(false)
  })

  it('never returns channel secrets', async () => {
    const text = await (await api(alice, '/api/channels')).text()
    expect(text).not.toContain('hooks.slack.com/services/T000')
    const exported = await (await api(alice, '/api/account/export')).text()
    expect(exported).not.toContain('hooks.slack.com/services/T000')
  })

  it('deletes everything with the account', async () => {
    expect((await api(alice, '/api/account', { method: 'DELETE' })).status).toBe(204)
    expect((await api(alice, '/api/watches')).status).toBe(401)
    await api(bob, '/api/account', { method: 'DELETE' })
  })
})

// Personal access tokens and the stable /api/v1. Token values never appear in a URL or a
// log; here they ride in the Authorization header only.
const hasDb = Boolean(process.env.NUXT_DATABASE_URL || process.env.DATABASE_URL)

function v1(token: string | null, path: string, init: RequestInit = {}) {
  return fetch(`${base}${path}`, {
    ...init,
    redirect: 'manual',
    headers: {
      'content-type': 'application/json',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...addressOf(token),
      ...(init.headers as Record<string, string> | undefined),
    },
  })
}

async function newToken(cookie: string, body: { name: string, scopes: string[], expiresInDays?: number | null }) {
  const res = await api(cookie, '/api/tokens', { method: 'POST', body: JSON.stringify(body) })
  expect(res.status).toBe(201)
  return await res.json() as { id: string, token: string, prefix: string, scopes: string[], expiresAt: string | null }
}

async function usage(token: string) {
  return await (await v1(token, '/api/v1/account/usage')).json() as {
    plan: string
    limits: Record<string, number>
    usage: Record<string, number>
    tokens: { active: number, limit: number }
  }
}

run('API tokens and /api/v1', () => {
  let alice: string
  let bob: string
  let aliceRead: Awaited<ReturnType<typeof newToken>>
  let aliceWrite: Awaited<ReturnType<typeof newToken>>
  let bobRead: Awaited<ReturnType<typeof newToken>>
  let bobWrite: Awaited<ReturnType<typeof newToken>>
  let watchId: string

  beforeAll(async () => {
    alice = await login(`tokalice-${Date.now()}`)
    bob = await login(`tokbob-${Date.now()}`)
    aliceRead = await newToken(alice, { name: 'a read', scopes: ['read'] })
    aliceWrite = await newToken(alice, { name: 'a write', scopes: ['write'] })
    bobRead = await newToken(bob, { name: 'b read', scopes: ['read'] })
    bobWrite = await newToken(bob, { name: 'b write', scopes: ['write'] })
    const watch = await v1(aliceWrite.token, '/api/v1/watches', { method: 'POST', body: watchBody([]) })
    expect(watch.status).toBe(201)
    watchId = (await watch.json()).id
  })

  it('shows the token once and never lists or exports it', async () => {
    expect(aliceRead.token).toMatch(/^cvw_[A-Za-z0-9_-]{43}$/)
    expect(aliceRead.prefix).toBe(aliceRead.token.slice(0, 10))
    expect(aliceWrite.scopes).toEqual(['read', 'write'])
    const list = await (await api(alice, '/api/tokens')).text()
    const exported = await (await api(alice, '/api/account/export')).text()
    for (const text of [list, exported]) {
      expect(text).not.toContain(aliceRead.token)
      expect(text).not.toContain(aliceRead.token.slice(10))
      expect(text).not.toMatch(/token_?hash/i)
    }
    expect(list).toContain(aliceRead.prefix)
    expect(exported).toContain(aliceRead.prefix)
  })

  it('keeps tokens with their owner', async () => {
    const bobs = await (await api(bob, '/api/tokens')).json() as { items: { id: string }[] }
    expect(bobs.items.map(i => i.id).sort()).toEqual([bobRead.id, bobWrite.id].sort())
    expect((await api(bob, `/api/tokens/${aliceRead.id}`, { method: 'DELETE' })).status).toBe(404)
    expect((await api(null, '/api/tokens')).status).toBe(401)
    expect((await api(null, '/api/tokens', { method: 'POST', body: JSON.stringify({ name: 'x', scopes: ['read'] }) })).status).toBe(401)
    expect((await v1(aliceRead.token, `/api/v1/account/usage`)).status).toBe(200)
  })

  it('answers 401 without a valid token, and does not take the cookie on /api/v1', async () => {
    expect((await v1(null, '/api/v1/watches')).status).toBe(401)
    expect((await v1(`cvw_${'a'.repeat(43)}`, '/api/v1/watches')).status).toBe(401)
    expect((await v1('not-a-token', '/api/v1/watches')).status).toBe(401)
    expect((await v1(aliceRead.token.slice(0, -1), '/api/v1/watches')).status).toBe(401)
    const res = await api(alice, '/api/v1/watches')
    expect(res.status).toBe(401)
    expect(res.headers.get('www-authenticate')).toContain('Bearer')
  })

  it('does not honor a token on the routes of the web app', async () => {
    for (const [path, init] of [
      ['/api/watches', {}],
      ['/api/channels', {}],
      ['/api/account', {}],
      ['/api/account', { method: 'DELETE' }],
      ['/api/account/export', {}],
      ['/api/tokens', {}],
      ['/api/tokens', { method: 'POST', body: JSON.stringify({ name: 'minted', scopes: ['write'] }) }],
      [`/api/tokens/${aliceRead.id}`, { method: 'DELETE' }],
      [`/api/watches/${watchId}`, { method: 'DELETE' }],
    ] as [string, RequestInit][]) {
      expect((await v1(aliceWrite.token, path, { ...init, headers: { origin: base! } })).status, `${init.method ?? 'GET'} ${path}`).toBe(401)
    }
    expect((await v1(aliceWrite.token, '/api/admin/users')).status).toBe(401)
    expect((await api(alice, `/api/watches/${watchId}`)).status).toBe(200)
  })

  it('takes a token on /mcp, never the cookie, and keeps each user\'s tools to their own data', async () => {
    const call = (credential: { token?: string, cookie?: string }, name: string, args: unknown = {}) => fetch(`${base}/mcp`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'content-type': 'application/json',
        'accept': 'application/json, text/event-stream',
        ...(credential.token ? { authorization: `Bearer ${credential.token}` } : {}),
        ...(credential.cookie ? { cookie: credential.cookie, origin: base! } : {}),
        ...addressOf(credential.token ?? credential.cookie ?? null),
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
    })
    expect((await call({}, 'list_watches')).status).toBe(401)
    expect((await call({ cookie: alice }, 'list_watches')).status).toBe(401)
    const own = await (await call({ token: aliceRead.token }, 'get_watch', { id: watchId })).json() as { result: { isError?: boolean, content: { text: string }[] } }
    expect(own.result.isError).toBeUndefined()
    const foreign = await (await call({ token: bobWrite.token }, 'get_watch', { id: watchId })).json() as { result: { isError?: boolean, content: { text: string }[] } }
    expect(foreign.result.isError).toBe(true)
    expect(foreign.result.content[0]!.text).toContain('Not found')
  })

  it('serves reads to a read token, with the RateLimit headers', async () => {
    for (const path of ['/api/v1/cves?q=keycloak', '/api/v1/kev', '/api/v1/watches', `/api/v1/watches/${watchId}`, `/api/v1/watches/${watchId}/alerts`, '/api/v1/channels', '/api/v1/account/usage']) {
      expect((await v1(aliceRead.token, path)).status, path).toBe(200)
    }
    const res = await v1(aliceRead.token, '/api/v1/cves')
    expect(Number(res.headers.get('ratelimit-limit'))).toBe(2000)
    expect(Number(res.headers.get('ratelimit-remaining'))).toBeLessThan(2000)
    expect(Number(res.headers.get('ratelimit-reset'))).toBeGreaterThan(0)
    expect(res.headers.get('ratelimit-resource')).toBe('reads')
    expect((await v1(aliceRead.token, '/api/v1/cves/CVE-0000-0000')).status).toBe(404)
    // The document is public and counts against nothing.
    const doc = await v1(null, '/api/v1/openapi.json')
    expect(doc.status).toBe(200)
    expect((await doc.json()).openapi).toBe('3.1.0')
  })

  it('refuses writes to a read token and changes nothing', async () => {
    expect((await v1(aliceRead.token, '/api/v1/watches', { method: 'POST', body: watchBody([]) })).status).toBe(403)
    expect((await v1(aliceRead.token, `/api/v1/watches/${watchId}`, { method: 'PUT', body: watchBody([]) })).status).toBe(403)
    expect((await v1(aliceRead.token, `/api/v1/watches/${watchId}`, { method: 'DELETE' })).status).toBe(403)
    expect((await v1(aliceRead.token, '/api/v1/watches')).status).toBe(200)
    const list = await (await v1(aliceRead.token, '/api/v1/watches')).json() as { id: string }[]
    expect(list.map(w => w.id)).toEqual([watchId])
  })

  it('returns 404 for another user\'s watches, also with a write token', async () => {
    expect((await v1(bobRead.token, `/api/v1/watches/${watchId}`)).status).toBe(404)
    expect((await v1(bobRead.token, `/api/v1/watches/${watchId}/alerts`)).status).toBe(404)
    expect((await v1(bobWrite.token, `/api/v1/watches/${watchId}`, { method: 'PUT', body: watchBody([]) })).status).toBe(404)
    expect((await v1(bobWrite.token, `/api/v1/watches/${watchId}`, { method: 'DELETE' })).status).toBe(404)
    expect((await v1(bobWrite.token, '/api/v1/watches/not-a-uuid', { method: 'DELETE' })).status).toBe(404)
    const list = await (await v1(bobRead.token, '/api/v1/watches')).json() as { id: string }[]
    expect(list.some(w => w.id === watchId)).toBe(false)
    expect((await v1(aliceRead.token, `/api/v1/watches/${watchId}`)).status).toBe(200)
  })

  it('creates, changes and deletes watches with a write token, routes included', async () => {
    const channel = await api(alice, '/api/channels', { method: 'POST', body: JSON.stringify({ type: 'slack', name: 'T', url: 'https://hooks.slack.com/services/T222/B222/tok' }) })
    const channelId = (await channel.json()).id as string
    const route = { channelId, conditions: [{ field: 'severity', op: 'gte', value: 'high' }], template: '{{id}} via the API' }
    const created = await v1(aliceWrite.token, '/api/v1/watches', { method: 'POST', body: watchBody([channelId], [route]) })
    expect(created.status).toBe(201)
    const watch = await created.json() as { id: string, routes: { channelId: string, template: string | null }[] }
    expect(watch.routes).toEqual([expect.objectContaining({ channelId, template: '{{id}} via the API' })])
    expect((await v1(aliceWrite.token, `/api/v1/watches/${watch.id}`, { method: 'PUT', body: watchBody([channelId]) })).status).toBe(200)
    const read = await (await v1(aliceRead.token, `/api/v1/watches/${watch.id}`)).json() as { routes: { template: string | null }[] }
    expect(read.routes[0]!.template).toBeNull()
    // Bob cannot attach Alice's channel through the API either.
    expect((await v1(bobWrite.token, '/api/v1/watches', { method: 'POST', body: watchBody([channelId]) })).status).toBe(422)
    expect((await v1(aliceWrite.token, '/api/v1/watches', { method: 'POST', body: '{}' })).status).toBe(400)
    expect((await v1(aliceWrite.token, `/api/v1/watches/${watch.id}`, { method: 'DELETE' })).status).toBe(204)
    expect((await v1(aliceRead.token, `/api/v1/watches/${watch.id}`)).status).toBe(404)
    // The channel list shows a hint, never the webhook URL.
    const channels = await (await v1(aliceRead.token, '/api/v1/channels')).text()
    expect(channels).toContain(channelId)
    expect(channels).not.toContain('hooks.slack.com/services/T222')
  })

  it('counts calls per user and class, never against someone else', async () => {
    const before = await usage(bobRead.token)
    for (let i = 0; i < 3; i++) await v1(aliceRead.token, '/api/v1/cves')
    const after = await usage(bobRead.token)
    expect(after.usage.reads).toBe(before.usage.reads)
    const mine = await usage(aliceRead.token)
    expect(mine.plan).toBe('free')
    expect(mine.usage.reads).toBeGreaterThanOrEqual(3)
    expect(mine.usage.writes).toBeGreaterThanOrEqual(2)
    expect(mine.limits).toMatchObject({ burstPerMinute: 60, readsPerDay: 2000, heavyPerDay: 30, writesPerDay: 100, activeTokens: 5 })
    // Two tokens, one budget: the write token sees what the read token used.
    expect((await usage(aliceWrite.token)).usage.reads).toBeGreaterThanOrEqual(mine.usage.reads)
    // The usage call itself is not a read.
    expect((await usage(aliceRead.token)).usage.reads).toBe((await usage(aliceRead.token)).usage.reads)
  })

  it('answers 429 with the limit, the reset and Retry-After once a daily class is used up', async () => {
    const own = {}
    const carol = await login(`tokcarol-${Date.now()}`)
    const token = await newToken(carol, { name: 'heavy', scopes: ['read'] })
    // A different body each time: the same body again comes from the cache as a read.
    const body = (days: number) => JSON.stringify({ rules: [{ type: 'keyword', value: 'keycloak' }], filters: { minCvss: null, includeUnscored: true, kevOnly: false, minEpss: null, exclude: [], notifyKev: true, notifyReleases: true }, days })
    const first = await v1(token.token, '/api/v1/watches/preview', { method: 'POST', body: body(1), headers: own })
    expect(first.status).toBe(200)
    expect(first.headers.get('ratelimit-resource')).toBe('heavy')
    expect(first.headers.get('ratelimit-limit')).toBe('30')
    expect(first.headers.get('ratelimit-remaining')).toBe('29')
    for (let i = 1; i < 30; i++) expect((await v1(token.token, '/api/v1/watches/preview', { method: 'POST', body: body(i + 1), headers: own })).status).toBe(200)

    // A body previewed a moment ago still answers, as a read.
    const repeat = await v1(token.token, '/api/v1/watches/preview', { method: 'POST', body: body(1), headers: own })
    expect(repeat.status).toBe(200)
    expect(repeat.headers.get('ratelimit-resource')).toBe('reads')
    expect((await repeat.json() as { cached: boolean }).cached).toBe(true)

    const refused = await v1(token.token, '/api/v1/watches/preview', { method: 'POST', body: body(31), headers: own })
    expect(refused.status).toBe(429)
    expect(refused.headers.get('ratelimit-remaining')).toBe('0')
    expect(refused.headers.get('ratelimit-resource')).toBe('heavy')
    expect(Number(refused.headers.get('retry-after'))).toBeGreaterThan(0)
    expect(refused.headers.get('retry-after')).toBe(refused.headers.get('ratelimit-reset'))
    const error = await refused.json() as { data: { code: string, resource: string, limit: number, window: string, resetAt: string, plan: string, message: string } }
    expect(error.data).toMatchObject({ code: 'rate_limited', resource: 'heavy', limit: 30, window: 'day', plan: 'free' })
    expect(error.data.message).toContain('supporter plan')
    expect(new Date(error.data.resetAt).getUTCHours()).toBe(0)

    // Other classes and other users are untouched, and the usage call still works.
    expect((await v1(token.token, '/api/v1/cves', { headers: own })).status).toBe(200)
    expect((await v1(token.token, '/api/v1/account/usage', { headers: own })).status).toBe(200)
    expect((await v1(bobRead.token, '/api/v1/watches/preview', { method: 'POST', body: body(1), headers: own })).status).toBe(200)
    await api(carol, '/api/account', { method: 'DELETE' })
  })

  it('skips the Origin check only for a bearer call without a cookie', async () => {
    const ok = await v1(aliceWrite.token, '/api/v1/watches', { method: 'POST', body: watchBody([]) })
    expect(ok.status).toBe(201)
    await v1(aliceWrite.token, `/api/v1/watches/${(await ok.json()).id}`, { method: 'DELETE' })
    // A cookie in the request brings the CSRF check back, whatever else it carries.
    const foreign = { authorization: `Bearer ${aliceWrite.token}`, origin: 'https://evil.example', cookie: alice }
    expect((await fetch(`${base}/api/v1/watches`, { method: 'POST', headers: { 'content-type': 'application/json', ...foreign }, body: watchBody([]) })).status).toBe(403)
    const spoofed = { ...foreign, 'x-forwarded-host': 'evil.example' }
    expect((await fetch(`${base}/api/v1/watches`, { method: 'POST', headers: { 'content-type': 'application/json', ...spoofed }, body: watchBody([]) })).status).toBe(403)
    // A malformed bearer value does not buy the exemption on the web app's routes either.
    expect((await fetch(`${base}/api/watches`, { method: 'POST', headers: { 'content-type': 'application/json', 'authorization': `Bearer ${aliceWrite.token}`, 'cookie': alice }, body: watchBody([]) })).status).toBe(403)
  })

  it('holds the active token cap under concurrent creates, and revoking frees a slot', async () => {
    const dana = await login(`tokdana-${Date.now()}`)
    const results = await Promise.all(Array.from({ length: 8 }, (_, i) => api(dana, '/api/tokens', { method: 'POST', body: JSON.stringify({ name: `t${i}`, scopes: ['read'] }) })))
    const statuses = results.map(r => r.status)
    expect(statuses.filter(s => s === 201)).toHaveLength(5)
    expect(statuses.filter(s => s === 422)).toHaveLength(3)
    const list = await (await api(dana, '/api/tokens')).json() as { items: { id: string }[], limit: number }
    expect(list.limit).toBe(5)
    expect(list.items).toHaveLength(5)
    expect((await api(dana, `/api/tokens/${list.items[0]!.id}`, { method: 'DELETE' })).status).toBe(204)
    expect((await api(dana, '/api/tokens', { method: 'POST', body: JSON.stringify({ name: 'again', scopes: ['read'] }) })).status).toBe(201)
    expect((await api(dana, '/api/tokens', { method: 'POST', body: JSON.stringify({ name: '', scopes: ['read'] }) })).status).toBe(400)
    expect((await api(dana, '/api/tokens', { method: 'POST', body: JSON.stringify({ name: 'x', scopes: ['admin'] }) })).status).toBe(400)
    expect((await api(dana, '/api/tokens', { method: 'POST', body: JSON.stringify({ name: 'x', scopes: ['read'], expiresInDays: 0 }) })).status).toBe(400)
    await api(dana, '/api/account', { method: 'DELETE' })
  })

  it('changes a channel\'s texts through PATCH /api/v1/channels/{id}, only the team\'s own and only with write', async () => {
    const created = await api(alice, '/api/channels', { method: 'POST', body: JSON.stringify({ type: 'slack', name: 'Texts', url: 'https://hooks.slack.com/services/T333/B333/tok', heartbeat: true }) })
    expect(created.status).toBe(201)
    const channelId = (await created.json()).id as string
    const patch = (token: string | null, id: string, body: unknown) => v1(token, `/api/v1/channels/${id}`, { method: 'PATCH', body: JSON.stringify(body) })
    const text = ':shield: {{alertsText}}{{#quiet}} quiet{{/quiet}}'

    // No token on a mutating call: the Origin check refuses it before authentication.
    expect((await patch(null, channelId, { checkinTemplate: text })).status).toBe(403)
    expect((await patch(aliceRead.token, channelId, { checkinTemplate: text })).status).toBe(403)
    expect((await patch(bobWrite.token, channelId, { checkinTemplate: text })).status).toBe(404)
    expect((await patch(bobWrite.token, 'not-a-uuid', { checkinTemplate: text })).status).toBe(404)
    expect((await patch(aliceWrite.token, channelId, { checkinTemplate: '{{title}}' })).status).toBe(400)
    expect((await patch(aliceWrite.token, channelId, { template: '{{alertsText}}' })).status).toBe(400)

    const res = await patch(aliceWrite.token, channelId, { checkinTemplate: text, heartbeatHour: 9 })
    expect(res.status).toBe(200)
    const body = await res.json()
    expect(body).toMatchObject({ id: channelId, checkinTemplate: text, heartbeatHour: 9, name: 'Texts' })
    expect(JSON.stringify(body)).not.toContain('hooks.slack.com/services/T333')
    // `enable` is not part of the API body and is dropped.
    expect((await patch(aliceWrite.token, channelId, { enable: true, name: 'Texts 2' })).status).toBe(200)
    const list = await (await v1(aliceRead.token, '/api/v1/channels')).json() as { id: string, name: string, checkinTemplate: string | null }[]
    expect(list.find(c => c.id === channelId)).toMatchObject({ name: 'Texts 2', checkinTemplate: text })
    expect((await api(alice, `/api/channels/${channelId}`, { method: 'DELETE' })).status).toBe(204)
  })

  it('stops a revoked token at once, and the token of a deleted account', async () => {
    const eve = await login(`tokeve-${Date.now()}`)
    const token = await newToken(eve, { name: 'short lived', scopes: ['read'] })
    expect((await v1(token.token, '/api/v1/watches')).status).toBe(200)
    expect((await api(eve, `/api/tokens/${token.id}`, { method: 'DELETE' })).status).toBe(204)
    expect((await v1(token.token, '/api/v1/watches')).status).toBe(401)
    expect((await v1(token.token, '/api/v1/channels/00000000-0000-4000-8000-000000000000', { method: 'PATCH', body: '{}' })).status).toBe(401)
    expect((await api(eve, `/api/tokens/${token.id}`, { method: 'DELETE' })).status).toBe(404)
    const second = await newToken(eve, { name: 'goes with the account', scopes: ['write'] })
    expect((await v1(second.token, '/api/v1/watches')).status).toBe(200)
    expect((await api(eve, '/api/account', { method: 'DELETE' })).status).toBe(204)
    expect((await v1(second.token, '/api/v1/watches')).status).toBe(401)
  })

  it.runIf(hasDb)('refuses an expired token, and a suspended owner\'s token with 403', async () => {
    const db = useDb()
    const frank = await login(`tokfrank-${Date.now()}`)
    const token = await newToken(frank, { name: 'expires', scopes: ['read'], expiresInDays: 1 })
    expect(token.expiresAt).not.toBeNull()
    expect((await v1(token.token, '/api/v1/watches')).status).toBe(200)
    await db.update(schema.apiTokens).set({ expiresAt: new Date(Date.now() - 3600_000) }).where(eq(schema.apiTokens.id, token.id))
    expect((await v1(token.token, '/api/v1/watches')).status).toBe(401)
    expect((await v1(token.token, '/api/v1/channels/00000000-0000-4000-8000-000000000000', { method: 'PATCH', body: '{}' })).status).toBe(401)
    // An expired token no longer holds one of the slots.
    const list = await (await api(frank, '/api/tokens')).json() as { items: { id: string, expiresAt: string | null }[] }
    expect(list.items.find(i => i.id === token.id)?.expiresAt).not.toBeNull()

    const live = await newToken(frank, { name: 'live', scopes: ['write'] })
    const [owner] = await db.select({ id: schema.apiTokens.userId }).from(schema.apiTokens).where(eq(schema.apiTokens.id, live.id))
    await db.update(schema.users).set({ suspendedAt: new Date() }).where(eq(schema.users.id, owner!.id))
    expect((await v1(live.token, '/api/v1/watches')).status).toBe(403)
    expect((await v1(live.token, '/api/v1/watches', { method: 'POST', body: watchBody([]) })).status).toBe(403)
    await db.update(schema.users).set({ suspendedAt: null }).where(eq(schema.users.id, owner!.id))
    expect((await v1(live.token, '/api/v1/watches')).status).toBe(200)
    await api(frank, '/api/account', { method: 'DELETE' })
  })

  it.runIf(hasDb)('stores only the hash of a token', async () => {
    const db = useDb()
    const [row] = await db.select().from(schema.apiTokens).where(eq(schema.apiTokens.id, aliceRead.id))
    expect(row!.tokenHash).toMatch(/^[0-9a-f]{64}$/)
    expect(JSON.stringify(row)).not.toContain(aliceRead.token)
    expect(row!.prefix).toBe(aliceRead.prefix)
  })

  it('removes the tokens with the account', async () => {
    expect((await api(alice, '/api/account', { method: 'DELETE' })).status).toBe(204)
    expect((await v1(aliceRead.token, '/api/v1/watches')).status).toBe(401)
    expect((await v1(aliceWrite.token, '/api/v1/watches')).status).toBe(401)
    await api(bob, '/api/account', { method: 'DELETE' })
  })
})

// The admin API answers 404 to everyone not listed in NUXT_ADMIN_USERS. Set
// CVEWATCH_TEST_ADMIN=admin when the server runs with NUXT_ADMIN_USERS=dev:admin
// to also check that the listed admin gets in and that the user actions work.
const adminPaths = [
  '/api/admin/overview',
  '/api/admin/jobs',
  '/api/admin/jobs/errors',
  '/api/admin/traffic',
  '/api/admin/traffic/routes',
  '/api/admin/users',
  '/api/admin/watches',
  '/api/admin/channels',
]
const someUserId = '00000000-0000-4000-8000-000000000000'
const userActions = (id: string): [string, RequestInit][] => [
  [`/api/admin/users/${id}`, {}],
  [`/api/admin/users/${id}/export`, {}],
  [`/api/admin/users/${id}/suspend`, { method: 'POST', body: JSON.stringify({ suspended: true }) }],
  [`/api/admin/users/${id}/plan`, { method: 'POST', body: JSON.stringify({ plan: 'supporter' }) }],
  [`/api/admin/users/${id}`, { method: 'DELETE' }],
  [`/api/admin/channels/${id}/reveal`, { method: 'POST' }],
  ['/api/admin/tasks/health:check', { method: 'POST' }],
  ['/api/admin/sentry-test', { method: 'POST' }],
]

async function sessionUserId(cookie: string): Promise<string> {
  const session = await (await api(cookie, '/api/_auth/session')).json() as { user?: { id: string } }
  return session.user!.id
}

run('admin access', () => {
  it('rejects anonymous callers', async () => {
    for (const path of adminPaths) expect((await api(null, path)).status, path).toBe(401)
    for (const [path, init] of userActions(someUserId)) expect((await api(null, path, init)).status, path).toBe(401)
  })

  it('hides the admin API from regular users, also for their own account', async () => {
    const dave = await login(`dave-${Date.now()}`)
    const daveId = await sessionUserId(dave)
    for (const path of adminPaths) expect((await api(dave, path)).status, path).toBe(404)
    for (const [path, init] of userActions(daveId)) expect((await api(dave, path, init)).status, path).toBe(404)
    expect((await api(dave, '/api/watches')).status).toBe(200)
    await api(dave, '/api/account', { method: 'DELETE' })
  })

  it.runIf(process.env.CVEWATCH_TEST_ADMIN)('lets a listed admin in and only runs known tasks', async () => {
    const admin = await login(process.env.CVEWATCH_TEST_ADMIN!)
    for (const path of adminPaths) expect((await api(admin, path)).status, path).toBe(200)
    const users = await (await api(admin, '/api/admin/users?sort=name&dir=asc&status=active')).json() as { items: unknown[], total: number, page: number, pageSize: number }
    expect(users.page).toBe(1)
    expect(users.items.length).toBeLessThanOrEqual(users.pageSize)
    expect((await api(admin, '/api/admin/users?sort=nonsense')).status).toBe(400)
    expect((await api(admin, '/api/admin/tasks/not:a-task', { method: 'POST' })).status).toBe(404)
    const cross = await api(admin, '/api/admin/tasks/health:check', { method: 'POST', headers: { origin: 'https://evil.example' } })
    expect(cross.status).toBe(403)
  })

  // Tasks that only touch the database. dispatch:digest failed on every run until
  // 2026-12-16 (a bare Date in a raw sql template), unnoticed because jobs only log.
  it.runIf(process.env.CVEWATCH_TEST_ADMIN)('runs the database-only tasks without errors', async () => {
    const admin = await login(process.env.CVEWATCH_TEST_ADMIN!)
    for (const task of ['dispatch:digest', 'health:check', 'maintenance:prune', 'maintenance:inactive-users']) {
      const res = await api(admin, `/api/admin/tasks/${task}`, { method: 'POST' })
      expect(await res.json(), task).toEqual({ result: 'ok' })
    }
  })

  it.runIf(process.env.CVEWATCH_TEST_ADMIN)('refuses to suspend or delete an admin, including yourself', async () => {
    const admin = await login(process.env.CVEWATCH_TEST_ADMIN!)
    const adminId = await sessionUserId(admin)
    expect((await api(admin, `/api/admin/users/${adminId}/suspend`, { method: 'POST', body: JSON.stringify({ suspended: true }) })).status).toBe(422)
    expect((await api(admin, `/api/admin/users/${adminId}`, { method: 'DELETE' })).status).toBe(422)
    expect((await api(admin, `/api/admin/users/${someUserId}`)).status).toBe(404)
    expect((await api(admin, '/api/admin/users/not-a-uuid')).status).toBe(404)
  })

  it.runIf(process.env.CVEWATCH_TEST_ADMIN)('lists channels without secrets and reveals one only on request', async () => {
    const admin = await login(process.env.CVEWATCH_TEST_ADMIN!)
    const fay = await login(`fay-${Date.now()}`)
    const url = `https://hooks.slack.com/services/T000/B000/fay${Date.now()}`
    const created = await api(fay, '/api/channels', { method: 'POST', body: JSON.stringify({ type: 'slack', name: 'Fay', url }) })
    const channelId = (await created.json()).id as string

    const list = await api(admin, '/api/admin/channels?q=fay&type=slack&status=ok&sort=owner&dir=asc')
    expect(list.status).toBe(200)
    const text = await list.text()
    expect(text).toContain(channelId)
    expect(text).not.toContain(url)
    expect((await api(admin, '/api/admin/watches?q=fay&status=paused&sort=alerts')).status).toBe(200)

    const revealed = await api(admin, `/api/admin/channels/${channelId}/reveal`, { method: 'POST' })
    expect(revealed.status).toBe(200)
    expect(revealed.headers.get('cache-control')).toBe('no-store')
    expect(await revealed.json()).toEqual({ url, chatId: null, signingSecret: false })
    const cross = await api(admin, `/api/admin/channels/${channelId}/reveal`, { method: 'POST', headers: { origin: 'https://evil.example' } })
    expect(cross.status).toBe(403)
    expect((await api(admin, `/api/admin/channels/${someUserId}/reveal`, { method: 'POST' })).status).toBe(404)
    expect((await api(admin, '/api/admin/channels/not-a-uuid/reveal', { method: 'POST' })).status).toBe(404)

    await api(fay, '/api/account', { method: 'DELETE' })
  })

  it.runIf(process.env.CVEWATCH_TEST_ADMIN)('moves a user between plans, and the limits follow on the next call', async () => {
    const admin = await login(process.env.CVEWATCH_TEST_ADMIN!)
    const gina = await login(`gina-${Date.now()}`)
    const ginaId = await sessionUserId(gina)
    const token = await newToken(gina, { name: 'plan', scopes: ['read'] })
    const setPlan = (plan: string) => api(admin, `/api/admin/users/${ginaId}/plan`, { method: 'POST', body: JSON.stringify({ plan }) })

    expect((await usage(token.token)).limits).toMatchObject({ readsPerDay: 2000, activeTokens: 5 })
    expect(await (await setPlan('supporter')).json()).toEqual({ plan: 'supporter' })
    const supporter = await usage(token.token)
    expect(supporter.plan).toBe('supporter')
    expect(supporter.limits).toMatchObject({ burstPerMinute: 300, readsPerDay: 20000, heavyPerDay: 300, writesPerDay: 1000, activeTokens: 20 })
    expect(supporter.tokens.limit).toBe(20)
    const listed = await (await api(admin, '/api/admin/users?q=gina')).json() as { items: { id: string, plan: string }[] }
    expect(listed.items.find(u => u.id === ginaId)?.plan).toBe('supporter')
    const res = await v1(token.token, '/api/v1/cves')
    expect(res.headers.get('ratelimit-limit')).toBe('20000')

    expect((await setPlan('enterprise')).status).toBe(400)
    expect((await api(admin, `/api/admin/users/${ginaId}/plan`, { method: 'POST', body: JSON.stringify({ plan: 'free' }), headers: { origin: 'https://evil.example' } })).status).toBe(403)
    expect((await api(gina, `/api/admin/users/${ginaId}/plan`, { method: 'POST', body: JSON.stringify({ plan: 'supporter' }) })).status).toBe(404)
    expect((await setPlan('free')).status).toBe(200)
    expect((await usage(token.token)).limits.readsPerDay).toBe(2000)
    expect((await api(admin, `/api/admin/users/${someUserId}/plan`, { method: 'POST', body: JSON.stringify({ plan: 'free' }) })).status).toBe(404)
    await api(gina, '/api/account', { method: 'DELETE' })
  })

  it.runIf(process.env.CVEWATCH_TEST_ADMIN)('suspends, restores, exports and deletes a user', async () => {
    const admin = await login(process.env.CVEWATCH_TEST_ADMIN!)
    const name = `erin-${Date.now()}`
    const erin = await login(name)
    const erinId = await sessionUserId(erin)
    const suspend = (suspended: boolean) => api(admin, `/api/admin/users/${erinId}/suspend`, { method: 'POST', body: JSON.stringify({ suspended }) })

    expect((await suspend(true)).status).toBe(200)
    expect((await api(erin, '/api/watches')).status).toBe(403)
    // The session check signs them out: what comes back is an empty session without a user.
    expect((await (await api(erin, '/api/_auth/session')).json() as { user?: unknown }).user).toBeUndefined()
    const blocked = await fetch(`${base}/auth/dev?name=${name}`, { redirect: 'manual', headers: addressOf(`login-${name}`) })
    expect(blocked.headers.get('location')).toContain('/login?error=suspended')
    expect(blocked.headers.getSetCookie().some(c => c.startsWith('cvewatch-session=') && !c.startsWith('cvewatch-session=;'))).toBe(false)
    const detail = await (await api(admin, `/api/admin/users/${erinId}`)).json() as { user: { suspendedAt: string | null } }
    expect(detail.user.suspendedAt).not.toBeNull()

    expect((await suspend(false)).status).toBe(200)
    const back = await login(name)
    expect((await api(back, '/api/watches')).status).toBe(200)

    const exported = await api(admin, `/api/admin/users/${erinId}/export`)
    expect(exported.status).toBe(200)
    expect(await exported.text()).toContain(name)

    expect((await api(admin, `/api/admin/users/${erinId}`, { method: 'DELETE' })).status).toBe(204)
    expect((await api(back, '/api/watches')).status).toBe(401)
    expect((await api(admin, `/api/admin/users/${erinId}`)).status).toBe(404)
  })
})

run('per-user limits', () => {
  it('holds the channel limit under concurrent creates', async () => {
    const carol = await login(`carol-${Date.now()}`)
    const body = (i: number) => JSON.stringify({ type: 'slack', name: `c${i}`, url: `https://hooks.slack.com/services/T000/B000/x${i}` })
    const results = await Promise.all(Array.from({ length: 25 }, (_, i) => api(carol, '/api/channels', { method: 'POST', body: body(i) })))
    const statuses = results.map(r => r.status)
    expect(statuses.filter(s => s === 201)).toHaveLength(20)
    expect(statuses.filter(s => s === 422)).toHaveLength(5)
    const list = await (await api(carol, '/api/channels')).json() as unknown[]
    expect(list).toHaveLength(20)
    await api(carol, '/api/account', { method: 'DELETE' })
  })
})

// The verdict an alert carries is the owner's to rate. Alerts are inserted directly, since
// a verdict needs the triage pipeline; everything else goes through the real routes.
run('alert verdict feedback', () => {
  let alice: string
  let bob: string
  let aliceWrite: Awaited<ReturnType<typeof newToken>>
  let aliceRead: Awaited<ReturnType<typeof newToken>>
  let bobWrite: Awaited<ReturnType<typeof newToken>>
  let withVerdict: string
  let withoutVerdict: string

  beforeAll(async () => {
    alice = await login(`fbalice-${Date.now()}`)
    bob = await login(`fbbob-${Date.now()}`)
    aliceWrite = await newToken(alice, { name: 'fb write', scopes: ['write'] })
    aliceRead = await newToken(alice, { name: 'fb read', scopes: ['read'] })
    bobWrite = await newToken(bob, { name: 'fb bob write', scopes: ['write'] })
    if (!hasDb) return
    const watch = await api(alice, '/api/watches', { method: 'POST', body: watchBody([]) })
    const watchId = (await watch.json()).id as string
    const db = useDb()
    const [rated, bare] = await db.insert(schema.alerts).values([
      { watchId, kind: 'cve', subjectKey: 'CVE-2099-1', matchedBy: 'keyword', triageStatus: 'done', verdict: 'not_relevant', verdictRule: 'local_only', verdictFacts: ['untrusted_shell_access'], verdictReason: 'Only local access.', verdictReasonKey: 'verdict.reason.local_only' },
      { watchId, kind: 'cve', subjectKey: 'CVE-2099-2', matchedBy: 'keyword' },
    ]).returning({ id: schema.alerts.id })
    withVerdict = rated!.id
    withoutVerdict = bare!.id
  })

  const feedback = (cookie: string | null, id: string, body: unknown, origin = true) =>
    api(cookie, `/api/alerts/${id}/feedback`, { method: 'POST', body: JSON.stringify(body), ...(origin ? {} : { headers: { origin: 'https://evil.example' } }) })

  it.runIf(hasDb)('rejects anonymous callers and another user\'s session with a 404', async () => {
    expect((await feedback(null, withVerdict, { feedback: 'wrong' })).status).toBe(401)
    expect((await feedback(bob, withVerdict, { feedback: 'wrong' })).status).toBe(404)
    // The same answer for an id that does not exist, so a stranger learns nothing.
    expect((await feedback(bob, '00000000-0000-4000-8000-000000000000', { feedback: 'wrong' })).status).toBe(404)
    expect((await feedback(bob, 'not-a-uuid', { feedback: 'wrong' })).status).toBe(404)
    // Ownership is checked before the body, so a stranger cannot probe with a bad one.
    expect((await feedback(bob, withVerdict, { feedback: 'maybe' })).status).toBe(404)
    const mine = await (await api(alice, `/api/watches/${await watchOfAlert(withVerdict)}/alerts`)).json() as { id: string, feedback: string | null }[]
    expect(mine.find(a => a.id === withVerdict)!.feedback).toBeNull()
  })

  it.runIf(hasDb)('blocks a cross-site post and a bearer token on the web route', async () => {
    expect((await feedback(alice, withVerdict, { feedback: 'wrong' }, false)).status).toBe(403)
    const viaToken = await v1(aliceWrite.token, `/api/alerts/${withVerdict}/feedback`, { method: 'POST', headers: { origin: base! }, body: JSON.stringify({ feedback: 'wrong' }) })
    expect(viaToken.status).toBe(401)
  })

  it.runIf(hasDb)('lets the owner rate a verdict, change the answer and take it back', async () => {
    expect((await feedback(alice, withVerdict, { feedback: 'wrong' })).status).toBe(200)
    expect(await (await api(alice, `/api/watches/${await watchOfAlert(withVerdict)}/alerts`)).json()).toEqual(expect.arrayContaining([expect.objectContaining({ id: withVerdict, feedback: 'wrong', outcome: 'not_sent' })]))
    expect((await feedback(alice, withVerdict, { feedback: 'correct' })).status).toBe(200)
    expect((await feedback(alice, withVerdict, { feedback: null })).status).toBe(200)
    const db = useDb()
    const [row] = await db.select().from(schema.alerts).where(eq(schema.alerts.id, withVerdict))
    expect(row).toMatchObject({ feedback: null, feedbackAt: null })
    expect((await feedback(alice, withVerdict, { feedback: 'maybe' })).status).toBe(400)
    expect((await feedback(alice, withVerdict, {})).status).toBe(400)
  })

  it.runIf(hasDb)('refuses to rate an alert that has no verdict', async () => {
    expect((await feedback(alice, withoutVerdict, { feedback: 'wrong' })).status).toBe(422)
  })

  it.runIf(hasDb)('answers on /api/v1 only to a write token of the owner', async () => {
    const post = (token: string | null, id: string, body: unknown = { feedback: 'correct' }) => v1(token, `/api/v1/alerts/${id}/feedback`, { method: 'POST', body: JSON.stringify(body) })
    // An Origin gets an anonymous call past the origin check, so it is the token check that answers.
    expect((await v1(null, `/api/v1/alerts/${withVerdict}/feedback`, { method: 'POST', headers: { origin: base! }, body: JSON.stringify({ feedback: 'correct' }) })).status).toBe(401)
    expect((await post(aliceRead.token, withVerdict)).status).toBe(403)
    expect((await post(bobWrite.token, withVerdict)).status).toBe(404)
    expect((await post(bobWrite.token, 'not-a-uuid')).status).toBe(404)
    // The session cookie does not open /api/v1.
    expect((await api(alice, `/api/v1/alerts/${withVerdict}/feedback`, { method: 'POST', body: JSON.stringify({ feedback: 'correct' }) })).status).toBe(401)
    const ok = await post(aliceWrite.token, withVerdict)
    expect(ok.status).toBe(200)
    expect(await ok.json()).toEqual({ id: withVerdict, feedback: 'correct' })
    expect((await post(aliceWrite.token, withoutVerdict)).status).toBe(422)
    const listed = await (await v1(aliceRead.token, `/api/v1/watches/${await watchOfAlert(withVerdict)}/alerts`)).json() as { id: string, feedback: string | null, verdict: { value: string, rule: string } | null }[]
    expect(listed.find(a => a.id === withVerdict)).toMatchObject({ feedback: 'correct', verdict: { value: 'not_relevant', rule: 'local_only' } })
  })

  it.runIf(hasDb)('puts the label in the account export, and removes it with the account', async () => {
    const exported = await (await api(alice, '/api/account/export')).json() as { alerts: { id: string, feedback: string | null, verdict: string | null, verdictRule: string | null }[] }
    expect(exported.alerts.find(a => a.id === withVerdict)).toMatchObject({ feedback: 'correct', verdict: 'not_relevant', verdictRule: 'local_only' })
    expect((await api(alice, '/api/account', { method: 'DELETE' })).status).toBe(204)
    const db = useDb()
    expect(await db.select().from(schema.alerts).where(eq(schema.alerts.id, withVerdict))).toHaveLength(0)
    await api(bob, '/api/account', { method: 'DELETE' })
  })
})

async function watchOfAlert(alertId: string): Promise<string> {
  const [row] = await useDb().select({ watchId: schema.alerts.watchId }).from(schema.alerts).where(eq(schema.alerts.id, alertId))
  return row!.watchId
}
