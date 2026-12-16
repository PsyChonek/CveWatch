import { beforeAll, describe, expect, it } from 'vitest'

// Runs against a live server with NUXT_PUBLIC_DEV_LOGIN=true (dev or CI):
//   CVEWATCH_TEST_URL=http://localhost:3000 pnpm test:db
const base = process.env.CVEWATCH_TEST_URL
const run = base ? describe : describe.skip

async function login(name: string): Promise<string> {
  const res = await fetch(`${base}/auth/dev?name=${name}`, { redirect: 'manual' })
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
  let alice: string
  let bob: string
  let watchId: string
  let channelId: string

  beforeAll(async () => {
    alice = await login(`alice-${Date.now()}`)
    bob = await login(`bob-${Date.now()}`)
    const channel = await api(alice, '/api/channels', { method: 'POST', body: JSON.stringify({ type: 'slack', name: 'A', url: 'https://hooks.slack.com/services/T000/B000/xyz' }) })
    expect(channel.status).toBe(201)
    channelId = (await channel.json()).id
    const watch = await api(alice, '/api/watches', { method: 'POST', body: watchBody([channelId]) })
    expect(watch.status).toBe(201)
    watchId = (await watch.json()).id
  })

  it('rejects anonymous access to owned resources', async () => {
    for (const path of ['/api/watches', `/api/watches/${watchId}`, '/api/channels', '/api/account', '/api/account/export']) {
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
    expect((await api(bob, `/api/channels/${channelId}`, { method: 'DELETE' })).status).toBe(404)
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
    for (const task of ['dispatch:digest', 'health:check', 'maintenance:prune']) {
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
    const blocked = await fetch(`${base}/auth/dev?name=${name}`, { redirect: 'manual' })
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
