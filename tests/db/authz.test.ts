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

const watchBody = (channelIds: string[]) => JSON.stringify({
  name: 'authz test',
  enabled: false,
  rules: [{ type: 'keyword', value: 'keycloak' }],
  filters: { minCvss: null, includeUnscored: true, kevOnly: false, minEpss: null, exclude: [], notifyKev: true, notifyReleases: true },
  mode: 'instant',
  digestHour: 7,
  channelIds,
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
    for (const path of ['/api/watches', `/api/watches/${watchId}`, '/api/channels', '/api/account/export']) {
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
// to also check that the listed admin gets in.
const adminPaths = ['/api/admin/overview', '/api/admin/jobs', '/api/admin/api', '/api/admin/users']

run('admin access', () => {
  it('rejects anonymous callers', async () => {
    for (const path of adminPaths) expect((await api(null, path)).status, path).toBe(401)
    expect((await api(null, '/api/admin/tasks/health:check', { method: 'POST' })).status).toBe(401)
  })

  it('hides the admin API from regular users', async () => {
    const dave = await login(`dave-${Date.now()}`)
    for (const path of adminPaths) expect((await api(dave, path)).status, path).toBe(404)
    expect((await api(dave, '/api/admin/tasks/health:check', { method: 'POST' })).status).toBe(404)
    await api(dave, '/api/account', { method: 'DELETE' })
  })

  it.runIf(process.env.CVEWATCH_TEST_ADMIN)('lets a listed admin in and only runs known tasks', async () => {
    const admin = await login(process.env.CVEWATCH_TEST_ADMIN!)
    for (const path of adminPaths) expect((await api(admin, path)).status, path).toBe(200)
    expect((await api(admin, '/api/admin/tasks/not:a-task', { method: 'POST' })).status).toBe(404)
    const cross = await api(admin, '/api/admin/tasks/health:check', { method: 'POST', headers: { origin: 'https://evil.example' } })
    expect(cross.status).toBe(403)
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
