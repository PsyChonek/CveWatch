import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { api, base, login, newToken, v1, watchBody } from './helpers'

// The exposure profile and the triage mode of a watch over HTTP, in the web API and the
// token API. Needs a live server with NUXT_PUBLIC_DEV_LOGIN=true, like tests/db/authz.test.ts:
//   CVEWATCH_TEST_URL=http://localhost:3000 pnpm test:db
const run = base ? describe : describe.skip

const profile = { internet_facing: true, untrusted_users: false, os: ['linux', 'bsd'], modules: ['SAML', 'mod_rewrite', 'saml'] }
const storedProfile = { internet_facing: true, untrusted_users: false, os: ['linux', 'bsd'], modules: ['saml', 'mod rewrite'] }

run('watch profile and triage mode', () => {
  let alice: string
  let bob: string
  let aliceWrite: Awaited<ReturnType<typeof newToken>>
  let aliceRead: Awaited<ReturnType<typeof newToken>>
  let bobRead: Awaited<ReturnType<typeof newToken>>
  let watchId: string

  beforeAll(async () => {
    alice = await login(`profalice-${Date.now()}`)
    bob = await login(`profbob-${Date.now()}`)
    aliceWrite = await newToken(alice, { name: 'a write', scopes: ['write'] })
    aliceRead = await newToken(alice, { name: 'a read', scopes: ['read'] })
    bobRead = await newToken(bob, { name: 'b read', scopes: ['read'] })
  })

  afterAll(async () => {
    for (const cookie of [alice, bob]) if (cookie) await api(cookie, '/api/account', { method: 'DELETE' })
  })

  it('gives a new watch no facts and the default triage mode', async () => {
    const res = await api(alice, '/api/watches', { method: 'POST', body: watchBody() })
    expect(res.status).toBe(201)
    const watch = await res.json()
    expect(watch).toMatchObject({ profile: {}, aiTriage: 'label' })
    await api(alice, `/api/watches/${watch.id}`, { method: 'DELETE' })
  })

  it('stores a normalized profile and the triage mode, and reads them back', async () => {
    const res = await api(alice, '/api/watches', { method: 'POST', body: watchBody({ profile, aiTriage: 'downgrade' }) })
    expect(res.status).toBe(201)
    const created = await res.json()
    watchId = created.id
    expect(created).toMatchObject({ profile: storedProfile, aiTriage: 'downgrade' })
    const read = await (await api(alice, `/api/watches/${watchId}`)).json()
    expect(read).toMatchObject({ profile: storedProfile, aiTriage: 'downgrade' })
    const list = await (await api(alice, '/api/watches')).json() as { id: string, profile: unknown }[]
    expect(list.find(w => w.id === watchId)?.profile).toEqual(storedProfile)
  })

  it('keeps both when an update leaves them out, so an older client cannot wipe them', async () => {
    const res = await api(alice, `/api/watches/${watchId}`, { method: 'PUT', body: watchBody({ name: 'renamed' }) })
    expect(res.status).toBe(200)
    expect(await res.json()).toMatchObject({ name: 'renamed', profile: storedProfile, aiTriage: 'downgrade' })
  })

  it('changes the triage mode and forgets every fact on an empty profile', async () => {
    const res = await api(alice, `/api/watches/${watchId}`, { method: 'PUT', body: watchBody({ profile: {}, aiTriage: 'off' }) })
    expect(res.status).toBe(200)
    expect(await res.json()).toMatchObject({ profile: {}, aiTriage: 'off' })
  })

  it('refuses a fact that is not in the vocabulary, a wrong type and an unknown mode', async () => {
    for (const extra of [{ profile: { runs_docker: true } }, { profile: { internet_facing: 'yes' } }, { profile: { os: ['amiga'] } }, { profile: { modules: 'saml' } }, { aiTriage: 'delete' }]) {
      const res = await api(alice, `/api/watches/${watchId}`, { method: 'PUT', body: watchBody(extra) })
      expect(res.status, JSON.stringify(extra)).toBe(400)
    }
    expect(await (await api(alice, `/api/watches/${watchId}`)).json()).toMatchObject({ profile: {}, aiTriage: 'off' })
  })

  it('works the same in the token API, and a read token sees it', async () => {
    const res = await v1(aliceWrite.token, '/api/v1/watches', { method: 'POST', body: watchBody({ profile, aiTriage: 'suppress' }) })
    expect(res.status).toBe(201)
    const created = await res.json()
    expect(created).toMatchObject({ profile: storedProfile, aiTriage: 'suppress' })
    const read = await v1(aliceRead.token, `/api/v1/watches/${created.id}`)
    expect(read.status).toBe(200)
    expect(await read.json()).toMatchObject({ profile: storedProfile, aiTriage: 'suppress' })
    expect((await v1(aliceRead.token, `/api/v1/watches/${created.id}`, { method: 'PUT', body: watchBody({ aiTriage: 'off' }) })).status).toBe(403)
    expect((await v1(aliceWrite.token, '/api/v1/watches', { method: 'POST', body: watchBody({ profile: { runs_docker: true } }) })).status).toBe(400)
    await v1(aliceWrite.token, `/api/v1/watches/${created.id}`, { method: 'DELETE' })
  })

  it('shows another user neither the watch nor its profile', async () => {
    expect((await api(bob, `/api/watches/${watchId}`)).status).toBe(404)
    expect((await api(bob, `/api/watches/${watchId}`, { method: 'PUT', body: watchBody({ profile: { internet_facing: false } }) })).status).toBe(404)
    expect((await v1(bobRead.token, `/api/v1/watches/${watchId}`)).status).toBe(404)
    const list = await (await v1(bobRead.token, '/api/v1/watches')).json() as { id: string }[]
    expect(list.find(w => w.id === watchId)).toBeUndefined()
    // Alice's watch is untouched by Bob's attempts.
    expect(await (await api(alice, `/api/watches/${watchId}`)).json()).toMatchObject({ profile: {}, aiTriage: 'off' })
  })
})
