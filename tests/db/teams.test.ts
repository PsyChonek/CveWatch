import { eq } from 'drizzle-orm'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { schema, useDb } from '../../server/utils/db'
import { hashToken } from '../../server/utils/tokens'
import { addressOf, api, base, login, slackChannel, v1, watchBody } from './helpers'

// Teams against a running dev server (CVEWATCH_TEST_URL), like tests/db/authz.test.ts.
// Every request about team data names the team in the x-cvewatch-team header, as the web
// app does, so a test never depends on which team a user's cookie defaults to.
const run = base ? describe : describe.skip
const hasDb = Boolean(process.env.NUXT_DATABASE_URL || process.env.DATABASE_URL)
const tag = `tm${Date.now().toString(36)}`

interface Team { id: string, name: string, role: string, members: number }

function inTeam(teamId: string, init: RequestInit = {}): RequestInit {
  return { ...init, headers: { ...(init.headers as Record<string, string> | undefined), 'x-cvewatch-team': teamId } }
}

async function teamsOf(cookie: string) {
  const res = await api(cookie, '/api/teams')
  expect(res.status).toBe(200)
  return await res.json() as { items: Team[], owned: number, ownedLimit: number }
}

async function invite(cookie: string, teamId: string, role: string) {
  const res = await api(cookie, `/api/teams/${teamId}/invites`, { method: 'POST', body: JSON.stringify({ role }) })
  expect(res.status, `invite as ${role}`).toBe(201)
  return await res.json() as { id: string, token: string, role: string }
}

async function join(cookie: string, token: string) {
  return await api(cookie, `/api/invites/${token}/accept`, { method: 'POST' })
}

// A sign-in that arrives through an invite link: the invite cookie rides along, so the
// account starts without a team of its own.
async function loginFromInvite(name: string): Promise<string> {
  const res = await fetch(`${base}/auth/dev?name=${name}`, { redirect: 'manual', headers: { ...addressOf(`login-${name}`), cookie: 'cvewatch-invite=pending' } })
  const cookie = res.headers.getSetCookie().find(c => c.startsWith('cvewatch-session='))
  if (!cookie) throw new Error(`dev login failed for ${name}: ${res.status}`)
  return cookie.split(';')[0]!
}

async function newTokenIn(cookie: string, teamId: string, scopes: string[]) {
  const res = await api(cookie, '/api/tokens', inTeam(teamId, { method: 'POST', body: JSON.stringify({ name: `${tag} token`, scopes }) }))
  expect(res.status).toBe(201)
  return await res.json() as { id: string, token: string, scopes: string[] }
}

run('teams', () => {
  let owner: string
  let other: string
  let viewer: string
  let joiner: string
  let ownerTeam: Team
  let otherTeam: Team
  let ownerWatch: string
  let ownerChannel: string
  const accounts: string[] = []

  beforeAll(async () => {
    owner = await login(`${tag}-owner`)
    other = await login(`${tag}-other`)
    viewer = await login(`${tag}-viewer`)
    joiner = await loginFromInvite(`${tag}-joiner`)
    accounts.push(owner, other, viewer, joiner)
    ownerTeam = (await teamsOf(owner)).items[0]!
    otherTeam = (await teamsOf(other)).items[0]!
    ownerChannel = await slackChannel(owner, `${tag} channel`, `${tag}a`)
    const res = await api(owner, '/api/watches', inTeam(ownerTeam.id, { method: 'POST', body: watchBody({ name: `${tag} watch`, channelIds: [ownerChannel] }) }))
    expect(res.status).toBe(201)
    ownerWatch = (await res.json()).id
  })

  afterAll(async () => {
    // Owned teams with members block account deletion, so delete teams first.
    for (const cookie of accounts) {
      for (const team of (await teamsOf(cookie).catch(() => ({ items: [] as Team[] }))).items) {
        if (team.role === 'owner') await api(cookie, `/api/teams/${team.id}`, { method: 'DELETE' })
      }
    }
    for (const cookie of accounts) await api(cookie, '/api/account', { method: 'DELETE' })
  })

  it('gives a first sign-in a team of its own, owned by them', async () => {
    const mine = await teamsOf(owner)
    expect(mine.items).toHaveLength(1)
    expect(mine.items[0]).toMatchObject({ role: 'owner', members: 1 })
    expect(mine).toMatchObject({ owned: 1, ownedLimit: 1 })
  })

  it('skips that team for someone who signed in through an invite', async () => {
    expect((await teamsOf(joiner)).items).toHaveLength(0)
    expect((await api(joiner, '/api/watches')).status).toBe(403)
  })

  it('answers 404 for a team the caller is not in, by path and by header', async () => {
    expect((await api(other, `/api/teams/${ownerTeam.id}`)).status).toBe(404)
    expect((await api(other, `/api/teams/${ownerTeam.id}/members`)).status).toBe(404)
    expect((await api(other, `/api/teams/${ownerTeam.id}/invites`)).status).toBe(404)
    expect((await api(other, '/api/watches', inTeam(ownerTeam.id))).status).toBe(404)
    expect((await api(other, `/api/watches/${ownerWatch}`, inTeam(ownerTeam.id))).status).toBe(404)
    expect((await api(other, '/api/watches', inTeam('not-a-uuid'))).status).toBe(404)
    // In their own team the watch of another team is a 404 too.
    expect((await api(other, `/api/watches/${ownerWatch}`, inTeam(otherTeam.id))).status).toBe(404)
    expect((await api(other, `/api/teams/${ownerTeam.id}`, { method: 'PATCH', body: JSON.stringify({ name: 'taken' }) })).status).toBe(404)
    expect((await api(other, `/api/teams/${ownerTeam.id}`, { method: 'DELETE' })).status).toBe(404)
    expect((await api(other, `/api/teams/${ownerTeam.id}/invites`, { method: 'POST', body: JSON.stringify({ role: 'admin' }) })).status).toBe(404)
  })

  it('needs a session for invites and team routes', async () => {
    expect((await api(null, '/api/teams')).status).toBe(401)
    expect((await api(null, `/api/teams/${ownerTeam.id}/members`)).status).toBe(401)
    expect((await api(null, `/api/invites/${'a'.repeat(43)}`)).status).toBe(401)
    expect((await api(null, `/api/invites/${'a'.repeat(43)}/accept`, { method: 'POST' })).status).toBe(401)
  })

  it('refuses unknown, malformed and revoked invite links with one answer', async () => {
    expect((await api(other, `/api/invites/${'a'.repeat(43)}`)).status).toBe(410)
    expect((await api(other, '/api/invites/short')).status).toBe(410)
    const revoked = await invite(owner, ownerTeam.id, 'member')
    expect((await api(owner, `/api/teams/${ownerTeam.id}/invites/${revoked.id}`, { method: 'DELETE' })).status).toBe(204)
    expect((await api(other, `/api/invites/${revoked.token}`)).status).toBe(410)
    expect((await join(other, revoked.token)).status).toBe(410)
  })

  it.runIf(hasDb)('refuses an expired invite link', async () => {
    const expired = await invite(owner, ownerTeam.id, 'member')
    await useDb().update(schema.teamInvites).set({ expiresAt: new Date(Date.now() - 1000) }).where(eq(schema.teamInvites.tokenHash, hashToken(expired.token)))
    expect((await join(other, expired.token)).status).toBe(410)
  })

  it('never hands out ownership through an invite', async () => {
    const res = await api(owner, `/api/teams/${ownerTeam.id}/invites`, { method: 'POST', body: JSON.stringify({ role: 'owner' }) })
    expect(res.status).toBe(400)
  })

  it('lets one person join once with an invite link', async () => {
    const link = await invite(owner, ownerTeam.id, 'viewer')
    const preview = await (await api(viewer, `/api/invites/${link.token}`)).json()
    expect(preview).toMatchObject({ teamName: ownerTeam.name, role: 'viewer', alreadyMember: false })
    expect((await join(viewer, link.token)).status).toBe(200)
    // Used up: nobody else gets in with it.
    expect((await join(other, link.token)).status).toBe(410)
    const members = await (await api(owner, `/api/teams/${ownerTeam.id}/members`)).json() as { name: string, role: string }[]
    expect(members.map(m => m.role).sort()).toEqual(['owner', 'viewer'])
  })

  it('lets a viewer read the team and nothing more', async () => {
    const h = (init: RequestInit = {}) => inTeam(ownerTeam.id, init)
    expect((await api(viewer, '/api/watches', h())).status).toBe(200)
    expect((await api(viewer, `/api/watches/${ownerWatch}`, h())).status).toBe(200)
    expect((await api(viewer, '/api/channels', h())).status).toBe(200)
    expect((await api(viewer, '/api/watches', h({ method: 'POST', body: watchBody() }))).status).toBe(403)
    expect((await api(viewer, `/api/watches/${ownerWatch}`, h({ method: 'PUT', body: watchBody() }))).status).toBe(403)
    expect((await api(viewer, `/api/watches/${ownerWatch}`, h({ method: 'DELETE' }))).status).toBe(403)
    expect((await api(viewer, '/api/channels', h({ method: 'POST', body: JSON.stringify({ type: 'slack', name: 'x', url: 'https://hooks.slack.com/services/T0/B0/x' }) }))).status).toBe(403)
    expect((await api(viewer, `/api/channels/${ownerChannel}`, h({ method: 'PATCH', body: JSON.stringify({ name: 'x' }) }))).status).toBe(403)
    expect((await api(viewer, `/api/channels/${ownerChannel}`, h({ method: 'DELETE' }))).status).toBe(403)
    expect((await api(viewer, `/api/channels/${ownerChannel}/test`, h({ method: 'POST' }))).status).toBe(403)
    expect((await api(viewer, `/api/teams/${ownerTeam.id}/invites`, { method: 'POST', body: JSON.stringify({ role: 'viewer' }) })).status).toBe(403)
    expect((await api(viewer, `/api/teams/${ownerTeam.id}/invites`)).status).toBe(403)
    expect((await api(viewer, `/api/teams/${ownerTeam.id}`, { method: 'PATCH', body: JSON.stringify({ name: 'mine now' }) })).status).toBe(403)
    expect((await api(viewer, `/api/teams/${ownerTeam.id}`, { method: 'DELETE' })).status).toBe(403)
    expect((await api(viewer, `/api/teams/${ownerTeam.id}/transfer`, { method: 'POST', body: JSON.stringify({ userId: '00000000-0000-4000-8000-000000000000' }) })).status).toBe(403)
  })

  it('lets a viewer read the inventory and change nothing in it', async () => {
    const h = (init: RequestInit = {}) => inTeam(ownerTeam.id, init)
    const added = await api(owner, '/api/inventory', h({ method: 'POST', body: JSON.stringify({ items: [{ kind: 'package', ecosystem: 'npm', name: `${tag}-pkg` }] }) }))
    expect(added.status).toBe(201)
    const [itemId] = (await added.json() as { ids: string[] }).ids
    const list = await api(viewer, '/api/inventory', h())
    expect(list.status).toBe(200)
    expect((await list.json() as { id: string }[]).some(i => i.id === itemId)).toBe(true)
    expect((await api(viewer, '/api/inventory', h({ method: 'POST', body: JSON.stringify({ items: [{ kind: 'package', ecosystem: 'npm', name: 'x' }] }) }))).status).toBe(403)
    expect((await api(viewer, `/api/inventory/${itemId}`, h({ method: 'PATCH', body: JSON.stringify({ note: 'mine' }) }))).status).toBe(403)
    expect((await api(viewer, `/api/inventory/${itemId}`, h({ method: 'DELETE' }))).status).toBe(403)
    expect((await api(owner, `/api/inventory/${itemId}`, h({ method: 'DELETE' }))).status).toBe(204)
  })

  it('gives a viewer read-only tokens that see the team', async () => {
    const token = await newTokenIn(viewer, ownerTeam.id, ['read', 'write'])
    expect(token.scopes).toEqual(['read'])
    const list = await (await v1(token.token, '/api/v1/watches')).json() as { id: string }[]
    expect(list.map(w => w.id)).toContain(ownerWatch)
    expect((await v1(token.token, '/api/v1/watches', { method: 'POST', body: watchBody() })).status).toBe(403)
    expect((await v1(token.token, `/api/v1/watches/${ownerWatch}`, { method: 'DELETE' })).status).toBe(403)
  })

  it('narrows a write token to the role the member has now', async () => {
    const res = await api(owner, '/api/watches', inTeam(ownerTeam.id))
    expect(res.status).toBe(200)
    const members = await (await api(owner, `/api/teams/${ownerTeam.id}/members`)).json() as { userId: string, role: string }[]
    const viewerId = members.find(m => m.role === 'viewer')!.userId
    expect((await api(owner, `/api/teams/${ownerTeam.id}/members/${viewerId}`, { method: 'PATCH', body: JSON.stringify({ role: 'member' }) })).status).toBe(200)
    const token = await newTokenIn(viewer, ownerTeam.id, ['read', 'write'])
    expect(token.scopes).toEqual(['read', 'write'])
    const created = await v1(token.token, '/api/v1/watches', { method: 'POST', body: watchBody({ name: `${tag} by member` }) })
    expect(created.status).toBe(201)
    // Back to viewer: the same token can no longer write.
    expect((await api(owner, `/api/teams/${ownerTeam.id}/members/${viewerId}`, { method: 'PATCH', body: JSON.stringify({ role: 'viewer' }) })).status).toBe(200)
    expect((await v1(token.token, '/api/v1/watches', { method: 'POST', body: watchBody() })).status).toBe(403)
  })

  it('keeps members out of member management and admins away from the owner', async () => {
    const members = await (await api(owner, `/api/teams/${ownerTeam.id}/members`)).json() as { userId: string, role: string }[]
    const ownerId = members.find(m => m.role === 'owner')!.userId
    const viewerId = members.find(m => m.role === 'viewer')!.userId
    await api(owner, `/api/teams/${ownerTeam.id}/members/${viewerId}`, { method: 'PATCH', body: JSON.stringify({ role: 'member' }) })
    expect((await api(viewer, `/api/teams/${ownerTeam.id}/members/${ownerId}`, { method: 'DELETE' })).status).toBe(403)
    expect((await api(viewer, `/api/teams/${ownerTeam.id}/invites`, { method: 'POST', body: JSON.stringify({ role: 'viewer' }) })).status).toBe(403)

    await api(owner, `/api/teams/${ownerTeam.id}/members/${viewerId}`, { method: 'PATCH', body: JSON.stringify({ role: 'admin' }) })
    expect((await api(viewer, `/api/teams/${ownerTeam.id}/members/${ownerId}`, { method: 'PATCH', body: JSON.stringify({ role: 'viewer' }) })).status).toBe(403)
    expect((await api(viewer, `/api/teams/${ownerTeam.id}/members/${ownerId}`, { method: 'DELETE' })).status).toBe(403)
    expect((await api(viewer, `/api/teams/${ownerTeam.id}`, { method: 'DELETE' })).status).toBe(403)
    expect((await api(viewer, `/api/teams/${ownerTeam.id}/members/${viewerId}`, { method: 'PATCH', body: JSON.stringify({ role: 'member' }) })).status).toBe(409)
    // An admin does invite people.
    const link = await invite(viewer, ownerTeam.id, 'member')
    expect((await join(joiner, link.token)).status).toBe(200)
  })

  it('cuts a removed member off, tokens included', async () => {
    const token = await newTokenIn(joiner, ownerTeam.id, ['read'])
    expect((await v1(token.token, '/api/v1/watches')).status).toBe(200)
    const members = await (await api(owner, `/api/teams/${ownerTeam.id}/members`)).json() as { userId: string, name: string }[]
    const joinerId = members.find(m => m.name.endsWith(`${tag}-joiner`))!.userId
    expect((await api(viewer, `/api/teams/${ownerTeam.id}/members/${joinerId}`, { method: 'DELETE' })).status).toBe(204)
    expect((await api(joiner, '/api/watches', inTeam(ownerTeam.id))).status).toBe(404)
    expect((await v1(token.token, '/api/v1/watches')).status).toBe(401)
  })

  it('does not let the owner leave, and lets anyone else', async () => {
    expect((await api(owner, `/api/teams/${ownerTeam.id}/leave`, { method: 'POST' })).status).toBe(409)
    const link = await invite(owner, ownerTeam.id, 'viewer')
    expect((await join(other, link.token)).status).toBe(200)
    const token = await newTokenIn(other, ownerTeam.id, ['read'])
    expect((await api(other, `/api/teams/${ownerTeam.id}/leave`, { method: 'POST' })).status).toBe(204)
    expect((await api(other, '/api/watches', inTeam(ownerTeam.id))).status).toBe(404)
    expect((await v1(token.token, '/api/v1/watches')).status).toBe(401)
  })

  it('caps the teams a free account owns, also on a transfer', async () => {
    expect((await api(other, '/api/teams', { method: 'POST', body: JSON.stringify({ name: `${tag} second` }) })).status).toBe(422)
    const link = await invite(owner, ownerTeam.id, 'member')
    expect((await join(other, link.token)).status).toBe(200)
    const members = await (await api(owner, `/api/teams/${ownerTeam.id}/members`)).json() as { userId: string, name: string }[]
    const otherId = members.find(m => m.name.endsWith(`${tag}-other`))!.userId
    expect((await api(owner, `/api/teams/${ownerTeam.id}/transfer`, { method: 'POST', body: JSON.stringify({ userId: otherId }) })).status).toBe(422)
  })

  it('hands a team over, and the new owner\'s account then cannot be deleted', async () => {
    // The joiner owns no team, so they can take this one.
    const link = await invite(owner, ownerTeam.id, 'member')
    expect((await join(joiner, link.token)).status).toBe(200)
    const members = await (await api(owner, `/api/teams/${ownerTeam.id}/members`)).json() as { userId: string, name: string }[]
    const joinerId = members.find(m => m.name.endsWith(`${tag}-joiner`))!.userId
    expect((await api(owner, `/api/teams/${ownerTeam.id}/transfer`, { method: 'POST', body: JSON.stringify({ userId: joinerId }) })).status).toBe(200)
    expect((await teamsOf(owner)).items.find(t => t.id === ownerTeam.id)?.role).toBe('admin')
    expect((await teamsOf(joiner)).items.find(t => t.id === ownerTeam.id)?.role).toBe('owner')
    // The watch stayed with the team.
    expect((await api(joiner, `/api/watches/${ownerWatch}`, inTeam(ownerTeam.id))).status).toBe(200)
    expect((await api(joiner, '/api/account', { method: 'DELETE' })).status).toBe(409)
    // The old owner owns nothing now, so they may create a team again.
    expect((await api(owner, '/api/teams', { method: 'POST', body: JSON.stringify({ name: `${tag} fresh` }) })).status).toBe(201)
  })

  it('keeps a token to the team it was made in', async () => {
    const fresh = (await teamsOf(owner)).items.find(t => t.name === `${tag} fresh`)!
    const token = await newTokenIn(owner, fresh.id, ['read'])
    const list = await (await v1(token.token, '/api/v1/watches')).json() as { id: string }[]
    expect(list.map(w => w.id)).not.toContain(ownerWatch)
    // A team header cannot move a token to another team.
    const moved = await v1(token.token, '/api/v1/watches', { headers: { 'x-cvewatch-team': ownerTeam.id } })
    expect((await moved.json() as { id: string }[]).map(w => w.id)).not.toContain(ownerWatch)
  })

  it.runIf(process.env.CVEWATCH_TEST_ADMIN)('locks a team whose owner is suspended', async () => {
    const admin = await login(process.env.CVEWATCH_TEST_ADMIN!)
    const members = await (await api(owner, `/api/teams/${ownerTeam.id}/members`)).json() as { userId: string, role: string }[]
    const ownerId = members.find(m => m.role === 'owner')!.userId
    expect((await api(admin, `/api/admin/users/${ownerId}/suspend`, { method: 'POST', body: JSON.stringify({ suspended: true }) })).status).toBe(200)
    try {
      expect((await api(owner, '/api/watches', inTeam(ownerTeam.id))).status).toBe(403)
    }
    finally {
      await api(admin, `/api/admin/users/${ownerId}/suspend`, { method: 'POST', body: JSON.stringify({ suspended: false }) })
    }
    expect((await api(owner, '/api/watches', inTeam(ownerTeam.id))).status).toBe(200)
  })
})
