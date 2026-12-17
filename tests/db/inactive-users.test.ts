import { eq, inArray } from 'drizzle-orm'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { schema, useDb } from '../../server/utils/db'
import { pruneInactiveUsers } from '../../server/utils/inactive-users'
import { defaultFilters } from '../../shared/types'

// Talks to the database directly: NUXT_DATABASE_URL=postgres://... pnpm test:db
// Every run is narrowed to this file's own users, so nothing else in the database is touched.
const run = process.env.NUXT_DATABASE_URL || process.env.DATABASE_URL ? describe : describe.skip

const tag = `zzinactive${Date.now().toString(36)}`
const day = 24 * 3600 * 1000
const longAgo = new Date(Date.now() - 400 * day)
const lately = new Date(Date.now() - 10 * day)

run('inactive account cleanup', () => {
  const db = useDb()
  const ids: Record<string, string> = {}

  async function user(key: string, values: Partial<typeof schema.users.$inferInsert> = {}) {
    const [row] = await db.insert(schema.users)
      .values({ provider: 'test', providerId: `${tag}-${key}`, name: `${tag}-${key}`, lastLoginAt: longAgo, createdAt: longAgo, ...values })
      .returning()
    ids[key] = row!.id
    return row!.id
  }

  async function team(ownerId: string, members: string[] = []) {
    const [row] = await db.insert(schema.teams).values({ name: tag, ownerId }).returning()
    await db.insert(schema.teamMembers).values([
      { teamId: row!.id, userId: ownerId, role: 'owner' },
      ...members.map(userId => ({ teamId: row!.id, userId, role: 'member' as const })),
    ])
    return row!.id
  }

  async function watchWithChannel(teamId: string, channel: Partial<typeof schema.channels.$inferInsert>, enabled = true) {
    const [c] = await db.insert(schema.channels).values({ teamId, type: 'slack', name: tag, secret: 'unused', hint: 'unused', ...channel }).returning()
    const [w] = await db.insert(schema.watches).values({ teamId, name: tag, enabled, rules: [{ type: 'keyword', value: tag }], filters: defaultFilters }).returning()
    await db.insert(schema.watchChannels).values({ watchId: w!.id, channelId: c!.id })
  }

  beforeAll(async () => {
    // Deleted: nothing set up at all.
    await team(await user('empty'))
    // Deleted: the only channel failed on every send this year.
    await watchWithChannel(await team(await user('failing')), { lastErrorAt: lately, consecutiveFailures: 3 })
    // Deleted: the channel was disabled after failing.
    await watchWithChannel(await team(await user('disabled')), { lastErrorAt: lately, disabledAt: lately })
    // Deleted: the watch is switched off, even though its channel works.
    await watchWithChannel(await team(await user('off')), { lastSuccessAt: lately }, false)
    // Kept: alerts went out this year.
    await watchWithChannel(await team(await user('working')), { lastSuccessAt: lately, lastErrorAt: lately })
    // Kept: a running watch that had nothing to send.
    await watchWithChannel(await team(await user('quiet')), {})
    // Kept: signed in lately.
    await team(await user('recent', { lastLoginAt: lately }))
    // Kept: used an API token lately.
    const tokenUser = await user('token')
    const tokenTeam = await team(tokenUser)
    await db.insert(schema.apiTokens).values({ userId: tokenUser, teamId: tokenTeam, name: tag, prefix: 'cvw_test', tokenHash: `${tag}-hash`, scopes: ['read'], lastUsedAt: lately })
    // Kept: suspended accounts are for the admin to decide.
    await team(await user('suspended', { suspendedAt: longAgo }))
    // Kept: a member of someone else's team whose watch works.
    const member = await user('member')
    await team(member)
    await watchWithChannel(await team(await user('host', { lastLoginAt: lately }), [member]), { lastSuccessAt: lately })
    // Deleted, team handed to the active member who is still in it.
    const heir = await user('heir', { lastLoginAt: lately })
    await team(heir)
    ids.sharedTeam = await team(await user('leaver'), [heir])
  })

  afterAll(async () => {
    const users = Object.entries(ids).filter(([key]) => key !== 'sharedTeam').map(([, id]) => id)
    await db.delete(schema.teams).where(inArray(schema.teams.ownerId, users))
    await db.delete(schema.users).where(inArray(schema.users.id, users))
  })

  it('deletes only accounts unused for a year without a working watch', async () => {
    const userIds = Object.entries(ids).filter(([key]) => key !== 'sharedTeam').map(([, id]) => id)
    const deleted = await pruneInactiveUsers({ userIds })
    const left = new Set((await db.select({ id: schema.users.id }).from(schema.users).where(inArray(schema.users.id, userIds))).map(r => r.id))
    const gone = Object.keys(ids).filter(key => key !== 'sharedTeam' && !left.has(ids[key]!)).sort()
    expect(gone).toEqual(['disabled', 'empty', 'failing', 'leaver', 'off'])
    expect(deleted).toBe(5)
  })

  it('hands a team with other members to them', async () => {
    const [shared] = await db.select().from(schema.teams).where(eq(schema.teams.id, ids.sharedTeam!))
    expect(shared?.ownerId).toBe(ids.heir)
  })

  it('does nothing on a second run', async () => {
    const userIds = Object.entries(ids).filter(([key]) => key !== 'sharedTeam').map(([, id]) => id)
    expect(await pruneInactiveUsers({ userIds })).toBe(0)
  })
})
