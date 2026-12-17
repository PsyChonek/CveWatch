import { and, asc, eq, gte, inArray, isNull, lt, notExists, notInArray, or, sql } from 'drizzle-orm'
import type { SQL } from 'drizzle-orm'
import { alias } from 'drizzle-orm/pg-core'
import { parseAdminList } from '../../shared/admin'
import { useDb, schema } from './db'
import { logger } from './logger'
import { releaseOwnedTeams } from './teams'

type Db = ReturnType<typeof useDb>
type Tx = Parameters<Parameters<Db['transaction']>[0]>[0]

// An account nobody has used for this long, and that sends nothing useful, is deleted.
export const inactiveDays = 365

// A wrong condition here deletes accounts, so one run removes at most this many; the
// rest wait for the next night and show up in the log first.
const runCap = 50

// Who counts as inactive at `cutoff`. Any one of these keeps the account:
// - a sign-in, an API token call or a signed-in API request since the cutoff;
// - a running watch in any team they are in: enabled, in a team whose owner is not
//   suspended, linked to a channel that is not disabled and has not failed on every
//   send since the cutoff. A quiet channel (no error in the window) counts as running.
// Suspended accounts stay for the admin to decide, and admins are never deleted.
function inactiveSince(db: Db | Tx, cutoff: Date): SQL {
  const { users, apiTokens, userApiUsage, teamMembers, teams, watches, watchChannels, channels } = schema
  const owner = alias(users, 'owner')
  const one = { one: sql`1` }
  const admins = [...parseAdminList(process.env.NUXT_ADMIN_USERS)]
  return and(
    isNull(users.suspendedAt),
    lt(users.lastLoginAt, cutoff),
    admins.length ? notInArray(sql`${users.provider} || ':' || ${users.providerId}`, admins) : undefined,
    notExists(db.select(one).from(apiTokens)
      .where(and(eq(apiTokens.userId, users.id), gte(apiTokens.lastUsedAt, cutoff)))),
    notExists(db.select(one).from(userApiUsage)
      .where(and(eq(userApiUsage.userId, users.id), gte(userApiUsage.day, cutoff.toISOString().slice(0, 10))))),
    notExists(db.select(one).from(teamMembers)
      .innerJoin(teams, eq(teams.id, teamMembers.teamId))
      .innerJoin(owner, eq(owner.id, teams.ownerId))
      .innerJoin(watches, eq(watches.teamId, teamMembers.teamId))
      .innerJoin(watchChannels, eq(watchChannels.watchId, watches.id))
      .innerJoin(channels, eq(channels.id, watchChannels.channelId))
      .where(and(
        eq(teamMembers.userId, users.id),
        isNull(owner.suspendedAt),
        eq(watches.enabled, true),
        isNull(channels.disabledAt),
        or(gte(channels.lastSuccessAt, cutoff), isNull(channels.lastErrorAt), lt(channels.lastErrorAt, cutoff)),
      ))),
  )!
}

// Deletes inactive accounts like an admin delete does: teams only they are in go with
// them, a team with other members passes to its longest-standing admin, else member.
// `userIds` narrows the run to those accounts (the tests use it on a shared database).
export async function pruneInactiveUsers({ now = new Date(), userIds }: { now?: Date, userIds?: string[] } = {}) {
  const db = useDb()
  const { users } = schema
  const cutoff = new Date(now.getTime() - inactiveDays * 24 * 3600 * 1000)
  const candidates = await db.select({ id: users.id }).from(users)
    .where(and(inactiveSince(db, cutoff), userIds ? inArray(users.id, userIds) : undefined))
    .orderBy(asc(users.lastLoginAt))
    .limit(runCap)
  let deleted = 0
  for (const { id } of candidates) {
    const gone = await db.transaction(async (tx) => {
      // Lock and check again: a sign-in or a token call since the select keeps the account.
      const [still] = await tx.select({ id: users.id }).from(users)
        .where(and(eq(users.id, id), inactiveSince(tx, cutoff)))
        .for('update')
      if (!still) return false
      await releaseOwnedTeams(id, { handOver: true }, tx)
      await tx.delete(users).where(eq(users.id, id))
      return true
    })
    if (gone) {
      deleted++
      logger.info('inactive account deleted', { userId: id })
    }
  }
  if (candidates.length) logger.info('inactive accounts pruned', { deleted, capped: candidates.length === runCap })
  return deleted
}
