import { and, eq, gt, isNotNull, isNull, sql } from 'drizzle-orm'
import { z } from 'zod'
import { adminPageSize, channelSorts, channelStates } from '../../../../shared/admin'
import { channelTypes } from '../../../../shared/types'
import { pageQuery, pageWindow, requireAdmin } from '../../../utils/admin'
import { useDb, schema } from '../../../utils/db'

const query = z.object({
  ...pageQuery,
  sort: z.enum(channelSorts).default('created'),
  status: z.enum(channelStates).default('all'),
  type: z.enum(['all', ...channelTypes]).default('all'),
  q: z.string().trim().max(100).default(''),
})

// Every channel with its team and the team's owner and delivery health. The encrypted secret is not
// selected: the full URL or chat id only comes from the reveal route, one channel
// at a time, and that call is logged.
export default defineEventHandler(async (event) => {
  await requireAdmin(event)
  const { page, sort, dir, status, type, q } = await getValidatedQuery(event, query.parse)
  const db = useDb()
  const { users, teams, channels, watchChannels, deliveries } = schema

  // Qualified on purpose: inside a subquery a bare "id" binds to the subquery's own table.
  const channelId = sql.raw('"channels"."id"')
  const watchCount = sql<number>`(select count(*) from ${watchChannels} wc where wc.channel_id = ${channelId})::int`
  const sent30d = sql<number>`(select count(*) from ${deliveries} d where d.channel_id = ${channelId} and d.status = 'sent' and d.created_at > now() - interval '30 days')::int`
  const failed30d = sql<number>`(select count(*) from ${deliveries} d where d.channel_id = ${channelId} and d.status = 'failed' and d.created_at > now() - interval '30 days')::int`

  const column = {
    created: sql`${channels.createdAt}`,
    name: sql`lower(${channels.name})`,
    owner: sql`lower(${users.name})`,
    failed: failed30d,
  }[sort]
  // Inlined, not bound: it is one of two fixed words.
  const order = sql`${column} ${sql.raw(dir)}, ${channels.createdAt} desc, ${channels.id}`

  const like = `%${q.replace(/[\\%_]/g, m => `\\${m}`)}%`
  const filters = [
    q ? sql`(${channels.name} ilike ${like} or ${users.name} ilike ${like} or ${teams.name} ilike ${like})` : undefined,
    type !== 'all' ? eq(channels.type, type) : undefined,
    status === 'ok' ? and(isNull(channels.disabledAt), eq(channels.consecutiveFailures, 0)) : undefined,
    status === 'failing' ? and(isNull(channels.disabledAt), gt(channels.consecutiveFailures, 0)) : undefined,
    status === 'disabled' ? isNotNull(channels.disabledAt) : undefined,
  ].filter(Boolean)
  const where = filters.length ? and(...filters) : undefined
  const { limit, offset } = pageWindow(page)

  const [items, [total]] = await Promise.all([
    db.select({
      id: channels.id,
      type: channels.type,
      name: channels.name,
      hint: channels.hint,
      heartbeat: channels.heartbeat,
      consecutiveFailures: channels.consecutiveFailures,
      lastSuccessAt: channels.lastSuccessAt,
      lastErrorAt: channels.lastErrorAt,
      lastError: channels.lastError,
      disabledAt: channels.disabledAt,
      watches: watchCount,
      sent30d,
      failed30d,
      createdAt: channels.createdAt,
      teamId: teams.id,
      teamName: teams.name,
      ownerId: users.id,
      ownerName: users.name,
      ownerSuspendedAt: users.suspendedAt,
    }).from(channels).innerJoin(teams, eq(teams.id, channels.teamId)).innerJoin(users, eq(users.id, teams.ownerId))
      .where(where).orderBy(order).limit(limit).offset(offset),
    db.select({ count: sql<number>`count(*)::int` })
      .from(channels).innerJoin(teams, eq(teams.id, channels.teamId)).innerJoin(users, eq(users.id, teams.ownerId)).where(where),
  ])

  return { items, total: total?.count ?? 0, page, pageSize: adminPageSize }
})
