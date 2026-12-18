import { and, eq, sql } from 'drizzle-orm'
import { z } from 'zod'
import { adminPageSize, watchSorts, watchStates } from '../../../../shared/admin'
import { pageQuery, pageWindow, requireAdmin } from '../../../utils/admin'
import { useDb, schema } from '../../../utils/db'

const query = z.object({
  ...pageQuery,
  sort: z.enum(watchSorts).default('created'),
  status: z.enum(watchStates).default('all'),
  q: z.string().trim().max(100).default(''),
})

// Every watch with its team and the team's owner. Rules and filters go out in full: they are not
// credentials, and the page keeps them covered until the admin asks for them.
export default defineEventHandler(async (event) => {
  await requireAdmin(event)
  const { page, sort, dir, status, q } = await getValidatedQuery(event, query.parse)
  const db = useDb()
  const { users, teams, watches, watchChannels, alerts } = schema

  // Qualified on purpose: inside a subquery a bare "id" binds to the subquery's own table.
  const watchId = sql.raw('"watches"."id"')
  const channelCount = sql<number>`(select count(*) from ${watchChannels} wc where wc.watch_id = ${watchId})::int`
  const alerts30d = sql<number>`(select count(*) from ${alerts} a where a.watch_id = ${watchId} and a.created_at > now() - interval '30 days')::int`
  const lastAlertAt = sql<Date | null>`(select max(a.created_at) from ${alerts} a where a.watch_id = ${watchId})`

  const column = {
    created: sql`${watches.createdAt}`,
    name: sql`lower(${watches.name})`,
    owner: sql`lower(${users.name})`,
    alerts: alerts30d,
  }[sort]
  // Inlined, not bound: it is one of two fixed words.
  const order = sql`${column} ${sql.raw(dir)}, ${watches.createdAt} desc, ${watches.id}`

  const like = `%${q.replace(/[\\%_]/g, m => `\\${m}`)}%`
  const filters = [
    q ? sql`(${watches.name} ilike ${like} or ${users.name} ilike ${like} or ${teams.name} ilike ${like})` : undefined,
    status === 'enabled' ? eq(watches.enabled, true) : undefined,
    status === 'paused' ? eq(watches.enabled, false) : undefined,
  ].filter(Boolean)
  const where = filters.length ? and(...filters) : undefined
  const { limit, offset } = pageWindow(page)

  const [items, [total]] = await Promise.all([
    db.select({
      id: watches.id,
      name: watches.name,
      enabled: watches.enabled,
      mode: watches.mode,
      digestHour: watches.digestHour,
      digestDay: watches.digestDay,
      digestTimeZone: watches.digestTimeZone,
      rules: watches.rules,
      filters: watches.filters,
      channels: channelCount,
      alerts30d,
      lastAlertAt,
      createdAt: watches.createdAt,
      updatedAt: watches.updatedAt,
      teamId: teams.id,
      teamName: teams.name,
      ownerId: users.id,
      ownerName: users.name,
      ownerSuspendedAt: users.suspendedAt,
    }).from(watches).innerJoin(teams, eq(teams.id, watches.teamId)).innerJoin(users, eq(users.id, teams.ownerId))
      .where(where).orderBy(order).limit(limit).offset(offset),
    db.select({ count: sql<number>`count(*)::int` })
      .from(watches).innerJoin(teams, eq(teams.id, watches.teamId)).innerJoin(users, eq(users.id, teams.ownerId)).where(where),
  ])

  return { items, total: total?.count ?? 0, page, pageSize: adminPageSize }
})
