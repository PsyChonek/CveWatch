import { and, sql } from 'drizzle-orm'
import { z } from 'zod'
import { adminPageSize, userSorts, userStatuses } from '../../../../shared/admin'
import { pageQuery, pageWindow, requireAdmin } from '../../../utils/admin'
import { isAdmin } from '../../../utils/auth'
import { useDb, schema } from '../../../utils/db'

const query = z.object({
  ...pageQuery,
  sort: z.enum(userSorts).default('login'),
  status: z.enum(userStatuses).default('all'),
  q: z.string().trim().max(100).default(''),
})

// Users with their usage. Watches, channels, alerts and failures count what is in the
// teams the user owns. Every count is a correlated subquery on an indexed column, which
// stays cheap at this app's size and keeps one row per user.
export default defineEventHandler(async (event) => {
  await requireAdmin(event)
  const { page, sort, dir, status, q } = await getValidatedQuery(event, query.parse)
  const db = useDb()
  const { users, teams, teamMembers, watches, channels, alerts, deliveries, userApiUsage } = schema

  // Qualified on purpose: drizzle prints a column of a single-table select without its
  // table, and inside a subquery a bare "id" would bind to the subquery's own table.
  const outerId = sql.raw('"users"."id"')
  const watchCount = sql<number>`(select count(*) from ${watches} w join ${teams} t on t.id = w.team_id where t.owner_id = ${outerId})::int`
  const channelCount = sql<number>`(select count(*) from ${channels} c join ${teams} t on t.id = c.team_id where t.owner_id = ${outerId})::int`
  const alerts30d = sql<number>`(select count(*) from ${alerts} a join ${watches} w on w.id = a.watch_id join ${teams} t on t.id = w.team_id where t.owner_id = ${outerId} and a.created_at > now() - interval '30 days')::int`
  const failed30d = sql<number>`(select count(*) from ${deliveries} d join ${channels} c on c.id = d.channel_id join ${teams} t on t.id = c.team_id where t.owner_id = ${outerId} and d.status = 'failed' and d.created_at > now() - interval '30 days')::int`
  const teamCount = sql<number>`(select count(*) from ${teamMembers} m where m.user_id = ${outerId})::int`
  const api7d = sql<number>`(select coalesce(sum(u.requests), 0) from ${userApiUsage} u where u.user_id = ${outerId} and u.metric = 'requests' and u.day > current_date - 7)::int`
  const apiErrors7d = sql<number>`(select coalesce(sum(u.errors), 0) from ${userApiUsage} u where u.user_id = ${outerId} and u.metric = 'requests' and u.day > current_date - 7)::int`

  const column = {
    name: sql`lower(${users.name})`,
    login: sql`${users.lastLoginAt}`,
    created: sql`${users.createdAt}`,
    watches: watchCount,
    channels: channelCount,
    alerts: alerts30d,
    failed: failed30d,
    api: api7d,
  }[sort]
  // Inlined, not bound: it is one of two fixed words.
  const order = sql`${column} ${sql.raw(dir)}, ${users.lastLoginAt} desc, ${users.id}`

  const filters = [
    q ? sql`${users.name} ilike ${`%${q.replace(/[\\%_]/g, m => `\\${m}`)}%`}` : undefined,
    status === 'active' ? sql`${users.suspendedAt} is null` : undefined,
    status === 'suspended' ? sql`${users.suspendedAt} is not null` : undefined,
  ].filter(Boolean)
  const where = filters.length ? and(...filters) : undefined

  const [rows, [total]] = await Promise.all([
    db.select({
      id: users.id,
      name: users.name,
      provider: users.provider,
      providerId: users.providerId,
      plan: users.plan,
      createdAt: users.createdAt,
      lastLoginAt: users.lastLoginAt,
      suspendedAt: users.suspendedAt,
      teams: teamCount,
      watches: watchCount,
      channels: channelCount,
      alerts30d,
      failed30d,
      api7d,
      apiErrors7d,
    }).from(users).where(where).orderBy(order).limit(pageWindow(page).limit).offset(pageWindow(page).offset),
    db.select({ count: sql<number>`count(*)::int` }).from(users).where(where),
  ])

  return {
    // The provider id is only used to work out the admin flag; it does not leave the server.
    items: rows.map(({ providerId, ...r }) => ({ ...r, admin: isAdmin(r.provider, providerId) })),
    total: total?.count ?? 0,
    page,
    pageSize: adminPageSize,
  }
})
