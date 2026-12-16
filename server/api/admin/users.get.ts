import { sql } from 'drizzle-orm'
import { z } from 'zod'
import { requireAdmin } from '../../utils/admin'
import { useDb, schema } from '../../utils/db'

const pageSize = 50

const query = z.object({
  page: z.coerce.number().int().min(1).max(10000).default(1),
  sort: z.enum(['login', 'created', 'api', 'alerts', 'watches']).default('login'),
  q: z.string().trim().max(100).default(''),
})

// Users with their usage. Every count is a correlated subquery on an indexed user_id,
// which stays cheap at this app's size and keeps one row per user.
export default defineEventHandler(async (event) => {
  await requireAdmin(event)
  const { page, sort, q } = await getValidatedQuery(event, query.parse)
  const db = useDb()
  const { users, watches, channels, alerts, deliveries, userApiUsage } = schema

  // Qualified on purpose: drizzle prints a column of a single-table select without its
  // table, and inside a subquery a bare "id" would bind to the subquery's own table.
  const outerId = sql.raw('"users"."id"')
  const watchCount = sql<number>`(select count(*) from ${watches} w where w.user_id = ${outerId})::int`
  const channelCount = sql<number>`(select count(*) from ${channels} c where c.user_id = ${outerId})::int`
  const alerts30d = sql<number>`(select count(*) from ${alerts} a join ${watches} w on w.id = a.watch_id where w.user_id = ${outerId} and a.created_at > now() - interval '30 days')::int`
  const failed30d = sql<number>`(select count(*) from ${deliveries} d join ${channels} c on c.id = d.channel_id where c.user_id = ${outerId} and d.status = 'failed' and d.created_at > now() - interval '30 days')::int`
  const api7d = sql<number>`(select coalesce(sum(u.requests), 0) from ${userApiUsage} u where u.user_id = ${outerId} and u.day > current_date - 7)::int`
  const apiErrors7d = sql<number>`(select coalesce(sum(u.errors), 0) from ${userApiUsage} u where u.user_id = ${outerId} and u.day > current_date - 7)::int`

  const order = {
    login: sql`${users.lastLoginAt} desc`,
    created: sql`${users.createdAt} desc`,
    api: sql`${api7d} desc, ${users.lastLoginAt} desc`,
    alerts: sql`${alerts30d} desc, ${users.lastLoginAt} desc`,
    watches: sql`${watchCount} desc, ${users.lastLoginAt} desc`,
  }[sort]

  const where = q ? sql`${users.name} ilike ${`%${q.replace(/[\\%_]/g, m => `\\${m}`)}%`}` : sql`true`

  const [rows, [total]] = await Promise.all([
    db.select({
      id: users.id,
      name: users.name,
      provider: users.provider,
      createdAt: users.createdAt,
      lastLoginAt: users.lastLoginAt,
      watches: watchCount,
      channels: channelCount,
      alerts30d,
      failed30d,
      api7d,
      apiErrors7d,
    }).from(users).where(where).orderBy(order).limit(pageSize).offset((page - 1) * pageSize),
    db.select({ count: sql<number>`count(*)::int` }).from(users).where(where),
  ])

  return { users: rows, total: total?.count ?? 0, page, pageSize }
})
