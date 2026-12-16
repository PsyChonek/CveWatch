import { and, eq, gte, inArray, sql } from 'drizzle-orm'
import { requireUserId } from '../../utils/auth'
import { useDb, schema } from '../../utils/db'
import { routesOf } from '../../utils/watch-write'

export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const db = useDb()
  const watches = await db.select().from(schema.watches).where(eq(schema.watches.userId, userId)).orderBy(schema.watches.createdAt)
  if (!watches.length) return []
  const ids = watches.map(w => w.id)
  const links = await db.select().from(schema.watchChannels).where(inArray(schema.watchChannels.watchId, ids))
  const monthAgo = new Date(Date.now() - 30 * 24 * 3600 * 1000)
  const counts = await db.select({ watchId: schema.alerts.watchId, n: sql<number>`count(*)::int` })
    .from(schema.alerts)
    .where(and(inArray(schema.alerts.watchId, ids), gte(schema.alerts.createdAt, monthAgo)))
    .groupBy(schema.alerts.watchId)
  return watches.map(w => ({
    ...w,
    channelIds: links.filter(l => l.watchId === w.id).map(l => l.channelId),
    routes: routesOf(links.filter(l => l.watchId === w.id)),
    alertsLast30Days: counts.find(c => c.watchId === w.id)?.n ?? 0,
  }))
})
