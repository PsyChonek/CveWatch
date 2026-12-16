import { sql } from 'drizzle-orm'
import { requireAdmin } from '../../utils/admin'
import { useDb, schema } from '../../utils/db'
import { jobsEnabled } from '../../utils/jobs'

const version = process.env.APP_VERSION || 'dev'

interface TableSize extends Record<string, unknown> {
  name: string
  rows: number
  bytes: number
  index_bytes: number
}

// System facts, totals and database sizes for the top of the admin page.
export default defineEventHandler(async (event) => {
  await requireAdmin(event)
  const db = useDb()
  const { users, watches, channels, alerts, deliveries } = schema

  const [[userCounts], [watchCounts], [channelCounts], [alertCounts], [deliveryCounts], [dbSize], tables, sourceRows] = await Promise.all([
    db.select({
      total: sql<number>`count(*)::int`,
      new7d: sql<number>`count(*) filter (where ${users.createdAt} > now() - interval '7 days')::int`,
      active30d: sql<number>`count(*) filter (where ${users.lastLoginAt} > now() - interval '30 days')::int`,
    }).from(users),
    db.select({
      total: sql<number>`count(*)::int`,
      enabled: sql<number>`count(*) filter (where ${watches.enabled})::int`,
    }).from(watches),
    db.select({
      total: sql<number>`count(*)::int`,
      disabled: sql<number>`count(*) filter (where ${channels.disabledAt} is not null)::int`,
      failing: sql<number>`count(*) filter (where ${channels.consecutiveFailures} > 0)::int`,
    }).from(channels),
    db.select({
      last24h: sql<number>`count(*) filter (where ${alerts.createdAt} > now() - interval '24 hours')::int`,
      last30d: sql<number>`count(*) filter (where ${alerts.createdAt} > now() - interval '30 days')::int`,
    }).from(alerts),
    db.select({
      pending: sql<number>`count(*) filter (where ${deliveries.status} = 'pending')::int`,
      sent24h: sql<number>`count(*) filter (where ${deliveries.status} = 'sent' and ${deliveries.sentAt} > now() - interval '24 hours')::int`,
      failed24h: sql<number>`count(*) filter (where ${deliveries.status} = 'failed' and ${deliveries.createdAt} > now() - interval '24 hours')::int`,
    }).from(deliveries),
    db.execute<{ bytes: string }>(sql`select pg_database_size(current_database())::text as bytes`),
    db.execute<TableSize>(sql`
      select c.relname as name,
        coalesce(s.n_live_tup, 0)::float8 as rows,
        pg_total_relation_size(c.oid)::float8 as bytes,
        pg_indexes_size(c.oid)::float8 as index_bytes
      from pg_class c
      join pg_namespace n on n.oid = c.relnamespace
      left join pg_stat_user_tables s on s.relid = c.oid
      where n.nspname = 'public' and c.relkind = 'r'
      order by pg_total_relation_size(c.oid) desc
    `),
    db.select().from(schema.sources),
  ])

  const memory = process.memoryUsage()
  return {
    system: {
      version,
      node: process.version,
      uptimeSeconds: Math.round(process.uptime()),
      rssBytes: memory.rss,
      heapUsedBytes: memory.heapUsed,
      jobsEnabled: jobsEnabled(),
    },
    counts: {
      users: userCounts!,
      watches: watchCounts!,
      channels: channelCounts!,
      alerts: alertCounts!,
      deliveries: deliveryCounts!,
    },
    database: {
      bytes: Number(dbSize?.bytes ?? 0),
      tables: [...tables].map(t => ({ name: t.name, rows: Number(t.rows), bytes: Number(t.bytes), indexBytes: Number(t.index_bytes) })),
    },
    // Unlike the public status page, the admin view includes the last error text.
    sources: sourceRows.map(s => ({
      name: s.name,
      lastRunAt: s.lastRunAt,
      lastSuccessAt: s.lastSuccessAt,
      lastErrorAt: s.lastErrorAt,
      lastError: s.lastError,
      itemsLastRun: s.itemsLastRun,
    })),
  }
})
