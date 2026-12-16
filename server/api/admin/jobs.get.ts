import { desc, eq, gte, sql } from 'drizzle-orm'
import { adminTasks } from '../../../shared/admin'
import { requireAdmin } from '../../utils/admin'
import { useDb, schema } from '../../utils/db'

// Per-task summary for the last 24 hours plus the latest failed runs with their error.
export default defineEventHandler(async (event) => {
  await requireAdmin(event)
  const db = useDb()
  const { jobRuns } = schema
  const since = new Date(Date.now() - 24 * 3600 * 1000)

  const [summary, latest, errors] = await Promise.all([
    db.select({
      job: jobRuns.job,
      runs: sql<number>`count(*)::int`,
      failed: sql<number>`count(*) filter (where not ${jobRuns.ok})::int`,
      avgMs: sql<number>`round(avg(${jobRuns.durationMs}))::int`,
      maxMs: sql<number>`max(${jobRuns.durationMs})::int`,
    }).from(jobRuns).where(gte(jobRuns.startedAt, since)).groupBy(jobRuns.job),
    db.select({
      job: jobRuns.job,
      lastRunAt: sql<Date>`max(${jobRuns.startedAt})`,
      lastOkAt: sql<Date | null>`max(${jobRuns.startedAt}) filter (where ${jobRuns.ok})`,
    }).from(jobRuns).groupBy(jobRuns.job),
    db.select({
      id: jobRuns.id,
      job: jobRuns.job,
      startedAt: jobRuns.startedAt,
      durationMs: jobRuns.durationMs,
      error: jobRuns.error,
    }).from(jobRuns).where(eq(jobRuns.ok, false)).orderBy(desc(jobRuns.startedAt)).limit(50),
  ])

  const iso = (v: Date | string | null | undefined) => v ? new Date(v).toISOString() : null
  return {
    tasks: adminTasks.map((name) => {
      const s = summary.find(r => r.job === name)
      const l = latest.find(r => r.job === name)
      const lastRunAt = iso(l?.lastRunAt)
      const lastOkAt = iso(l?.lastOkAt)
      return {
        name,
        runs24h: s?.runs ?? 0,
        failed24h: s?.failed ?? 0,
        avgMs: s?.avgMs ?? null,
        maxMs: s?.maxMs ?? null,
        lastRunAt,
        lastOkAt,
        lastFailed: Boolean(lastRunAt && lastRunAt !== lastOkAt),
      }
    }),
    errors,
  }
})
