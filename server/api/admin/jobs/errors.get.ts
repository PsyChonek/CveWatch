import { and, eq, sql } from 'drizzle-orm'
import { z } from 'zod'
import { adminPageSize, adminTasks } from '../../../../shared/admin'
import { pageQuery, pageWindow, requireAdmin } from '../../../utils/admin'
import { useDb, schema } from '../../../utils/db'

const query = z.object({
  ...pageQuery,
  task: z.enum(['all', ...adminTasks]).default('all'),
})

// Failed task runs with their error, newest first by default, filterable by task.
export default defineEventHandler(async (event) => {
  await requireAdmin(event)
  const { page, dir, task } = await getValidatedQuery(event, query.parse)
  const { jobRuns } = schema
  const db = useDb()
  const where = and(eq(jobRuns.ok, false), task === 'all' ? undefined : eq(jobRuns.job, task))
  const { limit, offset } = pageWindow(page)
  const [items, [total]] = await Promise.all([
    db.select({ id: jobRuns.id, job: jobRuns.job, startedAt: jobRuns.startedAt, durationMs: jobRuns.durationMs, error: jobRuns.error })
      .from(jobRuns).where(where)
      .orderBy(sql`${jobRuns.startedAt} ${sql.raw(dir)}`)
      .limit(limit).offset(offset),
    db.select({ count: sql<number>`count(*)::int` }).from(jobRuns).where(where),
  ])
  return { items, total: total?.count ?? 0, page, pageSize: adminPageSize }
})
