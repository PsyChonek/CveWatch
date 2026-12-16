import * as Sentry from '@sentry/nuxt'
import { useDb, schema } from './db'
import { errorMessage, logger } from './logger'

export function jobsEnabled(): boolean {
  return (process.env.NUXT_JOBS_ENABLED ?? 'true') !== 'false'
}

export function backfillDays(): number {
  const days = Number(process.env.NUXT_BACKFILL_DAYS ?? 14)
  return Number.isFinite(days) ? Math.min(Math.max(Math.trunc(days), 0), 28) : 14
}

// The run log is for the admin page: a failed insert must not fail the job itself.
async function recordJobRun(job: string, startedAt: Date, error: string | null) {
  try {
    await useDb().insert(schema.jobRuns).values({
      job,
      startedAt,
      durationMs: Date.now() - startedAt.getTime(),
      ok: error === null,
      error: error?.slice(0, 2000) ?? null,
    })
  }
  catch (err) {
    logger.warn('could not record job run', { job, error: errorMessage(err) })
  }
}

// Jobs whose last run failed. A job that keeps failing (an upstream outage) is
// reported to Sentry once, when it starts failing, not on every run.
const failing = new Set<string>()

// Wraps a scheduled task body: skips when jobs are off, records the run for the
// admin task log and never lets an exception escape into the scheduler.
export async function runJob(name: string, fn: () => Promise<unknown>) {
  if (!jobsEnabled()) return { result: 'skipped' }
  const startedAt = new Date()
  try {
    await fn()
    failing.delete(name)
    await recordJobRun(name, startedAt, null)
    return { result: 'ok' }
  }
  catch (err) {
    const error = errorMessage(err)
    logger.error('job failed', { job: name, error })
    if (!failing.has(name)) Sentry.captureException(err, { tags: { job: name } })
    failing.add(name)
    await recordJobRun(name, startedAt, error)
    return { result: 'error' }
  }
}
