import { errorMessage, logger } from './logger'

export function jobsEnabled(): boolean {
  return (process.env.NUXT_JOBS_ENABLED ?? 'true') !== 'false'
}

export function backfillDays(): number {
  const days = Number(process.env.NUXT_BACKFILL_DAYS ?? 14)
  return Number.isFinite(days) ? Math.min(Math.max(Math.trunc(days), 0), 28) : 14
}

// Wraps a scheduled task body: skips when jobs are off and never lets an
// exception escape into the scheduler.
export async function runJob(name: string, fn: () => Promise<unknown>) {
  if (!jobsEnabled()) return { result: 'skipped' }
  try {
    await fn()
    return { result: 'ok' }
  }
  catch (err) {
    logger.error('job failed', { job: name, error: errorMessage(err) })
    return { result: 'error' }
  }
}
