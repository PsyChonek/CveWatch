// Chart series for the public status page. Kept pure so the gap filling is unit tested.

export const severityKeys = ['critical', 'high', 'medium', 'low', 'unscored'] as const
export type SeverityKey = typeof severityKeys[number]

export function severityKey(value: string | null | undefined): SeverityKey {
  const v = (value ?? '').toLowerCase()
  return (severityKeys as readonly string[]).includes(v) && v !== 'unscored' ? v as SeverityKey : 'unscored'
}

function isoDay(d: Date): string {
  return d.toISOString().slice(0, 10)
}

function emptyCounts(): Record<SeverityKey, number> {
  return { critical: 0, high: 0, medium: 0, low: 0, unscored: 0 }
}

// Monday of the UTC week that contains `d`.
export function weekStart(d: Date): Date {
  const day = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate())
  const weekday = (new Date(day).getUTCDay() + 6) % 7
  return new Date(day - weekday * 86400000)
}

export type RunState = 'none' | 'ok' | 'partial' | 'failed'

// Run history cells on the status page. Sources that run hourly or more often get the
// last 24 hours; daily sources get the last 30 days, which is how long runs are kept.
export type RunUnit = 'hour' | 'day'
export const runHistory: Record<RunUnit, { count: number, stepMs: number }> = {
  hour: { count: 24, stepMs: 3600000 },
  day: { count: 30, stepMs: 86400000 },
}

export interface RunBucket {
  start: string // ISO start of the UTC hour or day
  runs: number
  ok: number
  state: RunState
}

// ISO starts of the buckets ending with the current hour or day, oldest first.
export function runBucketStarts(unit: RunUnit, now: Date): string[] {
  const { count, stepMs } = runHistory[unit]
  const end = Math.floor(now.getTime() / stepMs) * stepMs
  return Array.from({ length: count }, (_, i) => new Date(end - (count - 1 - i) * stepMs).toISOString())
}

export function fillRunBuckets(rows: { start: string, runs: number, ok: number }[], unit: RunUnit, now: Date): RunBucket[] {
  const byStart = new Map(rows.map(r => [new Date(r.start).toISOString(), r]))
  return runBucketStarts(unit, now).map((start) => {
    const r = byStart.get(start)
    const runs = r?.runs ?? 0
    const ok = r?.ok ?? 0
    const state: RunState = runs === 0 ? 'none' : ok === runs ? 'ok' : ok === 0 ? 'failed' : 'partial'
    return { start, runs, ok, state }
  })
}

// Periods on the statistics page. Short ones are drawn per UTC day, the year per
// ISO week, so no chart has more than 90 columns.
export const statsPeriods = {
  '7d': { count: 7, unit: 'day' },
  '30d': { count: 30, unit: 'day' },
  '90d': { count: 90, unit: 'day' },
  '1y': { count: 52, unit: 'week' },
} as const
export type StatsPeriod = keyof typeof statsPeriods
export type BucketUnit = 'day' | 'week'

export interface PeriodBuckets {
  unit: BucketUnit
  from: Date // start of the first bucket
  starts: string[] // YYYY-MM-DD of each bucket, oldest first
}

export function periodBuckets(period: StatsPeriod, now: Date): PeriodBuckets {
  const { count, unit } = statsPeriods[period]
  const step = unit === 'day' ? 86400000 : 7 * 86400000
  const end = unit === 'day' ? Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()) : weekStart(now).getTime()
  const starts = Array.from({ length: count }, (_, i) => isoDay(new Date(end - (count - 1 - i) * step)))
  return { unit, from: new Date(`${starts[0]}T00:00:00Z`), starts }
}

export interface SeverityBucket {
  start: string
  counts: Record<SeverityKey, number>
}

export function fillSeverityBuckets(rows: { bucket: string, severity: string | null, count: number }[], starts: string[]): SeverityBucket[] {
  const byBucket = new Map<string, Record<SeverityKey, number>>()
  for (const r of rows) {
    const counts = byBucket.get(r.bucket) ?? emptyCounts()
    counts[severityKey(r.severity)] += r.count
    byBucket.set(r.bucket, counts)
  }
  return starts.map(start => ({ start, counts: byBucket.get(start) ?? emptyCounts() }))
}

export function fillCountBuckets(rows: { bucket: string, count: number }[], starts: string[]): { start: string, count: number }[] {
  const byBucket = new Map(rows.map(r => [r.bucket, r.count]))
  return starts.map(start => ({ start, count: byBucket.get(start) ?? 0 }))
}

// A team's alerts per bucket: CVE and KEV alerts by the CVE's severity, releases apart,
// since a release has no score.
export const alertSeriesKeys = [...severityKeys, 'release'] as const
export type AlertSeriesKey = typeof alertSeriesKeys[number]

export function fillAlertBuckets(rows: { bucket: string, kind: string, severity: string | null, count: number }[], starts: string[]): { start: string, counts: Record<AlertSeriesKey, number> }[] {
  const byBucket = new Map<string, Record<AlertSeriesKey, number>>()
  for (const r of rows) {
    const counts = byBucket.get(r.bucket) ?? { ...emptyCounts(), release: 0 }
    counts[r.kind === 'release' ? 'release' : severityKey(r.severity)] += r.count
    byBucket.set(r.bucket, counts)
  }
  return starts.map(start => ({ start, counts: byBucket.get(start) ?? { ...emptyCounts(), release: 0 } }))
}

// Deliveries per bucket by outcome. Pending ones are still being retried and stay out.
export function fillDeliveryBuckets(rows: { bucket: string, status: string, count: number }[], starts: string[]): { start: string, sent: number, failed: number }[] {
  const byBucket = new Map<string, { sent: number, failed: number }>()
  for (const r of rows) {
    if (r.status !== 'sent' && r.status !== 'failed') continue
    const counts = byBucket.get(r.bucket) ?? { sent: 0, failed: 0 }
    counts[r.status] += r.count
    byBucket.set(r.bucket, counts)
  }
  return starts.map(start => ({ start, ...(byBucket.get(start) ?? { sent: 0, failed: 0 }) }))
}
