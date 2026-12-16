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

export type HourState = 'none' | 'ok' | 'partial' | 'failed'

export interface HourBucket {
  hour: string // ISO start of the UTC hour
  runs: number
  ok: number
  state: HourState
}

// One bucket per UTC hour for the `hours` hours ending with the current one, oldest first.
export function fillHours(rows: { hour: string, runs: number, ok: number }[], hours: number, now: Date): HourBucket[] {
  const byHour = new Map(rows.map(r => [new Date(r.hour).toISOString(), r]))
  const end = Math.floor(now.getTime() / 3600000) * 3600000
  return Array.from({ length: hours }, (_, i) => {
    const hour = new Date(end - (hours - 1 - i) * 3600000).toISOString()
    const r = byHour.get(hour)
    const runs = r?.runs ?? 0
    const ok = r?.ok ?? 0
    const state: HourState = runs === 0 ? 'none' : ok === runs ? 'ok' : ok === 0 ? 'failed' : 'partial'
    return { hour, runs, ok, state }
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
