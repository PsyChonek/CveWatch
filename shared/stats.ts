// Chart series for the public status page. Kept pure so the gap filling is unit tested.

export const severityKeys = ['critical', 'high', 'medium', 'low', 'unscored'] as const
export type SeverityKey = typeof severityKeys[number]

export interface DailySeverity {
  day: string // YYYY-MM-DD, UTC
  counts: Record<SeverityKey, number>
}

export interface WeeklyCount {
  week: string // Monday, YYYY-MM-DD, UTC
  count: number
}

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

// One entry per UTC day for the `days` days ending on `today`, oldest first, zeros where
// nothing was published, so the chart has no holes.
export function fillDays(rows: { day: string, severity: string | null, count: number }[], days: number, today: Date): DailySeverity[] {
  const byDay = new Map<string, Record<SeverityKey, number>>()
  for (const r of rows) {
    const counts = byDay.get(r.day) ?? emptyCounts()
    counts[severityKey(r.severity)] += r.count
    byDay.set(r.day, counts)
  }
  const end = Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate())
  return Array.from({ length: days }, (_, i) => {
    const day = isoDay(new Date(end - (days - 1 - i) * 86400000))
    return { day, counts: byDay.get(day) ?? emptyCounts() }
  })
}

// Monday of the UTC week that contains `d`.
export function weekStart(d: Date): Date {
  const day = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate())
  const weekday = (new Date(day).getUTCDay() + 6) % 7
  return new Date(day - weekday * 86400000)
}

// One entry per ISO week (Monday start) for the `weeks` weeks ending with the current one.
export function fillWeeks(rows: { week: string, count: number }[], weeks: number, today: Date): WeeklyCount[] {
  const byWeek = new Map(rows.map(r => [r.week, r.count]))
  const end = weekStart(today).getTime()
  return Array.from({ length: weeks }, (_, i) => {
    const week = isoDay(new Date(end - (weeks - 1 - i) * 7 * 86400000))
    return { week, count: byWeek.get(week) ?? 0 }
  })
}
