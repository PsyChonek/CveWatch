// When a digest or a weekly check-in is due: an hour (and for a weekly one a weekday) in
// the time zone the team picked. The jobs that send them run every 15 minutes and ask
// `scheduleDue`, so any zone works, including ones with a 30 or 45 minute offset.

export const watchModes = ['instant', 'daily', 'weekly'] as const
export type WatchMode = typeof watchModes[number]

// The locale key of each mode's label.
export function modeKey(mode: string): string {
  return mode === 'weekly' ? 'watch.modeWeekly' : mode === 'daily' ? 'watch.modeDaily' : 'watch.modeInstant'
}

// ISO weekdays: 1 is Monday, 7 is Sunday.
export const weekdays = [1, 2, 3, 4, 5, 6, 7] as const
export const defaultTimeZone = 'UTC'

export interface Schedule {
  hour: number
  // Null or left out: every day.
  weekday?: number | null
  timeZone: string
}

export function isValidTimeZone(timeZone: string): boolean {
  try {
    new Intl.DateTimeFormat('en-US', { timeZone })
    return true
  }
  catch {
    return false
  }
}

// Every IANA zone the runtime knows, UTC first. Older runtimes without
// `Intl.supportedValuesOf` get UTC alone, and the user can still type a name.
export function timeZoneNames(): string[] {
  const all = typeof Intl.supportedValuesOf === 'function' ? Intl.supportedValuesOf('timeZone') : []
  return [defaultTimeZone, ...all.filter(z => z !== defaultTimeZone && z !== 'Etc/UTC')]
}

// The zone of the device this runs on, for the default of a new schedule in the browser.
export function localTimeZone(): string {
  const zone = new Intl.DateTimeFormat().resolvedOptions().timeZone
  return zone && isValidTimeZone(zone) ? zone : defaultTimeZone
}

const formatters = new Map<string, Intl.DateTimeFormat>()

function formatter(timeZone: string): Intl.DateTimeFormat {
  let f = formatters.get(timeZone)
  if (!f) {
    f = new Intl.DateTimeFormat('en-US', { timeZone, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', hourCycle: 'h23' })
    formatters.set(timeZone, f)
  }
  return f
}

// The calendar date (YYYY-MM-DD), hour and ISO weekday of an instant in a time zone.
export function localParts(at: Date, timeZone: string): { date: string, hour: number, weekday: number } {
  const parts = Object.fromEntries(formatter(timeZone).formatToParts(at).map(p => [p.type, p.value]))
  const year = Number(parts.year)
  const month = Number(parts.month)
  const day = Number(parts.day)
  const weekday = new Date(Date.UTC(year, month - 1, day)).getUTCDay() || 7
  return { date: `${parts.year}-${parts.month}-${parts.day}`, hour: Number(parts.hour), weekday }
}

// Due once per local day (and on the right weekday for a weekly one), during the chosen
// hour. On the day daylight saving time skips that hour, the hour after it takes its
// place; on the day an hour repeats, the second one finds the send already done.
// A failed send leaves `lastSentAt` alone, so the next run in the same hour tries again.
export function scheduleDue(schedule: Schedule, now: Date, lastSentAt: Date | null): boolean {
  const { timeZone, hour, weekday } = schedule
  const local = localParts(now, timeZone)
  const inHour = local.hour === hour
    || (local.hour === hour + 1 && localParts(new Date(now.getTime() - 3600_000), timeZone).hour !== hour)
  if (!inHour) return false
  if (weekday != null && local.weekday !== weekday) return false
  return !lastSentAt || localParts(lastSentAt, timeZone).date !== local.date
}

// The digest of a watch: weekly on its day, else daily. An instant watch has one only for
// the alerts the relevance check moves there, and sends it daily.
export function digestSchedule(watch: { mode: WatchMode, digestHour: number, digestDay: number, digestTimeZone: string }): Schedule {
  return { hour: watch.digestHour, weekday: watch.mode === 'weekly' ? watch.digestDay : null, timeZone: watch.digestTimeZone }
}

export function heartbeatSchedule(channel: { heartbeatDay: number, heartbeatHour: number, heartbeatTimeZone: string }): Schedule {
  return { hour: channel.heartbeatHour, weekday: channel.heartbeatDay, timeZone: channel.heartbeatTimeZone }
}

// Monday 2024-01-01 starts a week, so day N of it has ISO weekday N.
export function weekdayName(weekday: number, locale: string, width: 'long' | 'short' = 'long'): string {
  return new Intl.DateTimeFormat(locale, { weekday: width, timeZone: 'UTC' }).format(new Date(Date.UTC(2024, 0, weekday)))
}

export function hourLabel(hour: number): string {
  return `${String(hour).padStart(2, '0')}:00`
}
