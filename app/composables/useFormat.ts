export function useFormat() {
  const { locale } = useI18n()

  function date(value: string | Date | null | undefined): string {
    if (!value) return ''
    const d = typeof value === 'string' ? new Date(value) : value
    return new Intl.DateTimeFormat(locale.value, { year: 'numeric', month: 'short', day: 'numeric', timeZone: 'UTC' }).format(d)
  }

  function dateTime(value: string | Date | null | undefined): string {
    if (!value) return ''
    const d = typeof value === 'string' ? new Date(value) : value
    return new Intl.DateTimeFormat(locale.value, { dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC' }).format(d) + ' UTC'
  }

  function percent(value: number | null | undefined, digits = 1): string {
    if (value === null || value === undefined) return ''
    // Truncate instead of round, so 0.9996 never shows as a misleading 100 %.
    const scale = 10 ** (digits + 2)
    const truncated = Math.floor(value * scale) / scale
    return new Intl.NumberFormat(locale.value, { style: 'percent', maximumFractionDigits: digits }).format(truncated)
  }

  function score(value: number | null | undefined): string {
    if (value === null || value === undefined) return ''
    return new Intl.NumberFormat(locale.value, { minimumFractionDigits: 1, maximumFractionDigits: 1 }).format(value)
  }

  function count(value: number | null | undefined): string {
    if (value === null || value === undefined) return '-'
    return new Intl.NumberFormat(locale.value).format(value)
  }

  // "3 minutes ago". Pass `now` so server and client render the same text.
  function relative(value: string | Date | null | undefined, now: number): string {
    if (!value) return ''
    const d = typeof value === 'string' ? new Date(value) : value
    const minutes = Math.round((d.getTime() - now) / 60000)
    const rtf = new Intl.RelativeTimeFormat(locale.value, { numeric: 'auto' })
    if (Math.abs(minutes) < 60) return rtf.format(minutes, 'minute')
    const hours = Math.round(minutes / 60)
    if (Math.abs(hours) < 48) return rtf.format(hours, 'hour')
    return rtf.format(Math.round(hours / 24), 'day')
  }

  // Axis ticks: in full under 10,000, compact above (12K).
  function compact(value: number | null | undefined): string {
    if (value === null || value === undefined) return '-'
    return new Intl.NumberFormat(locale.value, value >= 10000 ? { notation: 'compact', maximumFractionDigits: 1 } : {}).format(value)
  }

  // "Dec 15" for chart axes.
  function shortDate(value: string | Date | null | undefined): string {
    if (!value) return ''
    const d = typeof value === 'string' ? new Date(value) : value
    return new Intl.DateTimeFormat(locale.value, { month: 'short', day: 'numeric', timeZone: 'UTC' }).format(d)
  }

  // "12 min" / "3 h" / "2 d", for ages measured against a limit.
  function duration(minutes: number): string {
    const unit = (u: 'minute' | 'hour' | 'day', v: number) => new Intl.NumberFormat(locale.value, { style: 'unit', unit: u, unitDisplay: 'short', maximumFractionDigits: 0 }).format(v)
    if (minutes < 90) return unit('minute', Math.max(0, Math.round(minutes)))
    if (minutes < 60 * 48) return unit('hour', Math.round(minutes / 60))
    return unit('day', Math.round(minutes / 1440))
  }

  // "450 ms" / "1.2 s" / "3 min", for run times.
  function elapsed(ms: number | null | undefined): string {
    if (ms === null || ms === undefined) return '-'
    const unit = (u: 'millisecond' | 'second', v: number, digits: number) => new Intl.NumberFormat(locale.value, { style: 'unit', unit: u, unitDisplay: 'short', maximumFractionDigits: digits }).format(v)
    if (ms < 1000) return unit('millisecond', Math.round(ms), 0)
    if (ms < 60000) return unit('second', ms / 1000, ms < 10000 ? 1 : 0)
    return duration(ms / 60000)
  }

  // "512 kB" / "48.3 MB" / "1.2 GB", for database and memory sizes.
  function bytes(value: number | null | undefined): string {
    if (value === null || value === undefined) return '-'
    const units = ['byte', 'kilobyte', 'megabyte', 'gigabyte', 'terabyte'] as const
    let v = value
    let i = 0
    while (v >= 1000 && i < units.length - 1) {
      v /= 1000
      i++
    }
    return new Intl.NumberFormat(locale.value, { style: 'unit', unit: units[i], unitDisplay: 'short', maximumFractionDigits: v < 10 && i > 0 ? 1 : 0 }).format(v)
  }

  return { date, dateTime, percent, score, count, relative, compact, shortDate, duration, elapsed, bytes }
}
