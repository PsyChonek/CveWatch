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

  return { date, dateTime, percent, score, count, relative }
}
