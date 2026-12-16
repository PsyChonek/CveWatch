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

  return { date, dateTime, percent, score }
}
