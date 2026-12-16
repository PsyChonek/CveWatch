import { describe, expect, it } from 'vitest'
import { fillDays, fillWeeks, severityKey, weekStart } from '../../shared/stats'

describe('severityKey', () => {
  it('maps NVD severities and folds the rest into unscored', () => {
    expect(severityKey('CRITICAL')).toBe('critical')
    expect(severityKey('low')).toBe('low')
    expect(severityKey('NONE')).toBe('unscored')
    expect(severityKey(null)).toBe('unscored')
    expect(severityKey('unscored')).toBe('unscored')
  })
})

describe('fillDays', () => {
  const today = new Date('2026-12-16T11:00:00Z')

  it('returns one entry per day, oldest first, ending today', () => {
    const days = fillDays([], 3, today)
    expect(days.map(d => d.day)).toEqual(['2026-12-14', '2026-12-15', '2026-12-16'])
    expect(days[0]!.counts).toEqual({ critical: 0, high: 0, medium: 0, low: 0, unscored: 0 })
  })

  it('sums rows into their day and severity', () => {
    const days = fillDays([
      { day: '2026-12-15', severity: 'CRITICAL', count: 2 },
      { day: '2026-12-15', severity: null, count: 1 },
      { day: '2026-12-15', severity: 'NONE', count: 4 },
      { day: '2026-12-16', severity: 'HIGH', count: 3 },
      { day: '2026-11-01', severity: 'HIGH', count: 9 },
    ], 2, today)
    expect(days).toEqual([
      { day: '2026-12-15', counts: { critical: 2, high: 0, medium: 0, low: 0, unscored: 5 } },
      { day: '2026-12-16', counts: { critical: 0, high: 3, medium: 0, low: 0, unscored: 0 } },
    ])
  })
})

describe('weeks', () => {
  it('starts weeks on Monday in UTC', () => {
    expect(weekStart(new Date('2026-12-16T23:30:00Z')).toISOString().slice(0, 10)).toBe('2026-12-14')
    expect(weekStart(new Date('2026-12-14T00:00:00Z')).toISOString().slice(0, 10)).toBe('2026-12-14')
    expect(weekStart(new Date('2026-12-13T12:00:00Z')).toISOString().slice(0, 10)).toBe('2026-12-07')
  })

  it('fills missing weeks with zero, ending with the current week', () => {
    const weeks = fillWeeks([{ week: '2026-12-07', count: 5 }], 3, new Date('2026-12-16T00:00:00Z'))
    expect(weeks).toEqual([
      { week: '2026-11-30', count: 0 },
      { week: '2026-12-07', count: 5 },
      { week: '2026-12-14', count: 0 },
    ])
  })
})
