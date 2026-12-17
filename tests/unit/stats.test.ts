import { describe, expect, it } from 'vitest'
import { fillAlertBuckets, fillCountBuckets, fillDeliveryBuckets, fillRunBuckets, fillSeverityBuckets, periodBuckets, severityKey, weekStart } from '../../shared/stats'

describe('severityKey', () => {
  it('maps NVD severities and folds the rest into unscored', () => {
    expect(severityKey('CRITICAL')).toBe('critical')
    expect(severityKey('low')).toBe('low')
    expect(severityKey('NONE')).toBe('unscored')
    expect(severityKey(null)).toBe('unscored')
    expect(severityKey('unscored')).toBe('unscored')
  })
})

describe('weeks', () => {
  it('starts weeks on Monday in UTC', () => {
    expect(weekStart(new Date('2026-12-16T23:30:00Z')).toISOString().slice(0, 10)).toBe('2026-12-14')
    expect(weekStart(new Date('2026-12-14T00:00:00Z')).toISOString().slice(0, 10)).toBe('2026-12-14')
    expect(weekStart(new Date('2026-12-13T12:00:00Z')).toISOString().slice(0, 10)).toBe('2026-12-07')
  })
})

describe('fillRunBuckets', () => {
  const now = new Date('2026-12-16T11:40:00Z')

  it('returns 24 hourly buckets ending with the current hour', () => {
    const hours = fillRunBuckets([], 'hour', now)
    expect(hours).toHaveLength(24)
    expect(hours.slice(-2).map(h => h.start)).toEqual(['2026-12-16T10:00:00.000Z', '2026-12-16T11:00:00.000Z'])
    expect(hours[0]!.start).toBe('2026-12-15T12:00:00.000Z')
    expect(hours.every(h => h.state === 'none')).toBe(true)
  })

  it('returns 30 daily buckets ending with the current UTC day', () => {
    const days = fillRunBuckets([{ start: '2026-12-16T00:00:00Z', runs: 1, ok: 1 }], 'day', now)
    expect(days).toHaveLength(30)
    expect(days[0]!.start).toBe('2026-11-17T00:00:00.000Z')
    expect(days.at(-1)).toMatchObject({ start: '2026-12-16T00:00:00.000Z', state: 'ok' })
  })

  it('marks buckets by how many runs worked', () => {
    const hours = fillRunBuckets([
      { start: '2026-12-16T09:00:00Z', runs: 12, ok: 12 },
      { start: '2026-12-16T10:00:00+00:00', runs: 12, ok: 7 },
      { start: '2026-12-16T11:00:00.000Z', runs: 8, ok: 0 },
    ], 'hour', now).slice(-3)
    expect(hours.map(h => h.state)).toEqual(['ok', 'partial', 'failed'])
    expect(hours[1]).toMatchObject({ runs: 12, ok: 7 })
  })
})

describe('periodBuckets', () => {
  const now = new Date('2026-12-16T12:00:00Z') // a Wednesday

  it('draws short periods per UTC day ending today', () => {
    const p = periodBuckets('7d', now)
    expect(p.unit).toBe('day')
    expect(p.starts).toEqual(['2026-12-10', '2026-12-11', '2026-12-12', '2026-12-13', '2026-12-14', '2026-12-15', '2026-12-16'])
    expect(p.from.toISOString()).toBe('2026-12-10T00:00:00.000Z')
  })

  it('draws the year per ISO week ending with the current one', () => {
    const p = periodBuckets('1y', now)
    expect(p.unit).toBe('week')
    expect(p.starts).toHaveLength(52)
    expect(p.starts.at(-1)).toBe('2026-12-14')
    expect(p.starts[0]).toBe('2025-12-22')
  })
})

describe('fillSeverityBuckets', () => {
  it('fills gaps with zeros and folds unknown severities into unscored', () => {
    const out = fillSeverityBuckets([
      { bucket: '2026-12-15', severity: 'CRITICAL', count: 2 },
      { bucket: '2026-12-15', severity: null, count: 1 },
    ], ['2026-12-14', '2026-12-15'])
    expect(out[0]!.counts.critical).toBe(0)
    expect(out[1]!.counts).toMatchObject({ critical: 2, unscored: 1 })
  })
})

describe('fillCountBuckets', () => {
  it('keeps bucket order and zeros', () => {
    expect(fillCountBuckets([{ bucket: '2026-12-15', count: 3 }], ['2026-12-14', '2026-12-15'])).toEqual([
      { start: '2026-12-14', count: 0 },
      { start: '2026-12-15', count: 3 },
    ])
  })
})

describe('fillAlertBuckets', () => {
  it('counts releases apart from the severity of CVE and KEV alerts', () => {
    const out = fillAlertBuckets([
      { bucket: '2026-12-15', kind: 'cve', severity: 'HIGH', count: 2 },
      { bucket: '2026-12-15', kind: 'kev', severity: 'HIGH', count: 1 },
      { bucket: '2026-12-15', kind: 'release', severity: null, count: 4 },
      { bucket: '2026-12-15', kind: 'cve', severity: null, count: 1 },
    ], ['2026-12-14', '2026-12-15'])
    expect(out[0]!.counts).toEqual({ critical: 0, high: 0, medium: 0, low: 0, unscored: 0, release: 0 })
    expect(out[1]!.counts).toEqual({ critical: 0, high: 3, medium: 0, low: 0, unscored: 1, release: 4 })
  })
})

describe('fillDeliveryBuckets', () => {
  it('counts sent and failed, leaves pending out and fills gaps', () => {
    expect(fillDeliveryBuckets([
      { bucket: '2026-12-15', status: 'sent', count: 5 },
      { bucket: '2026-12-15', status: 'failed', count: 1 },
      { bucket: '2026-12-15', status: 'pending', count: 2 },
    ], ['2026-12-14', '2026-12-15'])).toEqual([
      { start: '2026-12-14', sent: 0, failed: 0 },
      { start: '2026-12-15', sent: 5, failed: 1 },
    ])
  })
})
