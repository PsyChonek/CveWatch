import { describe, expect, it } from 'vitest'
import { completeFrom, startsBeforeCoverage } from '../../shared/coverage'

describe('completeFrom', () => {
  it('goes back the backfill window from the day of the first ingest', () => {
    expect(completeFrom(new Date('2026-12-16T10:59:05Z'), 14)).toBe('2026-12-02')
    expect(completeFrom(new Date('2026-12-16T23:59:00Z'), 0)).toBe('2026-12-16')
  })

  it('is unknown before anything was ingested', () => {
    expect(completeFrom(null, 14)).toBeNull()
  })
})

describe('startsBeforeCoverage', () => {
  it('flags periods that start before complete data', () => {
    expect(startsBeforeCoverage('2026-11-17', '2026-12-02')).toBe(true)
    expect(startsBeforeCoverage('2026-12-10', '2026-12-02')).toBe(false)
    expect(startsBeforeCoverage('2026-11-17', null)).toBe(false)
  })
})
