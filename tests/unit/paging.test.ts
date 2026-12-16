import { describe, expect, it } from 'vitest'
import { feedMaxPage, feedPageSize, pageRange } from '../../shared/paging'
import { cveSearchSchema } from '../../shared/validation'

describe('pageRange', () => {
  it('describes the rows on a page', () => {
    expect(pageRange(2, 50, 4994)).toEqual({ from: 51, to: 100, pages: 100, capped: false })
  })

  it('ends the last page at the total', () => {
    expect(pageRange(100, 50, 4994)).toMatchObject({ from: 4951, to: 4994 })
  })

  it('handles an empty result', () => {
    expect(pageRange(1, 50, 0)).toEqual({ from: 0, to: 0, pages: 1, capped: false })
  })

  it('caps the reachable pages and says so', () => {
    const r = pageRange(1, feedPageSize, feedPageSize * feedMaxPage + 1)
    expect(r.pages).toBe(feedMaxPage)
    expect(r.capped).toBe(true)
  })
})

describe('feed page parameter', () => {
  it('accepts every reachable page and nothing beyond', () => {
    expect(cveSearchSchema.parse({ page: String(feedMaxPage) }).page).toBe(feedMaxPage)
    expect(() => cveSearchSchema.parse({ page: String(feedMaxPage + 1) })).toThrow()
  })
})
