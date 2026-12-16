// Paging for the public CVE feed. Offsets past 10,000 rows get slow and nobody pages
// that far, so the feed stops at 200 pages and asks for narrower filters.
export const feedPageSize = 50
export const feedMaxPage = 200

export interface PageRange {
  from: number // first row on the page, 1-based, 0 when empty
  to: number // last row on the page
  pages: number // pages the visitor can reach
  capped: boolean // true when more rows match than the reachable pages hold
}

export function pageRange(page: number, pageSize: number, total: number, maxPage = feedMaxPage): PageRange {
  const all = Math.max(1, Math.ceil(total / pageSize))
  return {
    from: total ? (page - 1) * pageSize + 1 : 0,
    to: Math.min(page * pageSize, total),
    pages: Math.min(all, maxPage),
    capped: all > maxPage,
  }
}
