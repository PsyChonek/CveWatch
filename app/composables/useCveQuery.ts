import type { LocationQuery } from 'vue-router'

// The CVE feed and the statistics page keep every filter in the URL, so a filtered
// view can be shared and survives reload. These helpers read and write that query.
export const cveFilterKeys = ['severity', 'minCvss', 'maxCvss', 'unscored', 'minEpss', 'within', 'from', 'to', 'vendor', 'product', 'cwe', 'kev', 'ransomware', 'sort'] as const
export type CveQueryKey = typeof cveFilterKeys[number] | 'q' | 'page'
export type CveQueryPatch = Partial<Record<CveQueryKey, string | string[] | number | undefined>>
// Filters that take several values, as a repeated parameter (product=a&product=b).
export const cveListKeys = new Set<CveQueryKey>(['vendor', 'product'])

export const queryString = (v: LocationQuery[string] | undefined) => (Array.isArray(v) ? v[0] : v) ?? ''
export const queryNumber = (v: LocationQuery[string] | undefined) => {
  const n = Number.parseFloat(queryString(v))
  return Number.isFinite(n) ? n : undefined
}
export const queryList = (v: LocationQuery[string] | undefined) =>
  (Array.isArray(v) ? v : [v]).filter((x): x is string => Boolean(x))

export function useCveQuery() {
  const route = useRoute()
  const router = useRouter()

  // Any change of filters goes back to page 1.
  function push(patch: CveQueryPatch) {
    const next: Record<string, string | string[] | undefined> = { ...route.query as Record<string, string | string[]>, page: undefined }
    for (const [k, v] of Object.entries(patch)) {
      if (Array.isArray(v)) next[k] = v.length ? v : undefined
      else next[k] = v === undefined || v === '' ? undefined : String(v)
    }
    return router.push({ query: next })
  }

  // The current filters as API query parameters.
  const filters = computed(() => {
    const out: Record<string, string | string[] | undefined> = { q: queryString(route.query.q) || undefined }
    for (const key of cveFilterKeys) {
      out[key] = cveListKeys.has(key) ? queryList(route.query[key]) : queryString(route.query[key]) || undefined
    }
    return out
  })

  return { route, push, filters }
}
