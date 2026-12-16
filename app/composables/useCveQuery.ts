import type { LocationQuery } from 'vue-router'

// The CVE feed and the statistics page keep every filter in the URL, so a filtered
// view can be shared and survives reload. These helpers read and write that query.
export const cveFilterKeys = ['severity', 'minCvss', 'maxCvss', 'unscored', 'minEpss', 'within', 'from', 'to', 'vendor', 'product', 'cwe', 'kev', 'ransomware', 'sort'] as const
export type CveQueryKey = typeof cveFilterKeys[number] | 'q' | 'page'
export type CveQueryPatch = Partial<Record<CveQueryKey, string | number | undefined>>

export const queryString = (v: LocationQuery[string] | undefined) => (Array.isArray(v) ? v[0] : v) ?? ''
export const queryNumber = (v: LocationQuery[string] | undefined) => {
  const n = Number.parseFloat(queryString(v))
  return Number.isFinite(n) ? n : undefined
}

export function useCveQuery() {
  const route = useRoute()
  const router = useRouter()

  // Any change of filters goes back to page 1.
  function push(patch: CveQueryPatch) {
    const next: Record<string, string | undefined> = { ...route.query as Record<string, string>, page: undefined }
    for (const [k, v] of Object.entries(patch)) next[k] = v === undefined || v === '' ? undefined : String(v)
    return router.push({ query: next })
  }

  // The current filters as API query parameters.
  const filters = computed(() => {
    const out: Record<string, string | undefined> = { q: queryString(route.query.q) || undefined }
    for (const key of cveFilterKeys) out[key] = queryString(route.query[key]) || undefined
    return out
  })

  return { route, push, filters }
}
