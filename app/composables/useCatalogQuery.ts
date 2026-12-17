import { catalogSorts } from '~~/shared/catalog'
import type { CatalogSort } from '~~/shared/catalog'
import { cveSorts } from '~~/shared/cve-filters'
import type { CveSort } from '~~/shared/cve-filters'

// Search, sort and page of the catalog pages live in the URL, so a view can be shared
// and the server renders it. Any change other than the page goes back to page 1.
export function useCatalogQuery() {
  const route = useRoute()
  const router = useRouter()

  const q = computed(() => queryString(route.query.q).trim())
  const page = computed({
    get: () => Math.max(1, Number(queryString(route.query.page)) || 1),
    set: (p: number) => { void router.push({ query: { ...route.query, page: p > 1 ? String(p) : undefined } }) },
  })
  const catalogSort = computed<CatalogSort>(() => {
    const v = queryString(route.query.sort)
    return (catalogSorts as readonly string[]).includes(v) ? v as CatalogSort : 'cves'
  })
  const cveSort = computed<CveSort>(() => {
    const v = queryString(route.query.sort)
    return (cveSorts as readonly string[]).includes(v) && v !== 'relevance' ? v as CveSort : 'published'
  })

  function push(patch: Record<string, string | undefined>) {
    return router.push({ query: { ...route.query, page: undefined, ...patch } })
  }

  return { q, page, catalogSort, cveSort, push }
}
