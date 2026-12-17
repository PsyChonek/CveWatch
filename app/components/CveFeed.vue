<script setup lang="ts">
import { feedMaxPage, feedPageSize, pageRange } from '~~/shared/paging'
import type { CveListItem } from '~/components/CveTable.vue'

const props = defineProps<{ kevOnly?: boolean }>()
const { t } = useI18n()
const { count } = useFormat()
const { route, push, filters } = useCveQuery()

const page = computed(() => Math.max(1, Number(route.query.page ?? 1) || 1))
const query = computed(() => ({ ...filters.value, kev: props.kevOnly ? '1' : filters.value.kev, page: page.value }))

// Explicit key: the feed and the KEV page render this same component, and the
// auto-generated key would make them share one cached result. Lazy: the server still
// renders the rows, but a client navigation shows the page at once with a skeleton.
const { data, status } = await useFetch<{ total: number, hasMore: boolean, items: CveListItem[] }>('/api/cves', {
  key: props.kevOnly ? 'cves-kev' : 'cves-feed',
  query,
  lazy: true,
})
// A filter, sort or page change keeps the old rows on screen, dimmed, until the new ones arrive.
const firstLoad = computed(() => !data.value && status.value !== 'error')
const reloading = computed(() => Boolean(data.value) && status.value === 'pending')

// Older CVEs are stored only when they changed after ingest began, so the feed says
// from which day the list is complete. The KEV list is the full catalog.
const { data: coverage } = await useFetch('/api/coverage', { key: 'coverage', lazy: true })
const { date } = useFormat()

const range = computed(() => pageRange(page.value, feedPageSize, data.value?.total ?? 0))
// Pages are real links, so they work without JS and can be opened in a new tab.
const pageLink = (p: number) => ({ query: { ...route.query, page: p > 1 ? String(p) : undefined } })

// After a page change, bring the list into view and give it focus, so the reader
// lands on the first new row instead of the pager at the bottom. Filter changes
// keep the scroll position. Runs a frame later than the layout's own focus move.
const results = ref<HTMLElement>()
watch(() => route.query, (next, prev) => {
  const rest = (q: typeof next) => JSON.stringify({ ...q, page: undefined })
  if (next.page === prev.page || rest(next) !== rest(prev)) return
  nextTick(() => requestAnimationFrame(() => {
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    results.value?.scrollIntoView({ block: 'start', behavior: reduced ? 'auto' : 'smooth' })
    results.value?.focus({ preventScroll: true })
  }))
})

const kevView = computed(() => props.kevOnly || Boolean(route.query.kev || route.query.ransomware))
const searching = computed(() => Boolean(queryString(route.query.q).trim()))
const sortOptions = computed(() => [
  ...(searching.value ? [{ label: t('feed.sortRelevance'), value: 'relevance' }] : []),
  { label: t('feed.sortPublished'), value: 'published' },
  { label: t('feed.sortCvss'), value: 'cvss' },
  { label: t('feed.sortEpss'), value: 'epss' },
  ...(kevView.value ? [{ label: t('feed.sortKev'), value: 'kev' }] : []),
])
const sort = computed({
  get: () => {
    const chosen = queryString(route.query.sort)
    if (chosen && (chosen !== 'relevance' || searching.value)) return chosen
    return searching.value ? 'relevance' : kevView.value ? 'kev' : 'published'
  },
  set: (value: string) => push({ sort: value }),
})
</script>

<template>
  <div>
    <CveFilterBar
      :kev-only="kevOnly"
      panel-id="feed-filters"
    >
      <template #controls>
        <div class="flex items-center gap-2 self-start lg:self-auto">
          <label
            for="feed-sort"
            class="text-sm text-(--ui-text-muted)"
          >{{ t('feed.sort') }}</label>
          <USelect
            id="feed-sort"
            v-model="sort"
            :items="sortOptions"
            size="lg"
            class="w-52"
          />
        </div>
      </template>
    </CveFilterBar>

    <section
      ref="results"
      tabindex="-1"
      class="scroll-mt-28 focus:outline-none"
      :aria-label="t('feed.results')"
    >
      <template v-if="firstLoad">
        <span
          class="mb-2 flex h-5 items-center"
          aria-hidden="true"
        ><span class="skeleton h-3.5 w-64 max-w-full" /></span>
        <SkeletonTable
          :rows="10"
          :lead="2"
          :trail="2"
        />
      </template>
      <div
        v-if="data && data.total"
        class="mb-2 flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 text-sm text-(--ui-text-muted)"
      >
        <p>
          {{ t('feed.showing', { from: count(range.from), to: count(range.to), total: count(data.total) }) }}
          <NuxtLinkLocale
            v-if="!kevView && coverage?.completeFrom"
            to="/status#coverage-title"
            class="link ml-2"
          >
            {{ t('coverage.completeFrom', { date: date(coverage.completeFrom) }) }}
          </NuxtLinkLocale>
        </p>
        <p v-if="range.pages > 1">
          {{ t('feed.pageOf', { page: count(page), pages: count(range.pages) }) }}
        </p>
      </div>

      <p
        v-if="status === 'error'"
        role="alert"
        class="text-sm text-(--ui-error)"
      >
        {{ t('common.error') }}
      </p>
      <BusyRegion
        v-else-if="data"
        :busy="reloading"
      >
        <EmptyState
          v-if="!data.items.length"
          icon="i-lucide-search-x"
          :text="t('feed.empty')"
        />
        <CveTable
          v-else
          :items="data.items"
          :variant="kevOnly ? 'kev' : 'feed'"
          :caption="kevOnly ? t('kevPage.title') : t('feed.title')"
        />
      </BusyRegion>

      <nav
        v-if="data && range.pages > 1"
        :aria-label="t('feed.pagination')"
        class="mt-4 flex flex-col items-center gap-2"
      >
        <UPagination
          :page="page"
          :total="Math.min(data.total, feedPageSize * feedMaxPage)"
          :items-per-page="feedPageSize"
          :sibling-count="1"
          show-edges
          color="neutral"
          variant="outline"
          active-color="primary"
          active-variant="solid"
          :to="pageLink"
        />
        <p
          v-if="range.capped"
          class="text-center text-sm text-(--ui-text-muted)"
        >
          {{ t('feed.capped', { max: count(feedPageSize * feedMaxPage) }) }}
        </p>
      </nav>
    </section>
  </div>
</template>
