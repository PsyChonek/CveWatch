<script setup lang="ts">
import type { CveListItem } from '~/components/CveTable.vue'

const props = defineProps<{ kevOnly?: boolean }>()
const { t } = useI18n()
const { route, push, filters } = useCveQuery()

const page = computed(() => Math.max(1, Number(route.query.page ?? 1) || 1))
const query = computed(() => ({ ...filters.value, kev: props.kevOnly ? '1' : filters.value.kev, page: page.value }))

// Explicit key: the feed and the KEV page render this same component, and the
// auto-generated key would make them share one cached result.
const { data, status } = await useFetch<{ hasMore: boolean, items: CveListItem[] }>('/api/cves', {
  key: props.kevOnly ? 'cves-kev' : 'cves-feed',
  query,
})

function goTo(p: number) {
  push({ page: p > 1 ? p : undefined })
}

const kevView = computed(() => props.kevOnly || Boolean(route.query.kev || route.query.ransomware))
const sortOptions = computed(() => [
  { label: t('feed.sortPublished'), value: 'published' },
  { label: t('feed.sortCvss'), value: 'cvss' },
  { label: t('feed.sortEpss'), value: 'epss' },
  ...(kevView.value ? [{ label: t('feed.sortKev'), value: 'kev' }] : []),
])
const sort = computed({
  get: () => queryString(route.query.sort) || (kevView.value ? 'kev' : 'published'),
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

    <p
      v-if="status === 'error'"
      role="alert"
      class="text-sm text-(--ui-error)"
    >
      {{ t('common.error') }}
    </p>
    <EmptyState
      v-else-if="data && !data.items.length"
      icon="i-lucide-search-x"
      :text="t('feed.empty')"
    />
    <CveTable
      v-else-if="data"
      :items="data.items"
      :variant="kevOnly ? 'kev' : 'feed'"
      :caption="kevOnly ? t('kevPage.title') : t('feed.title')"
    />

    <nav
      v-if="data && (page > 1 || data.hasMore)"
      :aria-label="t('feed.pagination')"
      class="mt-4 flex items-center justify-between gap-3"
    >
      <UButton
        color="neutral"
        variant="outline"
        icon="i-lucide-arrow-left"
        :disabled="page <= 1"
        @click="goTo(page - 1)"
      >
        {{ t('feed.newer') }}
      </UButton>
      <span class="text-sm text-(--ui-text-muted)">{{ t('feed.page', { page }) }}</span>
      <UButton
        color="neutral"
        variant="outline"
        trailing-icon="i-lucide-arrow-right"
        :disabled="!data.hasMore"
        @click="goTo(page + 1)"
      >
        {{ t('feed.older') }}
      </UButton>
    </nav>
  </div>
</template>
