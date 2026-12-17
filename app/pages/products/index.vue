<script setup lang="ts">
import type { CatalogProduct } from '~~/shared/catalog'

const { t } = useI18n()
const localePath = useLocalePath()
const { count } = useFormat()
const { q, page, catalogSort, push } = useCatalogQuery()
useSeoMeta({ title: () => t('catalog.metaTitle'), description: () => t('catalog.metaDescription') })
const config = useRuntimeConfig()
useHead({ link: [{ rel: 'canonical', href: `${config.public.siteUrl.replace(/\/$/, '')}/products` }] })

// Lazy: the server renders the first page, a client navigation keeps the old rows
// dimmed until the new page arrives.
const { data, status } = await useFetch<{ items: CatalogProduct[], total: number, page: number, pageSize: number }>('/api/catalog/products', {
  key: 'catalog-products',
  query: computed(() => ({ q: q.value || undefined, sort: catalogSort.value, page: page.value })),
  lazy: true,
})
const firstLoad = computed(() => !data.value && status.value !== 'error')
const reloading = computed(() => Boolean(data.value) && status.value === 'pending')

// A plain GET form, so search works before hydration and without JS; with JS the
// submit only updates the URL.
const search = ref(q.value)
watch(q, (v) => {
  search.value = v
})
function submit() {
  void push({ q: search.value.trim() || undefined })
}

const sortOptions = computed(() => [
  { label: t('catalog.sortCves'), value: 'cves' },
  { label: t('catalog.sortKev'), value: 'kev' },
  { label: t('catalog.sortRecent'), value: 'recent' },
  { label: t('catalog.sortName'), value: 'name' },
])
</script>

<template>
  <div>
    <PageHeader
      :title="t('catalog.title')"
      :lead="t('catalog.lead')"
    />

    <div class="mb-4 flex flex-wrap items-end justify-between gap-3">
      <form
        role="search"
        method="get"
        :action="localePath('/products')"
        class="flex w-full max-w-xl items-end gap-2"
        @submit.prevent="submit"
      >
        <UFormField
          :label="t('catalog.search')"
          name="q"
          class="flex-1"
        >
          <UInput
            v-model="search"
            name="q"
            class="w-full"
            icon="i-lucide-search"
            autocomplete="off"
            :placeholder="t('catalog.searchPlaceholder')"
          />
        </UFormField>
        <UButton type="submit">
          {{ t('catalog.searchButton') }}
        </UButton>
      </form>
      <div class="flex items-center gap-2">
        <label
          for="catalog-sort"
          class="text-sm text-(--ui-text-muted)"
        >{{ t('catalog.sort') }}</label>
        <USelect
          id="catalog-sort"
          :model-value="catalogSort"
          :items="sortOptions"
          class="w-44"
          @update:model-value="v => push({ sort: v === 'cves' ? undefined : String(v) })"
        />
      </div>
    </div>

    <p
      v-if="status === 'error'"
      role="alert"
      class="text-sm text-(--ui-error)"
    >
      {{ t('common.error') }}
    </p>
    <SkeletonTable
      v-else-if="firstLoad"
      :rows="10"
    />
    <BusyRegion
      v-else-if="data"
      :busy="reloading"
    >
      <p
        class="mb-2 text-sm text-(--ui-text-muted)"
        aria-live="polite"
      >
        {{ q ? t('catalog.foundFor', { count: count(data.total), q }) : t('catalog.found', { count: count(data.total) }) }}
      </p>
      <EmptyState
        v-if="!data.items.length"
        icon="i-lucide-search-x"
        :text="q ? t('catalog.emptySearch') : t('catalog.empty')"
      />
      <template v-else>
        <CatalogTable
          :items="data.items"
          :caption="t('catalog.title')"
        />
        <TablePager
          v-model:page="page"
          :total="data.total"
          :page-size="data.pageSize"
        />
      </template>
    </BusyRegion>
  </div>
</template>
