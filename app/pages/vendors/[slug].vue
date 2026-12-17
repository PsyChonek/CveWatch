<script setup lang="ts">
import { jsonLd } from '~~/shared/catalog'
import type { CatalogProduct } from '~~/shared/catalog'

interface VendorDetail {
  vendorSlug: string
  vendor: string
  products: number
  cves: number
  kev: number
  list: { items: CatalogProduct[], total: number, page: number, pageSize: number }
}

const route = useRoute()
const { t } = useI18n()
const localePath = useLocalePath()
const config = useRuntimeConfig()
const { count } = useFormat()
const { page, catalogSort, push } = useCatalogQuery()
const slug = computed(() => String(route.params.slug))

const { data, error, status } = await useFetch<VendorDetail>(() => `/api/catalog/vendors/${slug.value}`, {
  key: 'catalog-vendor',
  query: computed(() => ({ sort: catalogSort.value, page: page.value })),
})
const notFound = () => createError({ statusCode: 404, statusMessage: t('catalog.vendorNotFound'), fatal: true })
if (error.value?.statusCode === 404) throw notFound()
watch(error, (e) => {
  if (e?.statusCode === 404) showError(notFound())
})
const reloading = computed(() => Boolean(data.value) && status.value === 'pending')

const site = config.public.siteUrl.replace(/\/$/, '')
const title = computed(() => t('catalog.vendorTitle', { vendor: data.value?.vendor ?? '' }))
const description = computed(() => data.value
  ? t('catalog.vendorMeta', { vendor: data.value.vendor, products: count(data.value.products), count: count(data.value.cves) })
  : '')
useSeoMeta({ title, description, ogTitle: title, ogDescription: description })
useHead(() => ({
  link: [{ rel: 'canonical', href: `${site}/vendors/${slug.value}` }],
  script: data.value
    ? [{
        type: 'application/ld+json',
        innerHTML: jsonLd({
          '@context': 'https://schema.org',
          '@type': 'BreadcrumbList',
          'itemListElement': [
            { '@type': 'ListItem', 'position': 1, 'name': t('catalog.title'), 'item': `${site}/products` },
            { '@type': 'ListItem', 'position': 2, 'name': data.value.vendor },
          ],
        }),
      }]
    : [],
}))

const sortOptions = computed(() => [
  { label: t('catalog.sortCves'), value: 'cves' },
  { label: t('catalog.sortKev'), value: 'kev' },
  { label: t('catalog.sortRecent'), value: 'recent' },
  { label: t('catalog.sortName'), value: 'name' },
])
</script>

<template>
  <div v-if="data">
    <nav
      :aria-label="t('cve.breadcrumb')"
      class="mb-4 text-sm text-(--ui-text-muted)"
    >
      <NuxtLink
        :to="localePath('/products')"
        class="underline underline-offset-4"
      >{{ t('catalog.title') }}</NuxtLink>
      <span aria-hidden="true"> / </span>
      <span>{{ data.vendor }}</span>
    </nav>

    <PageHeader
      :title="data.vendor"
      :lead="t('catalog.vendorLead')"
    />

    <dl class="grid grid-cols-3 gap-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4">
      <StatTile
        :label="t('catalog.vendorProducts')"
        :value="count(data.products)"
      />
      <StatTile
        :label="t('catalog.colCves')"
        :value="count(data.cves)"
      />
      <StatTile
        :label="t('catalog.colKev')"
        :value="count(data.kev)"
      />
    </dl>

    <section
      aria-labelledby="vendor-products"
      class="mt-10"
    >
      <div class="mb-3 flex flex-wrap items-baseline justify-between gap-3">
        <h2
          id="vendor-products"
          class="text-lg font-semibold tracking-tight text-(--ui-text-highlighted)"
        >
          {{ t('catalog.vendorProducts') }}
        </h2>
        <div class="flex items-center gap-2">
          <label
            for="vendor-sort"
            class="text-sm text-(--ui-text-muted)"
          >{{ t('catalog.sort') }}</label>
          <USelect
            id="vendor-sort"
            :model-value="catalogSort"
            :items="sortOptions"
            class="w-44"
            @update:model-value="v => push({ sort: v === 'cves' ? undefined : String(v) })"
          />
        </div>
      </div>
      <BusyRegion :busy="reloading">
        <CatalogTable
          :items="data.list.items"
          :caption="t('catalog.vendorProductsCaption', { vendor: data.vendor })"
          :show-vendor="false"
        />
        <TablePager
          v-model:page="page"
          :total="data.list.total"
          :page-size="data.list.pageSize"
        />
      </BusyRegion>
    </section>
  </div>
</template>
