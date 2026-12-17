<script setup lang="ts">
import { jsonLd } from '~~/shared/catalog'
import type { CatalogProduct } from '~~/shared/catalog'
import type { CveListItem } from '~/components/CveTable.vue'

const route = useRoute()
const { t } = useI18n()
const localePath = useLocalePath()
const config = useRuntimeConfig()
const { count, date } = useFormat()
const { page, cveSort, push } = useCatalogQuery()
const slug = computed(() => String(route.params.slug))

const { data: product, error } = await useFetch<CatalogProduct>(() => `/api/catalog/products/${slug.value}`)
const notFound = () => createError({ statusCode: 404, statusMessage: t('catalog.notFound'), fatal: true })
if (error.value?.statusCode === 404) throw notFound()
watch(error, (e) => {
  if (e?.statusCode === 404) showError(notFound())
})

// The CVE list renders on the server too; paging and sorting keep the old rows dimmed.
const { data: cves, status } = await useFetch<{ total: number, pageSize: number, items: CveListItem[] }>(() => `/api/catalog/products/${slug.value}/cves`, {
  key: 'catalog-product-cves',
  query: computed(() => ({ sort: cveSort.value, page: page.value })),
  lazy: true,
})
const reloading = computed(() => Boolean(cves.value) && status.value === 'pending')

const name = computed(() => product.value?.product ?? '')
const vendor = computed(() => product.value?.vendor ?? '')
const title = computed(() => vendor.value ? t('catalog.productTitle', { product: name.value, vendor: vendor.value }) : t('catalog.productTitleNoVendor', { product: name.value }))
const description = computed(() => product.value
  ? t('catalog.productMeta', { product: name.value, count: count(product.value.cveCount), kev: count(product.value.kevCount) })
  : '')
const site = config.public.siteUrl.replace(/\/$/, '')

useSeoMeta({ title, description, ogTitle: title, ogDescription: description })
useHead(() => ({
  link: [{ rel: 'canonical', href: `${site}/products/${slug.value}` }],
  script: product.value
    ? [{
        type: 'application/ld+json',
        innerHTML: jsonLd({
          '@context': 'https://schema.org',
          '@type': 'BreadcrumbList',
          'itemListElement': [
            { '@type': 'ListItem', 'position': 1, 'name': t('catalog.title'), 'item': `${site}/products` },
            ...(product.value.vendorSlug ? [{ '@type': 'ListItem', 'position': 2, 'name': vendor.value, 'item': `${site}/vendors/${product.value.vendorSlug}` }] : []),
            { '@type': 'ListItem', 'position': product.value.vendorSlug ? 3 : 2, 'name': name.value },
          ],
        }),
      }]
    : [],
}))

// The stored data is complete only from a date on (older CVEs are kept when they changed
// later), so the counts say so instead of passing for a product's whole history.
const { data: coverage } = await useFetch('/api/coverage', { key: 'coverage', lazy: true })

const sortOptions = computed(() => [
  { label: t('feed.sortPublished'), value: 'published' },
  { label: t('feed.sortCvss'), value: 'cvss' },
  { label: t('feed.sortEpss'), value: 'epss' },
  { label: t('feed.sortKev'), value: 'kev' },
])

const watchLink = computed(() => localePath({ path: '/app/watches/new', query: { product: slug.value } }))

// Signed-in visitors can put the product into their team's inventory from here. The
// server checks the role; a viewer gets its refusal as the message.
const { loggedIn } = useUserSession()
const toast = useToast()
const adding = ref(false)
async function addToInventory() {
  if (!product.value) return
  adding.value = true
  try {
    const res = await $fetch<{ added: number }>('/api/inventory', {
      method: 'POST',
      body: { items: [{ kind: 'product', vendor: product.value.vendor, product: product.value.product }] },
    })
    toast.add({
      title: res.added ? t('inventory.addedFromCatalog') : t('inventory.alreadyThere'),
      color: res.added ? 'success' : 'neutral',
      actions: [{ label: t('inventory.open'), to: localePath('/app/inventory') }],
    })
  }
  catch (err) {
    toast.add({ title: t('inventory.saveFailed'), description: (err as { data?: { statusMessage?: string } }).data?.statusMessage, color: 'error' })
  }
  finally {
    adding.value = false
  }
}
</script>

<template>
  <article v-if="product">
    <nav
      :aria-label="t('cve.breadcrumb')"
      class="mb-4 text-sm text-(--ui-text-muted)"
    >
      <NuxtLink
        :to="localePath('/products')"
        class="underline underline-offset-4"
      >{{ t('catalog.title') }}</NuxtLink>
      <template v-if="product.vendorSlug">
        <span aria-hidden="true"> / </span>
        <NuxtLink
          :to="localePath(`/vendors/${product.vendorSlug}`)"
          class="underline underline-offset-4"
        >{{ product.vendor }}</NuxtLink>
      </template>
      <span aria-hidden="true"> / </span>
      <span>{{ product.product }}</span>
    </nav>

    <PageHeader
      :title="product.product"
      :lead="product.vendor ? t('catalog.productLead', { vendor: product.vendor }) : t('catalog.productLeadNoVendor')"
    >
      <template #actions>
        <UButton
          v-if="loggedIn"
          color="neutral"
          variant="outline"
          icon="i-lucide-package-plus"
          :loading="adding"
          @click="addToInventory"
        >
          {{ t('inventory.addFromCatalog') }}
        </UButton>
        <UButton
          :to="watchLink"
          icon="i-lucide-bell-plus"
        >
          {{ t('catalog.watchProduct') }}
        </UButton>
      </template>
    </PageHeader>

    <dl class="grid grid-cols-2 gap-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4 sm:grid-cols-3 lg:grid-cols-5">
      <StatTile
        :label="t('catalog.colCves')"
        :value="count(product.cveCount)"
      />
      <StatTile
        :label="t('catalog.colCritical')"
        :value="count(product.criticalCount)"
      />
      <StatTile
        :label="t('catalog.colHigh')"
        :value="count(product.highCount)"
      />
      <StatTile
        :label="t('catalog.colKev')"
        :value="count(product.kevCount)"
      />
      <StatTile
        :label="t('catalog.colLatest')"
        :value="product.latestAt ? date(product.latestAt) : '-'"
      />
    </dl>
    <p class="mt-2 flex items-start gap-2 text-sm text-(--ui-text-muted)">
      <UIcon
        name="i-lucide-info"
        class="mt-0.5 size-4 shrink-0"
        aria-hidden="true"
      />
      <span>
        {{ coverage?.completeFrom ? t('catalog.countsCoverage', { date: date(coverage.completeFrom) }) : t('catalog.countsNote') }}
        <NuxtLinkLocale
          to="/status#coverage-title"
          class="link"
        >{{ t('coverage.seeRanges') }}</NuxtLinkLocale>
      </span>
    </p>

    <section
      aria-labelledby="product-cves"
      class="mt-10"
    >
      <div class="mb-3 flex flex-wrap items-baseline justify-between gap-3">
        <h2
          id="product-cves"
          class="text-lg font-semibold tracking-tight text-(--ui-text-highlighted)"
        >
          {{ t('catalog.cvesTitle') }}
        </h2>
        <div class="flex items-center gap-2">
          <label
            for="product-sort"
            class="text-sm text-(--ui-text-muted)"
          >{{ t('feed.sort') }}</label>
          <USelect
            id="product-sort"
            :model-value="cveSort"
            :items="sortOptions"
            class="w-44"
            @update:model-value="v => push({ sort: v === 'published' ? undefined : String(v) })"
          />
        </div>
      </div>
      <SkeletonTable
        v-if="!cves && status !== 'error'"
        :rows="8"
      />
      <BusyRegion
        v-else-if="cves"
        :busy="reloading"
      >
        <EmptyState
          v-if="!cves.items.length"
          :text="t('catalog.noCves')"
        />
        <template v-else>
          <CveTable
            :items="cves.items"
            :caption="t('catalog.cvesTitle')"
          />
          <TablePager
            v-model:page="page"
            :total="cves.total"
            :page-size="cves.pageSize"
          />
        </template>
      </BusyRegion>
      <p
        v-else
        role="alert"
        class="text-sm text-(--ui-error)"
      >
        {{ t('common.error') }}
      </p>
    </section>
  </article>
</template>
