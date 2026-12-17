<script setup lang="ts">
import type { CatalogProduct } from '~~/shared/catalog'
import type { WatchRule } from '~~/shared/types'

definePageMeta({ middleware: 'auth' })
const { t } = useI18n()
const route = useRoute()
useSeoMeta({ title: () => t('app.newWatch'), robots: 'noindex' })
const team = useTeam()
const canWrite = computed(() => team.allows('write'))
const term = typeof route.query.term === 'string' ? route.query.term : undefined

// ?product=<catalog slug> starts the watch with that product's rule (the "Watch this
// product" button). An unknown slug just opens an empty form.
const slug = typeof route.query.product === 'string' && /^[a-z0-9][a-z0-9-]{0,80}$/.test(route.query.product) ? route.query.product : undefined
const { data: product } = slug ? await useFetch<CatalogProduct>(`/api/catalog/products/${slug}`) : { data: ref<CatalogProduct | null>(null) }
const initialRules = computed<WatchRule[]>(() => product.value
  ? [{ type: 'product', product: product.value.product, ...(product.value.vendor ? { vendor: product.value.vendor } : {}) }]
  : [])
</script>

<template>
  <div>
    <AppNav />
    <h1 class="mb-6 text-2xl font-semibold tracking-tight">
      {{ t('app.newWatch') }}
    </h1>
    <ViewerNotice v-if="!canWrite" />
    <WatchEditor
      v-else
      :initial-term="term"
      :initial-rules="initialRules"
      :initial-name="product?.product"
    />
  </div>
</template>
