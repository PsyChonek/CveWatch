<script setup lang="ts">
import { inventoryRule } from '~~/shared/catalog'
import type { CatalogProduct, InventoryItem } from '~~/shared/catalog'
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
// ?inventory=<id>,<id> starts it with the rules of those inventory items.
const inventoryIds = typeof route.query.inventory === 'string' ? route.query.inventory.split(',').filter(Boolean).slice(0, 100) : []
const { data: inventory } = inventoryIds.length ? await useFetch<InventoryItem[]>('/api/inventory', { key: 'inventory' }) : { data: ref<InventoryItem[] | null>(null) }
const picked = computed(() => (inventory.value ?? []).filter(i => inventoryIds.includes(i.id)))

const initialRules = computed<WatchRule[]>(() => [
  ...(product.value ? [{ type: 'product', product: product.value.product, ...(product.value.vendor ? { vendor: product.value.vendor } : {}) } as WatchRule] : []),
  ...picked.value.map(inventoryRule).filter((r): r is WatchRule => r !== null),
])
const initialName = computed(() => product.value?.product
  ?? (picked.value.length === 1 ? picked.value[0]!.product : picked.value.length ? t('inventory.watchName') : undefined))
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
      :initial-name="initialName"
    />
  </div>
</template>
