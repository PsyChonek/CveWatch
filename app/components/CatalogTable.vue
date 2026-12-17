<script setup lang="ts">
import type { CatalogProduct } from '~~/shared/catalog'

// Catalog products in a table: name linking to the product page, the vendor (unless the
// whole table is one vendor's), counts and the newest CVE. The counts are a snapshot of
// the last catalog run.
withDefaults(defineProps<{ items: CatalogProduct[], caption: string, showVendor?: boolean }>(), { showVendor: true })
const { t } = useI18n()
const localePath = useLocalePath()
const { count, date } = useFormat()
</script>

<template>
  <DataTable :caption="caption">
    <thead>
      <tr>
        <th scope="col">
          {{ t('catalog.colProduct') }}
        </th>
        <th
          v-if="showVendor"
          scope="col"
        >
          {{ t('catalog.colVendor') }}
        </th>
        <th
          scope="col"
          class="text-right"
        >
          {{ t('catalog.colCves') }}
        </th>
        <th
          scope="col"
          class="text-right"
        >
          {{ t('catalog.colCritical') }}
        </th>
        <th
          scope="col"
          class="text-right"
        >
          {{ t('catalog.colKev') }}
        </th>
        <th scope="col">
          {{ t('catalog.colLatest') }}
        </th>
      </tr>
    </thead>
    <tbody>
      <tr
        v-for="p in items"
        :key="p.slug"
      >
        <th
          scope="row"
          class="font-medium"
        >
          <NuxtLink
            :to="localePath(`/products/${p.slug}`)"
            class="link"
          >{{ p.product }}</NuxtLink>
        </th>
        <td v-if="showVendor">
          <NuxtLink
            v-if="p.vendorSlug"
            :to="localePath(`/vendors/${p.vendorSlug}`)"
            class="link"
          >{{ p.vendor }}</NuxtLink>
          <span
            v-else
            class="text-(--ui-text-muted)"
          >{{ t('catalog.noVendor') }}</span>
        </td>
        <td class="text-right">
          {{ count(p.cveCount) }}
        </td>
        <td class="text-right">
          {{ count(p.criticalCount) }}
        </td>
        <td class="text-right">
          {{ count(p.kevCount) }}
        </td>
        <td>
          {{ p.latestAt ? date(p.latestAt) : '-' }}
        </td>
      </tr>
    </tbody>
  </DataTable>
</template>
