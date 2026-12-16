<script setup lang="ts">
export interface CveListItem {
  id: string
  title: string | null
  description: string
  publishedAt: string | null
  cvssScore: number | null
  cvssSeverity: string | null
  kevAddedAt: string | null
  epss: number | null
  matchedBy?: string
  affected?: { vendor: string, product: string }[]
}

defineProps<{ items: CveListItem[] }>()
const { t } = useI18n()
const localePath = useLocalePath()
const { date, percent } = useFormat()

function products(item: CveListItem): string {
  return (item.affected ?? [])
    .map(a => [a.vendor, a.product].filter(v => v && v.toLowerCase() !== 'n/a').join(' '))
    .filter(Boolean)
    .join(', ')
}
</script>

<template>
  <ol class="divide-y divide-(--ui-border) border-y border-(--ui-border)">
    <li
      v-for="item in items"
      :key="item.id"
      class="grid gap-1 py-3 sm:grid-cols-[11rem_1fr] sm:gap-4"
    >
      <div class="flex flex-wrap items-center gap-2 sm:flex-col sm:items-start">
        <NuxtLink
          :to="localePath(`/cve/${item.id}`)"
          class="font-mono text-sm font-medium underline-offset-4 hover:underline focus-visible:outline-2"
        >
          {{ item.id }}
        </NuxtLink>
        <div class="flex flex-wrap gap-1.5">
          <SeverityMark
            :score="item.cvssScore"
            :severity="item.cvssSeverity"
          />
          <KevMark :added-at="item.kevAddedAt" />
        </div>
      </div>
      <div class="min-w-0">
        <p class="text-sm leading-snug font-medium">
          {{ item.title || item.description }}
        </p>
        <p
          v-if="item.title && item.description"
          class="mt-0.5 line-clamp-2 text-sm text-(--ui-text-muted)"
        >
          {{ item.description }}
        </p>
        <p class="mt-1 flex flex-wrap gap-x-3 text-xs text-(--ui-text-dimmed)">
          <span v-if="item.publishedAt">{{ t('cve.published') }} {{ date(item.publishedAt) }}</span>
          <span v-if="item.epss !== null">EPSS {{ percent(item.epss) }}</span>
          <span v-if="products(item)">{{ products(item) }}</span>
          <span v-if="item.matchedBy">{{ t('watch.matchedBy') }}: {{ item.matchedBy }}</span>
        </p>
      </div>
    </li>
  </ol>
</template>
