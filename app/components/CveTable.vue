<script setup lang="ts">
export interface CveListItem {
  id: string
  title: string | null
  description: string
  publishedAt: string | null
  cvssScore: number | null
  cvssSeverity: string | null
  kevAddedAt: string | null
  kevDueDate?: string | null
  kevRansomware?: boolean | null
  epss: number | null
  matchedBy?: string
  names?: string[]
  affected?: { vendor: string, product: string }[]
}

// feed: the full CVE list. kev: KEV dates instead of EPSS, and every row is exploited
// so the hazard tag only marks ransomware. compact: score and summary, for side panels.
const props = withDefaults(defineProps<{
  items: CveListItem[]
  caption: string
  variant?: 'feed' | 'kev' | 'compact'
  allExploited?: boolean
}>(), { variant: 'feed' })

const { t } = useI18n()
const localePath = useLocalePath()
const { date, percent } = useFormat()

// "NemesIIS: .NET Framework Remote Code Execution Vulnerability", so a nickname
// search shows why the row matched.
function headline(item: CveListItem): string {
  const text = item.title || item.description
  // Two names at most, so a CVE with four aliases keeps a readable row.
  const names = (item.names ?? []).slice(0, 2)
  return names.length ? `${names.join(', ')}: ${text}` : text
}

function products(item: CveListItem): string {
  return [...new Set((item.affected ?? []).map(productLine).filter(Boolean))].join(', ')
}

const compact = computed(() => props.variant === 'compact')
const kevList = computed(() => props.variant === 'kev' || props.allExploited)

// Compact rows have no date column, so the date rides on the second line: when the CVE
// was published, or on a list of exploited CVEs, when it was added to KEV.
function rowDate(item: CveListItem): string | null {
  return kevList.value ? item.kevAddedAt : item.publishedAt
}
</script>

<template>
  <DataTable :caption="caption">
    <thead>
      <tr>
        <th
          v-if="!compact"
          scope="col"
          class="hidden sm:table-cell"
        >
          {{ t('table.cve') }}
        </th>
        <th scope="col">
          {{ t('table.score') }}
        </th>
        <th
          scope="col"
          class="w-full"
        >
          {{ t('table.summary') }}
        </th>
        <th
          v-if="variant === 'feed'"
          scope="col"
          class="hidden text-right md:table-cell"
        >
          <abbr :title="t('table.epssTitle')">EPSS</abbr>
        </th>
        <th
          v-if="variant === 'feed'"
          scope="col"
          class="hidden sm:table-cell"
        >
          {{ t('table.published') }}
        </th>
        <template v-if="variant === 'kev'">
          <th
            scope="col"
            class="hidden sm:table-cell"
          >
            {{ t('table.kevAdded') }}
          </th>
          <th
            scope="col"
            class="hidden md:table-cell"
          >
            {{ t('table.kevDue') }}
          </th>
        </template>
      </tr>
    </thead>
    <tbody>
      <tr
        v-for="item in items"
        :key="item.id"
      >
        <td
          v-if="!compact"
          class="hidden whitespace-nowrap sm:table-cell"
        >
          <NuxtLink
            :to="localePath(`/cve/${item.id}`)"
            class="row-link link font-mono text-[0.8125rem] font-medium"
          >
            {{ item.id }}
          </NuxtLink>
        </td>
        <td>
          <SeverityMark
            compact
            :score="item.cvssScore"
            :severity="item.cvssSeverity"
          />
        </td>
        <th
          scope="row"
          class="max-w-0 font-normal"
        >
          <p class="truncate font-medium text-(--ui-text-highlighted)">
            {{ headline(item) }}
          </p>
          <p class="mt-1 flex items-center gap-2 text-xs text-(--ui-text-dimmed)">
            <NuxtLink
              :to="localePath(`/cve/${item.id}`)"
              class="row-link link shrink-0 font-mono font-medium"
              :class="{ 'sm:hidden': !compact }"
            >
              {{ item.id }}
            </NuxtLink>
            <time
              v-if="compact && rowDate(item)"
              :datetime="rowDate(item)!"
              :title="kevList ? t('table.kevAdded') : t('table.published')"
              class="shrink-0 whitespace-nowrap"
            >
              <span class="sr-only">{{ kevList ? t('table.kevAdded') : t('table.published') }}:</span>
              {{ date(rowDate(item)) }}
            </time>
            <KevMark
              v-if="!kevList || item.kevRansomware"
              :added-at="item.kevAddedAt"
              :ransomware="kevList && item.kevRansomware"
            />
            <span class="truncate">
              <template v-if="item.matchedBy">{{ t('watch.matchedBy') }}: {{ item.matchedBy }}</template>
              <template v-else>{{ products(item) }}</template>
            </span>
          </p>
        </th>
        <template v-if="variant === 'feed'">
          <td class="hidden text-right font-mono text-[0.8125rem] whitespace-nowrap text-(--ui-text-muted) md:table-cell">
            {{ item.epss !== null ? percent(item.epss) : '-' }}
          </td>
          <td class="hidden whitespace-nowrap text-(--ui-text-muted) sm:table-cell">
            {{ date(item.publishedAt) }}
          </td>
        </template>
        <template v-if="variant === 'kev'">
          <td class="hidden whitespace-nowrap text-(--ui-text-muted) sm:table-cell">
            {{ date(item.kevAddedAt) }}
          </td>
          <td class="hidden whitespace-nowrap text-(--ui-text-muted) md:table-cell">
            {{ item.kevDueDate ? date(item.kevDueDate) : '-' }}
          </td>
        </template>
      </tr>
    </tbody>
  </DataTable>
</template>
