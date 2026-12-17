<script setup lang="ts">
import { startsBeforeCoverage } from '~~/shared/coverage'
import { severityKeys, statsPeriods } from '~~/shared/stats'
import type { StatsPeriod } from '~~/shared/stats'
import type { ChartItem, ChartSeries } from '~/components/ColumnChart.vue'
import type { BarListItem } from '~/components/BarList.vue'

const { t, te } = useI18n()
const { count, date, shortDate, score } = useFormat()
const { route, push, filters } = useCveQuery()
useSeoMeta({ title: () => t('stats.metaTitle'), description: () => t('stats.metaDescription') })

const periods = Object.keys(statsPeriods) as StatsPeriod[]
const within = computed<StatsPeriod>(() => {
  const v = queryString(route.query.within)
  return (periods as string[]).includes(v) ? v as StatsPeriod : '30d'
})

// The statistics endpoint takes the feed's filters, minus paging, sort and fixed dates.
const query = computed(() => ({ ...filters.value, within: within.value, sort: undefined, from: undefined, to: undefined }))
// Lazy: server-rendered in full, while a client navigation shows the page at once with
// placeholders. A filter or period change keeps the old charts on screen, dimmed.
const { data, status } = await useFetch('/api/stats', { key: 'stats', query, lazy: true })
const { data: coverage } = await useFetch('/api/coverage', { key: 'coverage', lazy: true })
const firstLoad = computed(() => !data.value && status.value !== 'error')
const reloading = computed(() => Boolean(data.value) && status.value === 'pending')

// A period that starts before the stored data is complete only counts the older
// CVEs that were updated later, so its first buckets read low.
const partialPeriod = computed(() => {
  const start = data.value?.series[0]?.start
  return start && coverage.value ? startsBeforeCoverage(start.slice(0, 10), coverage.value.completeFrom) : false
})

// Links into the feed keep the current filters and add one more.
function feedTo(extra: Record<string, string> = {}) {
  const base = Object.fromEntries(Object.entries(query.value).filter(([, v]) => v !== undefined)) as Record<string, string>
  return { path: '/cve', query: { ...base, ...extra } }
}

const severitySeries = computed<ChartSeries[]>(() => severityKeys.map(k => ({
  key: k,
  label: k === 'unscored' ? t('severity.unscored') : t(`severity.${k}`),
  color: `var(--chart-${k})`,
})))

const weekly = computed(() => data.value?.unit === 'week')
const bucketLabel = (start: string) => weekly.value ? t('chart.weekOf', { date: date(start) }) : date(start)
const tickEvery = computed(() => ({ '7d': 1, '30d': 7, '90d': 14, '1y': 8 })[within.value])

const seriesItems = computed<ChartItem[]>(() => (data.value?.series ?? []).map(b => ({
  key: b.start,
  label: bucketLabel(b.start),
  tick: shortDate(b.start),
  values: b.counts,
})))

const kevItems = computed<ChartItem[]>(() => (data.value?.kevSeries ?? []).map(b => ({
  key: b.start,
  label: bucketLabel(b.start),
  tick: shortDate(b.start),
  values: { kev: b.count },
})))

const severityMix = computed(() => severitySeries.value.map(s => ({
  key: s.key,
  label: s.label,
  color: s.color,
  value: (data.value?.series ?? []).reduce((sum, b) => sum + b.counts[s.key as typeof severityKeys[number]], 0),
})))

// Ranked lists use one neutral hue: the rank is the message, not the identity.
const topVendors = computed<BarListItem[]>(() => (data.value?.topVendors ?? []).map(v => ({
  key: v.vendor,
  label: v.vendor,
  value: v.count,
  color: 'var(--chart-ink)',
  to: feedTo({ vendor: v.vendor }),
})))

const topProducts = computed<BarListItem[]>(() => (data.value?.topProducts ?? []).map(p => ({
  key: `${p.vendor}/${p.product}`,
  label: p.product,
  hint: p.vendor && p.vendor.toLowerCase() !== 'n/a' ? p.vendor : undefined,
  value: p.count,
  color: 'var(--chart-ink)',
  to: feedTo({ product: p.product, ...(p.vendor && p.vendor.toLowerCase() !== 'n/a' ? { vendor: p.vendor } : {}) }),
})))

const cweName = (id: string) => {
  const key = `cwe.${id.slice(4)}`
  return te(key) ? t(key) : id
}

const topCwes = computed<BarListItem[]>(() => (data.value?.topCwes ?? []).map(w => ({
  key: w.cwe,
  label: cweName(w.cwe),
  hint: cweName(w.cwe) === w.cwe ? undefined : w.cwe,
  hintCode: true,
  value: w.count,
  color: 'var(--chart-ink)',
  to: feedTo({ cwe: w.cwe }),
})))

const periodLabel = computed(() => t(`stats.period.${within.value}`))
</script>

<template>
  <div>
    <PageHeader
      :title="t('stats.title')"
      :lead="t('stats.lead')"
    />

    <CveFilterBar
      :show-window="false"
      panel-id="stats-filters"
    >
      <template #controls>
        <div
          role="group"
          :aria-label="t('stats.periodLabel')"
          class="flex flex-wrap gap-0.5 self-start rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-0.5 lg:self-auto"
        >
          <button
            v-for="p in periods"
            :key="p"
            type="button"
            :aria-pressed="within === p"
            class="flex h-9 items-center rounded-[calc(var(--ui-radius)-1px)] px-3 text-sm whitespace-nowrap text-(--ui-text-muted) hover:text-(--ui-text) focus-visible:outline-2 focus-visible:outline-(--ui-primary) aria-pressed:bg-(--ui-bg-accented) aria-pressed:font-medium aria-pressed:text-(--ui-text-highlighted)"
            @click="push({ within: p === '30d' ? undefined : p })"
          >
            {{ t(`stats.periodShort.${p}`) }}
          </button>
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

    <template v-else-if="firstLoad">
      <span
        class="mb-4 flex h-5 items-center"
        aria-hidden="true"
      ><span class="skeleton h-3.5 w-64 max-w-full" /></span>
      <dl class="grid grid-cols-2 gap-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4 sm:grid-cols-3 lg:grid-cols-5">
        <StatTile :label="t('stats.kpiCves')" />
        <StatTile :label="t('stats.kpiCritical')" />
        <StatTile :label="t('stats.kpiKev')" />
        <StatTile :label="t('stats.kpiEpss')" />
        <StatTile :label="t('stats.kpiAvg')" />
      </dl>
      <section class="mt-10">
        <SectionHeader :title="t('stats.activityTitle')" />
        <SkeletonPanel :height="220" />
        <div class="mt-6 grid gap-6 lg:grid-cols-2">
          <SkeletonPanel :height="160" />
          <SkeletonPanel :height="160" />
        </div>
      </section>
    </template>

    <BusyRegion
      v-else-if="data"
      :busy="reloading"
    >
      <div class="mb-4 flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <p class="text-sm text-(--ui-text-muted)">
          {{ t('stats.scope', { period: periodLabel }) }}
        </p>
        <NuxtLinkLocale
          :to="feedTo()"
          class="link text-sm"
        >
          {{ t('stats.openFeed', { count: count(data.totals.cves) }) }}
        </NuxtLinkLocale>
      </div>

      <p
        v-if="partialPeriod && coverage?.completeFrom"
        class="mb-4 flex items-start gap-2 text-sm text-(--ui-text-muted)"
      >
        <UIcon
          name="i-lucide-info"
          class="mt-0.5 size-4 shrink-0"
          aria-hidden="true"
        />
        <span>
          {{ t('coverage.partialPeriod', { date: date(coverage.completeFrom) }) }}
          <NuxtLinkLocale
            to="/status#coverage-title"
            class="link"
          >{{ t('coverage.seeRanges') }}</NuxtLinkLocale>
        </span>
      </p>

      <dl class="grid grid-cols-2 gap-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4 sm:grid-cols-3 lg:grid-cols-5">
        <StatTile
          :label="t('stats.kpiCves')"
          :value="count(data.totals.cves)"
        />
        <StatTile
          :label="t('stats.kpiCritical')"
          :value="count(data.totals.critical)"
        />
        <StatTile
          :label="t('stats.kpiKev')"
          :value="count(data.totals.kev)"
        />
        <StatTile
          :label="t('stats.kpiEpss')"
          :value="count(data.totals.epssHigh)"
        />
        <StatTile
          :label="t('stats.kpiAvg')"
          :value="data.totals.avgCvss === null ? '-' : score(data.totals.avgCvss)"
        />
      </dl>

      <EmptyState
        v-if="!data.totals.cves"
        class="mt-6"
        icon="i-lucide-search-x"
        :text="t('stats.empty')"
      />

      <template v-else>
        <section
          aria-labelledby="stats-activity"
          class="mt-10"
        >
          <SectionHeader
            id="stats-activity"
            :title="t('stats.activityTitle')"
          />
          <ColumnChart
            :items="seriesItems"
            :series="severitySeries"
            :title="weekly ? t('stats.weeklyTitle') : t('stats.dailyTitle')"
            :subtitle="t('stats.seriesSubtitle', { period: periodLabel })"
            :first-column="weekly ? t('chart.week') : t('chart.day')"
            :tick-every="tickEvery"
            :height="220"
          />
          <div class="mt-6 grid gap-6 lg:grid-cols-2">
            <BarList
              :items="severityMix"
              :title="t('stats.mixTitle')"
              :subtitle="t('stats.mixSubtitle', { period: periodLabel })"
            />
            <ColumnChart
              :items="kevItems"
              :series="[{ key: 'kev', label: t('stats.kevSeries'), color: 'var(--chart-ink)' }]"
              :title="t('stats.kevTitle')"
              :subtitle="t('stats.kevSubtitle', { period: periodLabel })"
              :first-column="weekly ? t('chart.week') : t('chart.day')"
              :tick-every="tickEvery"
              :height="160"
            />
          </div>
        </section>

        <section
          aria-labelledby="stats-top"
          class="mt-10"
        >
          <SectionHeader
            id="stats-top"
            :title="t('stats.topTitle')"
          />
          <div class="grid gap-6 lg:grid-cols-3">
            <BarList
              :items="topVendors"
              :title="t('stats.vendorsTitle')"
              :subtitle="t('stats.topSubtitle')"
              layout="stacked"
              :share-of-total="false"
            />
            <BarList
              :items="topProducts"
              :title="t('stats.productsTitle')"
              :subtitle="t('stats.topSubtitle')"
              layout="stacked"
              :share-of-total="false"
            />
            <BarList
              :items="topCwes"
              :title="t('stats.cwesTitle')"
              :subtitle="t('stats.topSubtitle')"
              layout="stacked"
              :share-of-total="false"
            />
          </div>
        </section>
      </template>
    </BusyRegion>
  </div>
</template>
