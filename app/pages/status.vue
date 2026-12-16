<script setup lang="ts">
import { severityKeys } from '~~/shared/stats'
import type { ChartItem, ChartSeries } from '~/components/ColumnChart.vue'
import type { BarListItem } from '~/components/BarList.vue'

const { t, te } = useI18n()
const { count, date, shortDate } = useFormat()
useSeoMeta({ title: () => t('status.metaTitle'), description: () => t('status.metaDescription') })

const [{ data, refresh }, { data: stats }] = await Promise.all([
  useFetch('/api/status', { key: 'status' }),
  useFetch('/api/stats', { key: 'stats' }),
])

// Ages are measured against a clock fixed at render time, so server and client agree.
const now = useState('status-now', () => Date.now())
let timer: ReturnType<typeof setInterval> | undefined
onMounted(() => {
  timer = setInterval(async () => {
    await refresh()
    now.value = Date.now()
  }, 60000)
})
onBeforeUnmount(() => clearInterval(timer))

type State = 'ok' | 'warning' | 'critical'

const sources = computed(() => (data.value?.sources ?? []).map((s) => {
  const ageMinutes = s.lastSuccessAt ? (now.value - new Date(s.lastSuccessAt).getTime()) / 60000 : null
  const state: State = s.failing ? 'critical' : s.stale ? 'warning' : 'ok'
  const ratio = ageMinutes === null ? 1 : Math.min(1, ageMinutes / s.staleAfterMinutes)
  const stateLabel = state === 'critical' ? t('status.failing') : state === 'warning' ? t('status.stale') : t('status.ok')
  return { ...s, ageMinutes, state, ratio, stateLabel }
}))

const behind = computed(() => sources.value.filter(s => s.state !== 'ok'))
const overall = computed<State>(() => behind.value.some(s => s.state === 'critical') ? 'critical' : behind.value.length ? 'warning' : 'ok')

// A few counts from each source's own data, labelled per source.
function factsFor(name: string) {
  const facts = stats.value?.facts as Record<string, Record<string, number>> | undefined
  return Object.entries(facts?.[name] ?? {}).map(([key, value]) => ({ key, label: t(`status.facts.${name}.${key}`), value: count(value) }))
}

const hourLegend = computed(() => [
  { key: 'ok', label: t('status.legendOk'), cls: 'bg-green-600 dark:bg-green-500' },
  { key: 'partial', label: t('status.legendPartial'), cls: 'bg-amber-500' },
  { key: 'failed', label: t('status.legendFailed'), cls: 'bg-red-600 dark:bg-red-500' },
  { key: 'none', label: t('status.legendNone'), cls: 'bg-(--ui-bg-accented)' },
])

const severitySeries = computed<ChartSeries[]>(() => severityKeys.map(k => ({
  key: k,
  label: k === 'unscored' ? t('severity.unscored') : t(`severity.${k}`),
  color: `var(--chart-${k})`,
})))

const dailyItems = computed<ChartItem[]>(() => (stats.value?.daily ?? []).map(d => ({
  key: d.day,
  label: date(d.day),
  tick: shortDate(d.day),
  values: d.counts,
})))

const kevItems = computed<ChartItem[]>(() => (stats.value?.kevWeekly ?? []).map(w => ({
  key: w.week,
  label: t('chart.weekOf', { date: date(w.week) }),
  tick: shortDate(w.week),
  values: { kev: w.count },
})))

// Ranked lists use one neutral hue: the rank is the message, not the identity.
const topVendors = computed<BarListItem[]>(() => (stats.value?.topVendors ?? []).map(v => ({
  key: v.vendor,
  label: v.vendor,
  value: v.count,
  color: 'var(--chart-ink)',
  to: { path: '/cve', query: { vendor: v.vendor, within: '30d' } },
})))

const cweName = (id: string) => {
  const key = `cwe.${id.slice(4)}`
  return te(key) ? t(key) : id
}

const topCwes = computed<BarListItem[]>(() => (stats.value?.topCwes ?? []).map(w => ({
  key: w.cwe,
  label: cweName(w.cwe),
  hint: cweName(w.cwe) === w.cwe ? undefined : w.cwe,
  value: w.count,
  color: 'var(--chart-ink)',
  href: `https://cwe.mitre.org/data/definitions/${w.cwe.slice(4)}.html`,
})))

const published30 = computed(() => (stats.value?.daily ?? []).reduce((sum, d) => sum + severityKeys.reduce((s, k) => s + d.counts[k], 0), 0))

const severityMix = computed(() => severitySeries.value.map(s => ({
  key: s.key,
  label: s.label,
  color: s.color,
  value: (stats.value?.daily ?? []).reduce((sum, d) => sum + d.counts[s.key as typeof severityKeys[number]], 0),
})))
</script>

<template>
  <div>
    <PageHeader
      :title="t('status.title')"
      :lead="t('status.lead')"
    >
      <template #badge>
        <StatusTag
          v-if="data"
          :state="overall"
          :label="overall === 'ok' ? t('status.ok') : overall === 'critical' ? t('status.failing') : t('status.degraded')"
        />
      </template>
    </PageHeader>

    <template v-if="data">
      <ContentPanel
        role="status"
        :tone="overall === 'ok' ? 'ok' : overall === 'critical' ? 'danger' : 'warning'"
        class="flex items-start gap-3"
      >
        <UIcon
          :name="overall === 'ok' ? 'i-lucide-circle-check' : 'i-lucide-triangle-alert'"
          class="mt-0.5 size-5 shrink-0"
          aria-hidden="true"
        />
        <p class="font-medium text-(--ui-text-highlighted)">
          {{ overall === 'ok'
            ? t('status.allGood')
            : t('status.problem', { sources: behind.map(s => t(`status.sources.${s.name}`)).join(', ') }, behind.length) }}
        </p>
      </ContentPanel>

      <dl class="mt-6 grid grid-cols-2 gap-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4 sm:grid-cols-4">
        <StatTile
          :label="t('status.kpiTotal')"
          :value="count(data.counts?.total)"
        />
        <StatTile
          :label="t('status.kpiDay')"
          :value="count(data.counts?.last24h)"
        />
        <StatTile
          :label="t('status.kpiMonth')"
          :value="count(published30)"
        />
        <StatTile
          :label="t('status.kpiKev')"
          :value="count(data.counts?.kev)"
        />
      </dl>

      <section
        aria-labelledby="sources-title"
        class="mt-10"
      >
        <SectionHeader
          id="sources-title"
          :title="t('status.sourcesTitle')"
        />
        <ul
          class="mb-3 flex flex-wrap gap-x-4 gap-y-1 text-xs text-(--ui-text-muted)"
          :aria-label="t('chart.legend')"
        >
          <li
            v-for="l in hourLegend"
            :key="l.key"
            class="flex items-center gap-1.5"
          >
            <span
              class="size-3 rounded-[2px]"
              :class="l.cls"
              aria-hidden="true"
            />
            {{ l.label }}
          </li>
        </ul>
        <div class="grid gap-4 lg:grid-cols-2">
          <SourceCard
            v-for="s in sources"
            :key="s.name"
            :source="s"
            :facts="factsFor(s.name)"
          />
        </div>
      </section>
    </template>

    <section
      v-if="stats"
      aria-labelledby="activity-title"
      class="mt-10"
    >
      <SectionHeader
        id="activity-title"
        :title="t('status.activityTitle')"
      />
      <ColumnChart
        :items="dailyItems"
        :series="severitySeries"
        :title="t('status.dailyTitle')"
        :subtitle="t('status.dailySubtitle')"
        :first-column="t('chart.day')"
        :tick-every="7"
        :height="220"
      />
      <div class="mt-6 grid gap-6 lg:grid-cols-2">
        <ColumnChart
          :items="kevItems"
          :series="[{ key: 'kev', label: t('status.kevSeries'), color: 'var(--chart-ink)' }]"
          :title="t('status.kevTitle')"
          :subtitle="t('status.kevSubtitle')"
          :first-column="t('chart.week')"
          :tick-every="3"
          :height="160"
        />
        <BarList
          :items="severityMix"
          :title="t('status.mixTitle')"
          :subtitle="t('status.mixSubtitle')"
        />
      </div>
    </section>

    <section
      v-if="stats && (topVendors.length || topCwes.length)"
      aria-labelledby="stats-title"
      class="mt-10"
    >
      <SectionHeader
        id="stats-title"
        :title="t('status.statsTitle')"
      />
      <div class="grid gap-6 lg:grid-cols-2">
        <BarList
          :items="topVendors"
          :title="t('status.vendorsTitle')"
          :subtitle="t('status.vendorsSubtitle')"
          layout="stacked"
          :share-of-total="false"
        />
        <BarList
          :items="topCwes"
          :title="t('status.cwesTitle')"
          :subtitle="t('status.cwesSubtitle')"
          layout="stacked"
          :share-of-total="false"
        />
      </div>
    </section>
  </div>
</template>
