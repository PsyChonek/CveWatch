<script setup lang="ts">
import { severityKeys } from '~~/shared/stats'
import type { DailySeverity, WeeklyCount } from '~~/shared/stats'
import type { ChartItem, ChartSeries } from '~/components/ColumnChart.vue'

const { t } = useI18n()
const { count, date, shortDate, dateTime, duration } = useFormat()
useSeoMeta({ title: () => t('status.metaTitle'), description: () => t('status.metaDescription') })

const [{ data, refresh }, { data: stats }] = await Promise.all([
  useFetch('/api/status', { key: 'status' }),
  useFetch<{ daily: DailySeverity[], kevWeekly: WeeklyCount[] }>('/api/stats', { key: 'stats' }),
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
  return { ...s, ageMinutes, state, ratio }
}))

const behind = computed(() => sources.value.filter(s => s.state !== 'ok'))
const overall = computed<State>(() => behind.value.some(s => s.state === 'critical') ? 'critical' : behind.value.length ? 'warning' : 'ok')

const stateLabel = (s: { state: State }) => s.state === 'critical' ? t('status.failing') : s.state === 'warning' ? t('status.stale') : t('status.ok')

// The meter fill carries the state; the track is a lighter step of the same hue.
const meterStyles: Record<State, { fill: string, track: string }> = {
  ok: { fill: 'bg-green-600 dark:bg-green-500', track: 'bg-green-100 dark:bg-green-950' },
  warning: { fill: 'bg-amber-500', track: 'bg-amber-100 dark:bg-amber-950' },
  critical: { fill: 'bg-red-600 dark:bg-red-500', track: 'bg-red-100 dark:bg-red-950' },
}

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
        <ul class="divide-y divide-(--ui-border-muted) rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated)">
          <li
            v-for="s in sources"
            :key="s.name"
            class="grid items-center gap-x-6 gap-y-2 px-4 py-3 sm:grid-cols-[14rem_1fr_7rem]"
          >
            <div class="min-w-0">
              <p class="font-medium text-(--ui-text-highlighted)">
                {{ t(`status.sources.${s.name}`) }}
              </p>
              <p class="text-sm text-(--ui-text-muted)">
                {{ t(`status.schedules.${s.name}`) }}
              </p>
            </div>
            <div class="min-w-0">
              <div
                class="h-2 overflow-hidden rounded-full"
                :class="meterStyles[s.state].track"
                role="meter"
                :aria-label="t('status.meterLabel', { source: t(`status.sources.${s.name}`) })"
                :aria-valuenow="Math.round(s.ratio * 100)"
                aria-valuemin="0"
                aria-valuemax="100"
                :aria-valuetext="s.ageMinutes === null ? t('status.never') : t('status.ageOfLimit', { age: duration(s.ageMinutes), limit: duration(s.staleAfterMinutes) })"
              >
                <div
                  class="h-full rounded-full"
                  :class="meterStyles[s.state].fill"
                  :style="{ width: `${Math.max(2, s.ratio * 100)}%` }"
                />
              </div>
              <p class="mt-1.5 flex flex-wrap justify-between gap-x-4 text-xs text-(--ui-text-muted)">
                <span :title="s.lastSuccessAt ? dateTime(s.lastSuccessAt) : undefined">
                  {{ s.ageMinutes === null ? t('status.never') : t('status.updatedAgo', { age: duration(s.ageMinutes) }) }}
                </span>
                <span>{{ t('status.staleAfter', { limit: duration(s.staleAfterMinutes) }) }}</span>
              </p>
            </div>
            <div class="sm:justify-self-end">
              <StatusTag
                :state="s.state"
                :label="stateLabel(s)"
              />
            </div>
          </li>
        </ul>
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
  </div>
</template>
