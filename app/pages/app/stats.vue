<script setup lang="ts">
import { alertSeriesKeys, statsPeriods } from '~~/shared/stats'
import type { StatsPeriod } from '~~/shared/stats'
import type { ChartItem, ChartSeries } from '~/components/ColumnChart.vue'
import type { BarListItem } from '~/components/BarList.vue'

definePageMeta({ middleware: 'auth' })
const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const localePath = useLocalePath()
const { count, date, dateTime, percent, shortDate } = useFormat()
useSeoMeta({ title: () => t('teamStats.title'), robots: 'noindex' })

const within = computed<StatsPeriod>(() => {
  const v = queryString(route.query.within)
  return Object.hasOwn(statsPeriods, v) ? v as StatsPeriod : '30d'
})
function setPeriod(p: StatsPeriod) {
  router.replace({ query: { ...route.query, within: p === '30d' ? undefined : p } })
}

// Lazy: the page shows at once with placeholders; a period change keeps the old
// numbers on screen, dimmed, until the new ones arrive.
const { data, status } = await useFetch('/api/team-stats', { key: 'team-stats', query: { within }, lazy: true })
const firstLoad = computed(() => !data.value && status.value !== 'error')
const reloading = computed(() => Boolean(data.value) && status.value === 'pending')

const periodLabel = computed(() => t(`stats.period.${within.value}`))
const weekly = computed(() => data.value?.unit === 'week')
const bucketLabel = (start: string) => weekly.value ? t('chart.weekOf', { date: date(start) }) : date(start)
const tickEvery = computed(() => ({ '7d': 1, '30d': 7, '90d': 14, '1y': 8 })[within.value])

const alertSeries = computed<ChartSeries[]>(() => alertSeriesKeys.map(k => ({
  key: k,
  label: k === 'release' ? t('alertKind.release') : t(`severity.${k}`),
  color: k === 'release' ? 'var(--chart-ink)' : `var(--chart-${k})`,
})))

const alertItems = computed<ChartItem[]>(() => (data.value?.series ?? []).map(b => ({
  key: b.start,
  label: bucketLabel(b.start),
  tick: shortDate(b.start),
  values: b.counts,
})))

const deliverySeries = computed<ChartSeries[]>(() => [
  { key: 'sent', label: t('teamStats.sent'), color: 'var(--chart-ink)' },
  { key: 'failed', label: t('teamStats.failed'), color: 'var(--chart-critical)' },
])

const deliveryItems = computed<ChartItem[]>(() => (data.value?.deliverySeries ?? []).map(b => ({
  key: b.start,
  label: bucketLabel(b.start),
  tick: shortDate(b.start),
  values: { sent: b.sent, failed: b.failed },
})))

const severityMix = computed<BarListItem[]>(() => alertSeries.value.map(s => ({
  key: s.key,
  label: s.label,
  color: s.color,
  value: (data.value?.series ?? []).reduce((sum, b) => sum + b.counts[s.key as typeof alertSeriesKeys[number]], 0),
})))

const verdictMix = computed<BarListItem[]>(() => (data.value?.verdicts ?? []).map(v => ({
  key: v.verdict,
  label: t(`verdict.label.${v.verdict}`),
  value: v.count,
  color: 'var(--chart-ink)',
})))
const hasVerdicts = computed(() => verdictMix.value.some(v => v.value > 0))

// Busiest first; a watch or channel with nothing in the period still gets its row.
const watchRows = computed(() => [...(data.value?.watches ?? [])].sort((a, b) => b.alerts - a.alerts))
const channelRows = computed(() => [...(data.value?.channels ?? [])].sort((a, b) => (b.sent + b.failed) - (a.sent + a.failed)))

function successRate(sent: number, failed: number): string {
  return sent + failed ? percent(sent / (sent + failed), 0) : '-'
}

function channelState(c: { disabledAt: string | null, consecutiveFailures: number }) {
  if (c.disabledAt) return { state: 'critical' as const, label: t('teamStats.disabled') }
  if (c.consecutiveFailures > 0) return { state: 'warning' as const, label: t('teamStats.failing') }
  return { state: 'ok' as const, label: t('teamStats.ok') }
}
</script>

<template>
  <div>
    <AppNav />
    <div class="mb-6 flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
      <div>
        <h1 class="text-2xl font-semibold tracking-tight">
          {{ t('teamStats.title') }}
        </h1>
        <p class="mt-1 text-(--ui-text-muted)">
          {{ t('teamStats.lead') }}
        </p>
      </div>
      <PeriodSwitch
        :model-value="within"
        @update:model-value="setPeriod"
      />
    </div>

    <p
      v-if="status === 'error'"
      role="alert"
      class="text-sm text-(--ui-error)"
    >
      {{ t('common.error') }}
    </p>

    <template v-else-if="firstLoad">
      <dl class="grid grid-cols-2 gap-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4 sm:grid-cols-3 lg:grid-cols-6">
        <StatTile :label="t('teamStats.kpiAlerts')" />
        <StatTile :label="t('teamStats.kpiCritical')" />
        <StatTile :label="t('teamStats.kpiKev')" />
        <StatTile :label="t('teamStats.kpiSent')" />
        <StatTile :label="t('teamStats.kpiFailed')" />
        <StatTile :label="t('teamStats.kpiSuccess')" />
      </dl>
      <section class="mt-10">
        <SectionHeader :title="t('teamStats.alertsTitle')" />
        <SkeletonPanel :height="220" />
      </section>
    </template>

    <BusyRegion
      v-else-if="data"
      :busy="reloading"
    >
      <p class="mb-4 text-sm text-(--ui-text-muted)">
        {{ t('teamStats.scope', { period: periodLabel }) }}
      </p>

      <dl class="grid grid-cols-2 gap-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4 sm:grid-cols-3 lg:grid-cols-6">
        <StatTile
          :label="t('teamStats.kpiAlerts')"
          :value="count(data.totals.alerts)"
        />
        <StatTile
          :label="t('teamStats.kpiCritical')"
          :value="count(data.totals.critical)"
        />
        <StatTile
          :label="t('teamStats.kpiKev')"
          :value="count(data.totals.kev)"
        />
        <StatTile
          :label="t('teamStats.kpiSent')"
          :value="count(data.totals.sent)"
        />
        <StatTile
          :label="t('teamStats.kpiFailed')"
          :value="count(data.totals.failed)"
        />
        <StatTile
          :label="t('teamStats.kpiSuccess')"
          :value="successRate(data.totals.sent, data.totals.failed)"
        />
      </dl>

      <EmptyState
        v-if="!data.watches.length"
        class="mt-6"
        :text="t('teamStats.noWatches')"
      />

      <template v-else>
        <section
          aria-labelledby="team-stats-alerts"
          class="mt-10"
        >
          <SectionHeader
            id="team-stats-alerts"
            :title="t('teamStats.alertsTitle')"
          />
          <EmptyState
            v-if="!data.totals.alerts"
            icon="i-lucide-bell-off"
            :text="t('teamStats.empty', { period: periodLabel })"
          />
          <template v-else>
            <ColumnChart
              :items="alertItems"
              :series="alertSeries"
              :title="weekly ? t('teamStats.weeklyTitle') : t('teamStats.dailyTitle')"
              :subtitle="t('teamStats.seriesSubtitle', { period: periodLabel })"
              :first-column="weekly ? t('chart.week') : t('chart.day')"
              :tick-every="tickEvery"
              :height="220"
            />
            <div class="mt-6 grid gap-6 lg:grid-cols-2">
              <ColumnChart
                :items="deliveryItems"
                :series="deliverySeries"
                :title="weekly ? t('teamStats.deliveriesWeekly') : t('teamStats.deliveriesDaily')"
                :subtitle="t('teamStats.deliveriesSubtitle', { period: periodLabel })"
                :first-column="weekly ? t('chart.week') : t('chart.day')"
                :tick-every="tickEvery"
                :height="160"
              />
              <BarList
                :items="severityMix"
                :title="t('teamStats.mixTitle')"
                :subtitle="t('teamStats.mixSubtitle', { period: periodLabel })"
              />
              <BarList
                v-if="hasVerdicts"
                :items="verdictMix"
                :title="t('teamStats.verdictTitle')"
                :subtitle="t('teamStats.verdictSubtitle')"
              />
            </div>
          </template>
        </section>

        <section
          aria-labelledby="team-stats-watches"
          class="mt-10"
        >
          <SectionHeader
            id="team-stats-watches"
            :title="t('teamStats.watchesTitle')"
          />
          <DataTable :caption="t('teamStats.watchesCaption', { period: periodLabel })">
            <thead>
              <tr>
                <th scope="col">
                  {{ t('teamStats.watch') }}
                </th>
                <th
                  scope="col"
                  class="text-right"
                >
                  {{ t('teamStats.alerts') }}
                </th>
                <th
                  scope="col"
                  class="text-right"
                >
                  {{ t('teamStats.critical') }}
                </th>
                <th
                  scope="col"
                  class="text-right"
                >
                  {{ t('teamStats.kev') }}
                </th>
                <th scope="col">
                  {{ t('teamStats.lastAlert') }}
                </th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="w in watchRows"
                :key="w.id"
              >
                <th
                  scope="row"
                  class="font-medium"
                >
                  <NuxtLink
                    :to="localePath(`/app/watches/${w.id}`)"
                    class="link"
                  >{{ w.name }}</NuxtLink>
                  <span class="block text-xs font-normal text-(--ui-text-muted)">
                    {{ w.enabled ? (w.mode === 'daily' ? t('watch.modeDaily') : t('watch.modeInstant')) : t('watch.paused') }}
                  </span>
                </th>
                <td class="text-right">
                  {{ count(w.alerts) }}
                </td>
                <td class="text-right">
                  {{ count(w.critical) }}
                </td>
                <td class="text-right">
                  {{ count(w.kev) }}
                </td>
                <td :title="dateTime(w.lastAlertAt)">
                  {{ w.lastAlertAt ? date(w.lastAlertAt) : '-' }}
                </td>
              </tr>
            </tbody>
          </DataTable>
        </section>
      </template>

      <section
        v-if="data.channels.length"
        aria-labelledby="team-stats-channels"
        class="mt-10"
      >
        <SectionHeader
          id="team-stats-channels"
          :title="t('teamStats.channelsTitle')"
        />
        <DataTable :caption="t('teamStats.channelsCaption', { period: periodLabel })">
          <thead>
            <tr>
              <th scope="col">
                {{ t('teamStats.channel') }}
              </th>
              <th scope="col">
                {{ t('teamStats.state') }}
              </th>
              <th
                scope="col"
                class="text-right"
              >
                {{ t('teamStats.sent') }}
              </th>
              <th
                scope="col"
                class="text-right"
              >
                {{ t('teamStats.failed') }}
              </th>
              <th
                scope="col"
                class="text-right"
              >
                {{ t('teamStats.pending') }}
              </th>
              <th
                scope="col"
                class="text-right"
              >
                {{ t('teamStats.success') }}
              </th>
              <th scope="col">
                {{ t('teamStats.lastSuccess') }}
              </th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="c in channelRows"
              :key="c.id"
            >
              <th
                scope="row"
                class="font-medium"
              >
                {{ c.name }}
                <span class="block text-xs font-normal text-(--ui-text-muted)">{{ t(`channel.types.${c.type}`) }}</span>
              </th>
              <td>
                <StatusTag
                  :state="channelState(c).state"
                  :label="channelState(c).label"
                />
              </td>
              <td class="text-right">
                {{ count(c.sent) }}
              </td>
              <td
                class="text-right"
                :class="c.failed ? 'font-semibold text-red-700 dark:text-red-400' : ''"
              >
                {{ count(c.failed) }}
              </td>
              <td class="text-right">
                {{ count(c.pending) }}
              </td>
              <td class="text-right">
                {{ successRate(c.sent, c.failed) }}
              </td>
              <td :title="dateTime(c.lastSuccessAt)">
                {{ c.lastSuccessAt ? date(c.lastSuccessAt) : '-' }}
              </td>
            </tr>
          </tbody>
        </DataTable>
        <p class="mt-2 text-sm text-(--ui-text-muted)">
          {{ t('teamStats.channelsNote') }}
        </p>
      </section>
    </BusyRegion>
  </div>
</template>
