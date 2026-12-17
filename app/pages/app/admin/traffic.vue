<script setup lang="ts">
import { trafficRanges } from '~~/shared/admin'
import type { RouteSort, TrafficRange } from '~~/shared/admin'
import type { ChartItem, ChartSeries } from '~/components/ColumnChart.vue'

const { t } = useI18n()
const { count, dateTime, date, shortDate, elapsed } = useFormat()
useSeoMeta({ title: () => t('admin.nav.traffic'), robots: 'noindex' })

const range = ref<TrafficRange>('24h')
const page = ref(1)
const { sort, dir, toggle } = useTableSort<RouteSort>('requests', 'desc', ['route'])
watch([range, sort, dir], () => {
  page.value = 1
})

const [{ data: traffic, status: trafficStatus }, { data: routes, status: routesStatus }] = await Promise.all([
  useFetch('/api/admin/traffic', { key: 'admin-traffic', query: { range } }),
  useFetch('/api/admin/traffic/routes', { key: 'admin-routes', query: { range, page, sort, dir } }),
])

const statusSeries = computed<ChartSeries[]>(() => [
  { key: '2xx', label: t('admin.api.class2xx'), color: 'var(--chart-ink)' },
  { key: '3xx', label: t('admin.api.class3xx'), color: 'var(--chart-unscored)' },
  { key: '4xx', label: t('admin.api.class4xx'), color: 'var(--chart-low)' },
  { key: '5xx', label: t('admin.api.class5xx'), color: 'var(--chart-critical)' },
])

const chartItems = computed<ChartItem[]>(() => (traffic.value?.series ?? []).map(b => ({
  key: b.at,
  label: traffic.value?.unit === 'hour' ? dateTime(b.at) : date(b.at),
  tick: traffic.value?.unit === 'hour' ? `${b.at.slice(11, 13)}:00` : shortDate(b.at),
  values: b.values,
})))

const columns = computed(() => [
  { column: 'route', label: t('admin.api.route') },
  { column: 'requests', label: t('admin.api.requests'), align: 'right' as const },
  { column: 'clientErrors', label: t('admin.api.class4xx'), align: 'right' as const },
  { column: 'serverErrors', label: t('admin.api.class5xx'), align: 'right' as const },
  { column: 'avgMs', label: t('admin.api.avg'), align: 'right' as const },
  { column: 'maxMs', label: t('admin.api.max'), align: 'right' as const },
])
</script>

<template>
  <div>
    <div
      class="mb-4 flex flex-wrap items-center gap-2"
      role="group"
      :aria-label="t('admin.api.range')"
    >
      <UButton
        v-for="r in trafficRanges"
        :key="r"
        size="sm"
        :color="range === r ? 'primary' : 'neutral'"
        :variant="range === r ? 'solid' : 'outline'"
        :aria-pressed="range === r"
        @click="range = r"
      >
        {{ t(`admin.api.ranges.${r}`) }}
      </UButton>
    </div>

    <BusyRegion
      v-if="traffic"
      :busy="trafficStatus === 'pending'"
    >
      <dl class="mb-4 grid grid-cols-3 gap-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4">
        <StatTile
          :label="t('admin.api.requests')"
          :value="count(traffic.totals.requests)"
        />
        <StatTile
          :label="t('admin.api.clientErrors')"
          :value="count(traffic.totals.clientErrors)"
        />
        <StatTile
          :label="t('admin.api.serverErrors')"
          :value="count(traffic.totals.serverErrors)"
        />
      </dl>
      <ColumnChart
        :items="chartItems"
        :series="statusSeries"
        :title="t('admin.api.chartTitle')"
        :subtitle="t('admin.api.chartSubtitle')"
        :first-column="traffic.unit === 'hour' ? t('admin.api.hour') : t('chart.day')"
        :tick-every="traffic.unit === 'hour' ? 6 : range === '30d' ? 5 : 1"
        :height="180"
      />
    </BusyRegion>

    <section
      aria-labelledby="admin-routes"
      class="mt-8"
    >
      <SectionHeader
        id="admin-routes"
        :title="t('admin.api.routesTitle')"
      />
      <BusyRegion
        v-if="routes"
        :busy="routesStatus === 'pending'"
      >
        <EmptyState
          v-if="!routes.items.length"
          :text="t('admin.api.empty')"
        />
        <DataTable
          v-else
          :caption="t('admin.api.routesTitle')"
        >
          <thead>
            <tr>
              <SortHeader
                v-for="c in columns"
                :key="c.column"
                :label="c.label"
                :column="c.column"
                :sort="sort"
                :dir="dir"
                :align="c.align"
                @sort="toggle"
              />
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="r in routes.items"
              :key="`${r.method} ${r.route}`"
            >
              <th
                scope="row"
                class="font-mono text-xs font-normal"
              >
                <span class="font-semibold">{{ r.method }}</span> {{ r.route }}
              </th>
              <td class="text-right">
                {{ count(r.requests) }}
              </td>
              <td class="text-right">
                {{ count(r.clientErrors) }}
              </td>
              <td
                class="text-right"
                :class="r.serverErrors ? 'font-semibold text-red-700 dark:text-red-400' : ''"
              >
                {{ count(r.serverErrors) }}
              </td>
              <td class="text-right">
                {{ elapsed(r.avgMs) }}
              </td>
              <td class="text-right">
                {{ elapsed(r.maxMs) }}
              </td>
            </tr>
          </tbody>
        </DataTable>
        <TablePager
          v-model:page="page"
          :total="routes.total"
          :page-size="routes.pageSize"
        />
      </BusyRegion>
    </section>
  </div>
</template>
