<script setup lang="ts">
import type { ChartItem, ChartSeries } from '~/components/ColumnChart.vue'

definePageMeta({ middleware: 'admin' })
const { t, te } = useI18n()
const { count, bytes, dateTime, relative, elapsed, duration, date, shortDate } = useFormat()
const toast = useToast()
useSeoMeta({ title: () => t('admin.title'), robots: 'noindex' })

type Range = '24h' | '7d' | '30d'
type Sort = 'login' | 'created' | 'api' | 'alerts' | 'watches'

const range = ref<Range>('24h')
const userPage = ref(1)
const userSort = ref<Sort>('login')
const userSearch = ref('')
const userQuery = ref('')
let searchTimer: ReturnType<typeof setTimeout> | undefined
watch(userSearch, (value) => {
  clearTimeout(searchTimer)
  searchTimer = setTimeout(() => {
    userQuery.value = value.trim()
  }, 300)
})
onBeforeUnmount(() => clearTimeout(searchTimer))
watch([userSort, userQuery], () => {
  userPage.value = 1
})

const [{ data: overview, refresh: refreshOverview }, { data: jobs, refresh: refreshJobs }, { data: api }, { data: userList }] = await Promise.all([
  useFetch('/api/admin/overview', { key: 'admin-overview' }),
  useFetch('/api/admin/jobs', { key: 'admin-jobs' }),
  useFetch('/api/admin/api', { key: 'admin-api', query: { range } }),
  useFetch('/api/admin/users', { key: 'admin-users', query: { page: userPage, sort: userSort, q: userQuery } }),
])

// Ages are measured against a clock fixed at render time, so server and client agree.
const now = useState('admin-now', () => Date.now())
const refreshing = ref(false)
async function refreshAll() {
  refreshing.value = true
  try {
    await Promise.all([refreshOverview(), refreshJobs(), refreshNuxtData(['admin-api', 'admin-users'])])
    now.value = Date.now()
  }
  finally {
    refreshing.value = false
  }
}

const running = ref<string | null>(null)
async function runNow(name: string) {
  running.value = name
  try {
    const { result } = await $fetch<{ result: string }>(`/api/admin/tasks/${encodeURIComponent(name)}`, { method: 'POST' })
    toast.add({
      title: t(`admin.runResult.${result}`, { task: name }),
      color: result === 'ok' ? 'success' : result === 'error' ? 'error' : 'warning',
    })
  }
  catch {
    toast.add({ title: t('admin.runFailed', { task: name }), color: 'error' })
  }
  finally {
    running.value = null
    await Promise.all([refreshJobs(), refreshOverview()])
    now.value = Date.now()
  }
}

const sourceLabel = (name: string) => te(`status.sources.${name}`) ? t(`status.sources.${name}`) : name

const statusSeries = computed<ChartSeries[]>(() => [
  { key: '2xx', label: t('admin.api.class2xx'), color: 'var(--chart-ink)' },
  { key: '3xx', label: t('admin.api.class3xx'), color: 'var(--chart-unscored)' },
  { key: '4xx', label: t('admin.api.class4xx'), color: 'var(--chart-low)' },
  { key: '5xx', label: t('admin.api.class5xx'), color: 'var(--chart-critical)' },
])

const apiItems = computed<ChartItem[]>(() => (api.value?.series ?? []).map(b => ({
  key: b.at,
  label: api.value?.unit === 'hour' ? dateTime(b.at) : date(b.at),
  tick: api.value?.unit === 'hour' ? `${b.at.slice(11, 13)}:00` : shortDate(b.at),
  values: b.values,
})))

const rangeOptions: Range[] = ['24h', '7d', '30d']
const sortOptions = computed(() => (['login', 'created', 'api', 'alerts', 'watches'] as Sort[]).map(value => ({ value, label: t(`admin.users.sort.${value}`) })))
const userPages = computed(() => Math.max(1, Math.ceil((userList.value?.total ?? 0) / (userList.value?.pageSize ?? 50))))
</script>

<template>
  <div>
    <AppNav />
    <div class="flex flex-wrap items-center justify-between gap-3">
      <h1 class="text-2xl font-semibold tracking-tight">
        {{ t('admin.title') }}
      </h1>
      <UButton
        color="neutral"
        variant="outline"
        icon="i-lucide-refresh-cw"
        :loading="refreshing"
        @click="refreshAll"
      >
        {{ t('admin.refresh') }}
      </UButton>
    </div>

    <template v-if="overview">
      <section
        aria-labelledby="admin-system"
        class="mt-6"
      >
        <SectionHeader
          id="admin-system"
          :title="t('admin.system.title')"
        />
        <dl class="grid grid-cols-2 gap-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4 sm:grid-cols-3 lg:grid-cols-6">
          <StatTile
            :label="t('admin.system.version')"
            :value="overview.system.version"
          />
          <StatTile
            :label="t('admin.system.uptime')"
            :value="duration(overview.system.uptimeSeconds / 60)"
          />
          <StatTile
            :label="t('admin.system.memory')"
            :value="bytes(overview.system.rssBytes)"
          />
          <StatTile
            :label="t('admin.system.heap')"
            :value="bytes(overview.system.heapUsedBytes)"
          />
          <StatTile
            :label="t('admin.system.database')"
            :value="bytes(overview.database.bytes)"
          />
          <StatTile
            :label="t('admin.system.jobs')"
            :value="overview.system.jobsEnabled ? t('admin.system.jobsOn') : t('admin.system.jobsOff')"
          />
        </dl>
        <p class="mt-2 text-xs text-(--ui-text-muted)">
          {{ t('admin.system.node', { version: overview.system.node }) }}
        </p>
      </section>

      <section
        aria-labelledby="admin-usage"
        class="mt-10"
      >
        <SectionHeader
          id="admin-usage"
          :title="t('admin.usage.title')"
        />
        <dl class="grid grid-cols-2 gap-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4 sm:grid-cols-3 lg:grid-cols-6">
          <StatTile
            :label="t('admin.usage.users')"
            :value="count(overview.counts.users.total)"
          />
          <StatTile
            :label="t('admin.usage.newUsers')"
            :value="count(overview.counts.users.new7d)"
          />
          <StatTile
            :label="t('admin.usage.activeUsers')"
            :value="count(overview.counts.users.active30d)"
          />
          <StatTile
            :label="t('admin.usage.watches')"
            :value="t('admin.usage.ofTotal', { part: count(overview.counts.watches.enabled), total: count(overview.counts.watches.total) })"
          />
          <StatTile
            :label="t('admin.usage.channels')"
            :value="count(overview.counts.channels.total)"
          />
          <StatTile
            :label="t('admin.usage.failingChannels')"
            :value="t('admin.usage.failingValue', { failing: count(overview.counts.channels.failing), disabled: count(overview.counts.channels.disabled) })"
          />
          <StatTile
            :label="t('admin.usage.alerts24h')"
            :value="count(overview.counts.alerts.last24h)"
          />
          <StatTile
            :label="t('admin.usage.alerts30d')"
            :value="count(overview.counts.alerts.last30d)"
          />
          <StatTile
            :label="t('admin.usage.sent24h')"
            :value="count(overview.counts.deliveries.sent24h)"
          />
          <StatTile
            :label="t('admin.usage.failed24h')"
            :value="count(overview.counts.deliveries.failed24h)"
          />
          <StatTile
            :label="t('admin.usage.pending')"
            :value="count(overview.counts.deliveries.pending)"
          />
        </dl>
      </section>
    </template>

    <section
      v-if="jobs"
      aria-labelledby="admin-tasks"
      class="mt-10"
    >
      <SectionHeader
        id="admin-tasks"
        :title="t('admin.tasks.title')"
      />
      <DataTable :caption="t('admin.tasks.title')">
        <thead>
          <tr>
            <th scope="col">
              {{ t('admin.tasks.task') }}
            </th>
            <th scope="col">
              {{ t('admin.tasks.lastRun') }}
            </th>
            <th scope="col">
              {{ t('admin.tasks.lastOk') }}
            </th>
            <th
              scope="col"
              class="text-right"
            >
              {{ t('admin.tasks.runs24h') }}
            </th>
            <th
              scope="col"
              class="text-right"
            >
              {{ t('admin.tasks.failed24h') }}
            </th>
            <th
              scope="col"
              class="text-right"
            >
              {{ t('admin.tasks.avg') }}
            </th>
            <th scope="col">
              <span class="sr-only">{{ t('admin.tasks.actions') }}</span>
            </th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="task in jobs.tasks"
            :key="task.name"
          >
            <th
              scope="row"
              class="font-mono text-xs font-medium"
            >
              {{ task.name }}
            </th>
            <td>
              <span class="inline-flex items-center gap-2">
                <StatusTag
                  v-if="task.lastRunAt"
                  :state="task.lastFailed ? 'critical' : 'ok'"
                  :label="task.lastFailed ? t('admin.tasks.failed') : t('admin.tasks.ok')"
                />
                <span :title="dateTime(task.lastRunAt)">{{ task.lastRunAt ? relative(task.lastRunAt, now) : t('admin.tasks.never') }}</span>
              </span>
            </td>
            <td :title="dateTime(task.lastOkAt)">
              {{ task.lastOkAt ? relative(task.lastOkAt, now) : t('admin.tasks.never') }}
            </td>
            <td class="text-right">
              {{ count(task.runs24h) }}
            </td>
            <td
              class="text-right"
              :class="task.failed24h ? 'font-semibold text-red-700 dark:text-red-400' : ''"
            >
              {{ count(task.failed24h) }}
            </td>
            <td class="text-right">
              {{ elapsed(task.avgMs) }}
            </td>
            <td class="text-right">
              <UButton
                size="xs"
                color="neutral"
                variant="outline"
                icon="i-lucide-play"
                :loading="running === task.name"
                :disabled="running !== null && running !== task.name"
                :aria-label="t('admin.tasks.runNowLabel', { task: task.name })"
                @click="runNow(task.name)"
              >
                {{ t('admin.tasks.runNow') }}
              </UButton>
            </td>
          </tr>
        </tbody>
      </DataTable>

      <h3 class="mt-6 mb-2 font-semibold text-(--ui-text-highlighted)">
        {{ t('admin.tasks.errorLog') }}
      </h3>
      <p
        v-if="!jobs.errors.length"
        class="text-sm text-(--ui-text-muted)"
      >
        {{ t('admin.tasks.noErrors') }}
      </p>
      <DataTable
        v-else
        :caption="t('admin.tasks.errorLog')"
      >
        <thead>
          <tr>
            <th scope="col">
              {{ t('admin.tasks.when') }}
            </th>
            <th scope="col">
              {{ t('admin.tasks.task') }}
            </th>
            <th scope="col">
              {{ t('admin.tasks.error') }}
            </th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="e in jobs.errors"
            :key="e.id"
          >
            <td class="whitespace-nowrap">
              {{ dateTime(e.startedAt) }}
            </td>
            <td class="font-mono text-xs whitespace-nowrap">
              {{ e.job }}
            </td>
            <td>
              <pre class="max-h-40 max-w-3xl overflow-auto text-xs break-all whitespace-pre-wrap">{{ e.error }}</pre>
            </td>
          </tr>
        </tbody>
      </DataTable>
    </section>

    <section
      v-if="overview"
      aria-labelledby="admin-sources"
      class="mt-10"
    >
      <SectionHeader
        id="admin-sources"
        :title="t('admin.sources.title')"
      />
      <DataTable :caption="t('admin.sources.title')">
        <thead>
          <tr>
            <th scope="col">
              {{ t('admin.sources.source') }}
            </th>
            <th scope="col">
              {{ t('admin.sources.lastSuccess') }}
            </th>
            <th
              scope="col"
              class="text-right"
            >
              {{ t('admin.sources.items') }}
            </th>
            <th scope="col">
              {{ t('admin.sources.lastError') }}
            </th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="s in overview.sources"
            :key="s.name"
          >
            <th
              scope="row"
              class="font-medium"
            >
              {{ sourceLabel(s.name) }}
            </th>
            <td :title="dateTime(s.lastSuccessAt)">
              {{ s.lastSuccessAt ? relative(s.lastSuccessAt, now) : t('admin.tasks.never') }}
            </td>
            <td class="text-right">
              {{ count(s.itemsLastRun) }}
            </td>
            <td>
              <template v-if="s.lastError">
                <span class="text-xs text-(--ui-text-muted)">{{ dateTime(s.lastErrorAt) }}</span>
                <pre class="max-h-32 max-w-2xl overflow-auto text-xs break-all whitespace-pre-wrap">{{ s.lastError }}</pre>
              </template>
              <span
                v-else
                class="text-(--ui-text-muted)"
              >-</span>
            </td>
          </tr>
        </tbody>
      </DataTable>
    </section>

    <section
      v-if="api"
      aria-labelledby="admin-api"
      class="mt-10"
    >
      <SectionHeader
        id="admin-api"
        :title="t('admin.api.title')"
      />
      <div
        class="mb-4 flex flex-wrap items-center gap-2"
        role="group"
        :aria-label="t('admin.api.range')"
      >
        <UButton
          v-for="r in rangeOptions"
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
      <dl class="mb-4 grid grid-cols-3 gap-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4">
        <StatTile
          :label="t('admin.api.requests')"
          :value="count(api.totals.requests)"
        />
        <StatTile
          :label="t('admin.api.clientErrors')"
          :value="count(api.totals.clientErrors)"
        />
        <StatTile
          :label="t('admin.api.serverErrors')"
          :value="count(api.totals.serverErrors)"
        />
      </dl>
      <ColumnChart
        :items="apiItems"
        :series="statusSeries"
        :title="t('admin.api.chartTitle')"
        :subtitle="t('admin.api.chartSubtitle')"
        :first-column="api.unit === 'hour' ? t('admin.api.hour') : t('chart.day')"
        :tick-every="api.unit === 'hour' ? 6 : range === '30d' ? 5 : 1"
        :height="180"
      />
      <h3 class="mt-6 mb-2 font-semibold text-(--ui-text-highlighted)">
        {{ t('admin.api.routesTitle') }}
      </h3>
      <p
        v-if="!api.routes.length"
        class="text-sm text-(--ui-text-muted)"
      >
        {{ t('admin.api.empty') }}
      </p>
      <DataTable
        v-else
        :caption="t('admin.api.routesTitle')"
      >
        <thead>
          <tr>
            <th scope="col">
              {{ t('admin.api.route') }}
            </th>
            <th
              scope="col"
              class="text-right"
            >
              {{ t('admin.api.requests') }}
            </th>
            <th
              scope="col"
              class="text-right"
            >
              {{ t('admin.api.class4xx') }}
            </th>
            <th
              scope="col"
              class="text-right"
            >
              {{ t('admin.api.class5xx') }}
            </th>
            <th
              scope="col"
              class="text-right"
            >
              {{ t('admin.api.avg') }}
            </th>
            <th
              scope="col"
              class="text-right"
            >
              {{ t('admin.api.max') }}
            </th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="r in api.routes"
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
    </section>

    <section
      v-if="overview"
      aria-labelledby="admin-db"
      class="mt-10"
    >
      <SectionHeader
        id="admin-db"
        :title="t('admin.db.title')"
      />
      <DataTable :caption="t('admin.db.title')">
        <thead>
          <tr>
            <th scope="col">
              {{ t('admin.db.table') }}
            </th>
            <th
              scope="col"
              class="text-right"
            >
              {{ t('admin.db.rows') }}
            </th>
            <th
              scope="col"
              class="text-right"
            >
              {{ t('admin.db.size') }}
            </th>
            <th
              scope="col"
              class="text-right"
            >
              {{ t('admin.db.indexes') }}
            </th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="tbl in overview.database.tables"
            :key="tbl.name"
          >
            <th
              scope="row"
              class="font-mono text-xs font-medium"
            >
              {{ tbl.name }}
            </th>
            <td class="text-right">
              {{ count(tbl.rows) }}
            </td>
            <td class="text-right">
              {{ bytes(tbl.bytes) }}
            </td>
            <td class="text-right">
              {{ bytes(tbl.indexBytes) }}
            </td>
          </tr>
        </tbody>
      </DataTable>
      <p class="mt-2 text-xs text-(--ui-text-muted)">
        {{ t('admin.db.estimate') }}
      </p>
    </section>

    <section
      aria-labelledby="admin-users"
      class="mt-10"
    >
      <SectionHeader
        id="admin-users"
        :title="t('admin.users.title')"
      />
      <div class="mb-4 grid items-start gap-3 sm:grid-cols-2 lg:max-w-2xl">
        <UFormField
          :label="t('admin.users.search')"
          name="user-search"
        >
          <UInput
            v-model="userSearch"
            icon="i-lucide-search"
            class="w-full"
            autocomplete="off"
          />
        </UFormField>
        <UFormField
          :label="t('admin.users.sortBy')"
          name="user-sort"
        >
          <USelect
            v-model="userSort"
            :items="sortOptions"
            class="w-full"
          />
        </UFormField>
      </div>
      <template v-if="userList">
        <p
          v-if="!userList.users.length"
          class="text-sm text-(--ui-text-muted)"
        >
          {{ t('admin.users.empty') }}
        </p>
        <DataTable
          v-else
          :caption="t('admin.users.title')"
        >
          <thead>
            <tr>
              <th scope="col">
                {{ t('admin.users.name') }}
              </th>
              <th scope="col">
                {{ t('admin.users.provider') }}
              </th>
              <th scope="col">
                {{ t('admin.users.lastLogin') }}
              </th>
              <th scope="col">
                {{ t('admin.users.created') }}
              </th>
              <th
                scope="col"
                class="text-right"
              >
                {{ t('admin.users.watches') }}
              </th>
              <th
                scope="col"
                class="text-right"
              >
                {{ t('admin.users.channels') }}
              </th>
              <th
                scope="col"
                class="text-right"
              >
                {{ t('admin.users.alerts30d') }}
              </th>
              <th
                scope="col"
                class="text-right"
              >
                {{ t('admin.users.failed30d') }}
              </th>
              <th
                scope="col"
                class="text-right"
              >
                {{ t('admin.users.api7d') }}
              </th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="u in userList.users"
              :key="u.id"
            >
              <th
                scope="row"
                class="font-medium"
              >
                {{ u.name }}
              </th>
              <td>{{ u.provider }}</td>
              <td :title="dateTime(u.lastLoginAt)">
                {{ relative(u.lastLoginAt, now) }}
              </td>
              <td>{{ date(u.createdAt) }}</td>
              <td class="text-right">
                {{ count(u.watches) }}
              </td>
              <td class="text-right">
                {{ count(u.channels) }}
              </td>
              <td class="text-right">
                {{ count(u.alerts30d) }}
              </td>
              <td
                class="text-right"
                :class="u.failed30d ? 'font-semibold text-red-700 dark:text-red-400' : ''"
              >
                {{ count(u.failed30d) }}
              </td>
              <td class="text-right">
                {{ count(u.api7d) }}
                <span
                  v-if="u.apiErrors7d"
                  class="text-xs text-(--ui-text-muted)"
                >{{ t('admin.users.apiErrors', { count: count(u.apiErrors7d) }) }}</span>
              </td>
            </tr>
          </tbody>
        </DataTable>
        <div
          v-if="userPages > 1"
          class="mt-4 flex items-center gap-3"
        >
          <UPagination
            v-model:page="userPage"
            :total="userList.total"
            :items-per-page="userList.pageSize"
          />
          <span class="text-sm text-(--ui-text-muted)">{{ t('admin.users.total', { count: count(userList.total) }) }}</span>
        </div>
      </template>
    </section>
  </div>
</template>
