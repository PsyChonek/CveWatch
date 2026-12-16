<script setup lang="ts">
import type { ChartItem } from '~/components/ColumnChart.vue'

const { t } = useI18n()
const { count, date, dateTime, relative, shortDate } = useFormat()
const route = useRoute()
const localePath = useLocalePath()
const id = computed(() => String(route.params.id))

const { data, error, refresh } = await useFetch(() => `/api/admin/users/${id.value}`, { key: `admin-user-${id.value}` })
useSeoMeta({ title: () => data.value?.user.name ?? t('admin.nav.users'), robots: 'noindex' })

const now = useState('admin-now', () => Date.now())

async function onDeleted() {
  await navigateTo(localePath('/app/admin/users'))
}

const apiItems = computed<ChartItem[]>(() => (data.value?.api ?? []).map(d => ({
  key: d.day,
  label: date(d.day),
  tick: shortDate(d.day),
  values: { ok: d.requests - d.errors, errors: d.errors },
})))

const apiSeries = computed(() => [
  { key: 'ok', label: t('admin.user.apiOk'), color: 'var(--chart-ink)' },
  { key: 'errors', label: t('admin.user.apiErrors'), color: 'var(--chart-low)' },
])

function channelState(c: { disabledAt: string | Date | null, consecutiveFailures: number }) {
  if (c.disabledAt) return { state: 'critical' as const, label: t('admin.user.channelDisabled') }
  if (c.consecutiveFailures > 0) return { state: 'warning' as const, label: t('admin.user.channelFailing', { count: c.consecutiveFailures }) }
  return { state: 'ok' as const, label: t('admin.user.channelOk') }
}
</script>

<template>
  <div>
    <NuxtLink
      :to="localePath('/app/admin/users')"
      class="link mb-4 inline-flex items-center gap-1 text-sm"
    >
      <UIcon
        name="i-lucide-arrow-left"
        class="size-4"
        aria-hidden="true"
      />
      {{ t('admin.user.back') }}
    </NuxtLink>

    <EmptyState
      v-if="error"
      :text="t('admin.user.notFound')"
      icon="i-lucide-user-x"
    />

    <template v-else-if="data">
      <div class="flex flex-wrap items-start justify-between gap-4">
        <div class="flex items-center gap-3">
          <img
            v-if="data.user.avatarUrl"
            :src="data.user.avatarUrl"
            alt=""
            width="48"
            height="48"
            class="rounded-full"
          >
          <div>
            <h2 class="flex flex-wrap items-center gap-2 text-xl font-semibold text-(--ui-text-highlighted)">
              {{ data.user.name }}
              <UBadge
                v-if="data.user.suspendedAt"
                color="warning"
                variant="subtle"
              >
                {{ t('admin.users.suspendedBadge') }}
              </UBadge>
              <UBadge
                v-if="data.user.admin"
                color="neutral"
                variant="subtle"
              >
                {{ t('admin.users.adminBadge') }}
              </UBadge>
              <UBadge
                v-if="data.user.plan === 'supporter'"
                color="primary"
                variant="subtle"
              >
                {{ t('admin.plans.supporter') }}
              </UBadge>
            </h2>
            <p class="text-sm text-(--ui-text-muted)">
              {{ t('admin.user.meta', { provider: data.user.provider, joined: date(data.user.createdAt), login: relative(data.user.lastLoginAt, now) }) }}
            </p>
          </div>
        </div>
        <AdminUserActions
          :user="data.user"
          layout="buttons"
          @changed="refresh"
          @deleted="onDeleted"
        />
      </div>

      <ContentPanel
        v-if="data.user.suspendedAt"
        tone="warning"
        class="mt-4 text-sm"
      >
        {{ t('admin.user.suspendedNote', { when: dateTime(data.user.suspendedAt) }) }}
      </ContentPanel>
      <p
        v-if="data.user.admin"
        class="mt-4 text-sm text-(--ui-text-muted)"
      >
        {{ t('admin.user.adminNote') }}
      </p>

      <section
        aria-labelledby="user-watches"
        class="mt-8"
      >
        <SectionHeader
          id="user-watches"
          :title="t('admin.user.watchesTitle', { count: data.watches.length })"
        />
        <p
          v-if="!data.watches.length"
          class="text-sm text-(--ui-text-muted)"
        >
          {{ t('admin.user.noWatches') }}
        </p>
        <DataTable
          v-else
          :caption="t('admin.user.watchesTitle', { count: data.watches.length })"
        >
          <thead>
            <tr>
              <th scope="col">
                {{ t('admin.user.watch') }}
              </th>
              <th scope="col">
                {{ t('admin.user.mode') }}
              </th>
              <th
                scope="col"
                class="text-right"
              >
                {{ t('admin.user.rules') }}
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
              <th scope="col">
                {{ t('admin.user.lastAlert') }}
              </th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="w in data.watches"
              :key="w.id"
            >
              <th
                scope="row"
                class="font-medium"
              >
                {{ w.name }}
                <span
                  v-if="!w.enabled"
                  class="ml-1 text-xs font-normal text-(--ui-text-muted)"
                >{{ t('admin.user.paused') }}</span>
              </th>
              <td>{{ t(`admin.user.modes.${w.mode}`) }}</td>
              <td class="text-right">
                {{ count(w.rules) }}
              </td>
              <td class="text-right">
                {{ count(w.channels) }}
              </td>
              <td class="text-right">
                {{ count(w.alerts30d) }}
              </td>
              <td :title="dateTime(w.lastAlertAt)">
                {{ w.lastAlertAt ? relative(w.lastAlertAt, now) : t('admin.never') }}
              </td>
            </tr>
          </tbody>
        </DataTable>
      </section>

      <section
        aria-labelledby="user-channels"
        class="mt-10"
      >
        <SectionHeader
          id="user-channels"
          :title="t('admin.user.channelsTitle', { count: data.channels.length })"
        />
        <p
          v-if="!data.channels.length"
          class="text-sm text-(--ui-text-muted)"
        >
          {{ t('admin.user.noChannels') }}
        </p>
        <DataTable
          v-else
          :caption="t('admin.user.channelsTitle', { count: data.channels.length })"
        >
          <thead>
            <tr>
              <th scope="col">
                {{ t('admin.user.channel') }}
              </th>
              <th scope="col">
                {{ t('admin.user.state') }}
              </th>
              <th
                scope="col"
                class="text-right"
              >
                {{ t('admin.user.sent30d') }}
              </th>
              <th
                scope="col"
                class="text-right"
              >
                {{ t('admin.users.failed30d') }}
              </th>
              <th scope="col">
                {{ t('admin.user.lastError') }}
              </th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="c in data.channels"
              :key="c.id"
            >
              <th
                scope="row"
                class="font-medium"
              >
                {{ c.name }}
                <span class="block text-xs font-normal text-(--ui-text-muted)">{{ c.type }} · {{ c.hint }}</span>
              </th>
              <td>
                <StatusTag
                  :state="channelState(c).state"
                  :label="channelState(c).label"
                />
              </td>
              <td class="text-right">
                {{ count(c.sent30d) }}
              </td>
              <td class="text-right">
                {{ count(c.failed30d) }}
              </td>
              <td>
                <template v-if="c.lastError">
                  <span class="text-xs text-(--ui-text-muted)">{{ dateTime(c.lastErrorAt) }}</span>
                  <pre class="max-h-24 max-w-xl overflow-auto text-xs break-all whitespace-pre-wrap">{{ c.lastError }}</pre>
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
        aria-labelledby="user-api"
        class="mt-10"
      >
        <SectionHeader
          id="user-api"
          :title="t('admin.user.apiTitle')"
        />
        <ColumnChart
          :items="apiItems"
          :series="apiSeries"
          :title="t('admin.user.apiChart')"
          :subtitle="t('admin.user.apiSubtitle')"
          :first-column="t('chart.day')"
          :tick-every="5"
          :height="140"
        />
      </section>
    </template>
  </div>
</template>
