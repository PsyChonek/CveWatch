<script setup lang="ts">
const { t, te } = useI18n()
const { count, bytes, dateTime, relative, duration } = useFormat()
useSeoMeta({ title: () => t('admin.nav.overview'), robots: 'noindex' })

const { data, refresh, status } = await useFetch('/api/admin/overview', { key: 'admin-overview' })

// Ages are measured against a clock fixed at render time, so server and client agree.
const now = useState('admin-now', () => Date.now())
async function reload() {
  await refresh()
  now.value = Date.now()
}

const sourceLabel = (name: string) => te(`status.sources.${name}`) ? t(`status.sources.${name}`) : name
</script>

<template>
  <div v-if="data">
    <div class="mb-3 flex justify-end">
      <UButton
        color="neutral"
        variant="outline"
        icon="i-lucide-refresh-cw"
        :loading="status === 'pending'"
        @click="reload"
      >
        {{ t('admin.refresh') }}
      </UButton>
    </div>

    <section aria-labelledby="admin-system">
      <SectionHeader
        id="admin-system"
        :title="t('admin.system.title')"
      />
      <dl class="grid grid-cols-2 gap-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4 sm:grid-cols-3 lg:grid-cols-6">
        <StatTile
          :label="t('admin.system.version')"
          :value="data.system.version"
        />
        <StatTile
          :label="t('admin.system.uptime')"
          :value="duration(data.system.uptimeSeconds / 60)"
        />
        <StatTile
          :label="t('admin.system.memory')"
          :value="bytes(data.system.rssBytes)"
        />
        <StatTile
          :label="t('admin.system.heap')"
          :value="bytes(data.system.heapUsedBytes)"
        />
        <StatTile
          :label="t('admin.system.database')"
          :value="bytes(data.database.bytes)"
        />
        <StatTile
          :label="t('admin.system.jobs')"
          :value="data.system.jobsEnabled ? t('admin.system.jobsOn') : t('admin.system.jobsOff')"
        />
      </dl>
      <p class="mt-2 text-xs text-(--ui-text-muted)">
        {{ t('admin.system.node', { version: data.system.node }) }}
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
          :value="count(data.counts.users.total)"
        />
        <StatTile
          :label="t('admin.usage.newUsers')"
          :value="count(data.counts.users.new7d)"
        />
        <StatTile
          :label="t('admin.usage.activeUsers')"
          :value="count(data.counts.users.active30d)"
        />
        <StatTile
          :label="t('admin.usage.watches')"
          :value="t('admin.usage.ofTotal', { part: count(data.counts.watches.enabled), total: count(data.counts.watches.total) })"
        />
        <StatTile
          :label="t('admin.usage.channels')"
          :value="count(data.counts.channels.total)"
        />
        <StatTile
          :label="t('admin.usage.failingChannels')"
          :value="t('admin.usage.failingValue', { failing: count(data.counts.channels.failing), disabled: count(data.counts.channels.disabled) })"
        />
        <StatTile
          :label="t('admin.usage.alerts24h')"
          :value="count(data.counts.alerts.last24h)"
        />
        <StatTile
          :label="t('admin.usage.alerts30d')"
          :value="count(data.counts.alerts.last30d)"
        />
        <StatTile
          :label="t('admin.usage.sent24h')"
          :value="count(data.counts.deliveries.sent24h)"
        />
        <StatTile
          :label="t('admin.usage.failed24h')"
          :value="count(data.counts.deliveries.failed24h)"
        />
        <StatTile
          :label="t('admin.usage.pending')"
          :value="count(data.counts.deliveries.pending)"
        />
      </dl>
    </section>

    <section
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
            v-for="s in data.sources"
            :key="s.name"
          >
            <th
              scope="row"
              class="font-medium"
            >
              {{ sourceLabel(s.name) }}
            </th>
            <td :title="dateTime(s.lastSuccessAt)">
              {{ s.lastSuccessAt ? relative(s.lastSuccessAt, now) : t('admin.never') }}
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
  </div>
</template>
