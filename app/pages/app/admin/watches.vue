<script setup lang="ts">
import type { WatchSort, WatchState } from '~~/shared/admin'
import type { WatchFilters, WatchRule } from '~~/shared/types'

const { t } = useI18n()
const { count, date, dateTime, relative } = useFormat()
const localePath = useLocalePath()
useSeoMeta({ title: () => t('admin.nav.watches'), robots: 'noindex' })

const page = ref(1)
const status = ref<WatchState>('all')
const search = ref('')
const q = ref('')
const { sort, dir, toggle } = useTableSort<WatchSort>('created', 'desc', ['name', 'owner'])

let searchTimer: ReturnType<typeof setTimeout> | undefined
watch(search, (value) => {
  clearTimeout(searchTimer)
  searchTimer = setTimeout(() => {
    q.value = value.trim()
  }, 300)
})
onBeforeUnmount(() => clearTimeout(searchTimer))
watch([q, status, sort, dir], () => {
  page.value = 1
})

// Lazy, so the page opens at once with a skeleton; paging, sorting and filtering keep
// the current rows on screen, dimmed, until the next page arrives.
const { data, status: fetchStatus } = await useFetch('/api/admin/watches', {
  key: 'admin-watches',
  query: { page, sort, dir, status, q },
  lazy: true,
})
const firstLoad = computed(() => !data.value && fetchStatus.value === 'pending')
const reloading = computed(() => Boolean(data.value) && fetchStatus.value === 'pending')

const now = useState('admin-now', () => Date.now())

const statusOptions = computed(() => (['all', 'enabled', 'paused'] as WatchState[]).map(value => ({ value, label: t(`admin.watches.status.${value}`) })))

// The stored value as it is, so an admin debugging a match sees exactly what the matcher sees.
function fullValue(w: { rules: WatchRule[], filters: WatchFilters, mode: string, digestHour: number, digestDay: number, digestTimeZone: string }) {
  return JSON.stringify({ rules: w.rules, filters: w.filters, mode: w.mode, digestHour: w.digestHour, digestDay: w.digestDay, digestTimeZone: w.digestTimeZone }, null, 2)
}
</script>

<template>
  <section aria-labelledby="admin-watches">
    <h2
      id="admin-watches"
      class="sr-only"
    >
      {{ t('admin.nav.watches') }}
    </h2>
    <div class="mb-4 grid items-start gap-3 sm:grid-cols-2 lg:max-w-2xl">
      <UFormField
        :label="t('admin.watches.search')"
        name="watch-search"
      >
        <UInput
          v-model="search"
          icon="i-lucide-search"
          class="w-full"
          autocomplete="off"
        />
      </UFormField>
      <UFormField
        :label="t('admin.users.statusLabel')"
        name="watch-status"
      >
        <USelect
          v-model="status"
          :items="statusOptions"
          class="w-full"
        />
      </UFormField>
    </div>

    <SkeletonTable
      v-if="firstLoad"
      :rows="10"
      :trail="4"
      :two-line="false"
    />
    <BusyRegion
      v-else-if="data"
      :busy="reloading"
    >
      <EmptyState
        v-if="!data.items.length"
        :text="t('admin.watches.empty')"
      />
      <DataTable
        v-else
        :caption="t('admin.nav.watches')"
      >
        <thead>
          <tr>
            <SortHeader
              :label="t('admin.user.watch')"
              column="name"
              :sort="sort"
              :dir="dir"
              @sort="toggle"
            />
            <SortHeader
              :label="t('admin.owner')"
              column="owner"
              :sort="sort"
              :dir="dir"
              @sort="toggle"
            />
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
            <SortHeader
              :label="t('admin.users.alerts30d')"
              column="alerts"
              :sort="sort"
              :dir="dir"
              align="right"
              @sort="toggle"
            />
            <th scope="col">
              {{ t('admin.user.lastAlert') }}
            </th>
            <SortHeader
              :label="t('admin.users.created')"
              column="created"
              :sort="sort"
              :dir="dir"
              @sort="toggle"
            />
            <th scope="col">
              {{ t('admin.watches.fullValue') }}
            </th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="w in data.items"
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
            <td>
              <span class="flex flex-wrap items-center gap-2">
                <NuxtLink
                  :to="localePath(`/app/admin/users/${w.ownerId}`)"
                  class="link"
                >{{ w.ownerName }}</NuxtLink>
                <UBadge
                  v-if="w.ownerSuspendedAt"
                  color="warning"
                  variant="subtle"
                  size="sm"
                >{{ t('admin.users.suspendedBadge') }}</UBadge>
              </span>
            </td>
            <td>{{ t(`admin.user.modes.${w.mode}`) }}</td>
            <td class="text-right">
              {{ count(w.rules.length) }}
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
            <td :title="dateTime(w.createdAt)">
              {{ date(w.createdAt) }}
            </td>
            <td>
              <CoveredValue
                :label="t('admin.watches.fullValueOf', { name: w.name })"
                :value="fullValue(w)"
              />
            </td>
          </tr>
        </tbody>
      </DataTable>
      <TablePager
        v-model:page="page"
        :total="data.total"
        :page-size="data.pageSize"
      />
    </BusyRegion>
  </section>
</template>
