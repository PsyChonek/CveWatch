<script setup lang="ts">
import type { UserSort, UserStatus } from '~~/shared/admin'

const { t } = useI18n()
const { count, dateTime, relative, date } = useFormat()
const localePath = useLocalePath()
useSeoMeta({ title: () => t('admin.nav.users'), robots: 'noindex' })

const page = ref(1)
const status = ref<UserStatus>('all')
const search = ref('')
const q = ref('')
const { sort, dir, toggle } = useTableSort<UserSort>('login', 'desc', ['name'])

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
const { data, refresh, status: fetchStatus } = await useFetch('/api/admin/users', {
  key: 'admin-users',
  query: { page, sort, dir, status, q },
  lazy: true,
})
const firstLoad = computed(() => !data.value && fetchStatus.value === 'pending')
const reloading = computed(() => Boolean(data.value) && fetchStatus.value === 'pending')

const now = useState('admin-now', () => Date.now())

const statusOptions = computed(() => (['all', 'active', 'suspended'] as UserStatus[]).map(value => ({ value, label: t(`admin.users.status.${value}`) })))

const columns = computed(() => [
  { column: 'name', label: t('admin.users.name') },
  { column: 'login', label: t('admin.users.lastLogin') },
  { column: 'created', label: t('admin.users.created') },
  { column: 'watches', label: t('admin.users.watches'), align: 'right' as const },
  { column: 'channels', label: t('admin.users.channels'), align: 'right' as const },
  { column: 'alerts', label: t('admin.users.alerts30d'), align: 'right' as const },
  { column: 'failed', label: t('admin.users.failed30d'), align: 'right' as const },
  { column: 'api', label: t('admin.users.api7d'), align: 'right' as const },
])
</script>

<template>
  <section aria-labelledby="admin-users">
    <h2
      id="admin-users"
      class="sr-only"
    >
      {{ t('admin.nav.users') }}
    </h2>
    <div class="mb-4 grid items-start gap-3 sm:grid-cols-2 lg:max-w-2xl">
      <UFormField
        :label="t('admin.users.search')"
        name="user-search"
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
        name="user-status"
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
        :text="t('admin.users.empty')"
      />
      <DataTable
        v-else
        :caption="t('admin.nav.users')"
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
            <th scope="col">
              <span class="sr-only">{{ t('admin.table.actions') }}</span>
            </th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="u in data.items"
            :key="u.id"
          >
            <th
              scope="row"
              class="font-medium"
            >
              <span class="flex flex-wrap items-center gap-2">
                <NuxtLink
                  :to="localePath(`/app/admin/users/${u.id}`)"
                  class="link"
                >{{ u.name }}</NuxtLink>
                <UBadge
                  v-if="u.suspendedAt"
                  color="warning"
                  variant="subtle"
                  size="sm"
                >{{ t('admin.users.suspendedBadge') }}</UBadge>
                <UBadge
                  v-if="u.admin"
                  color="neutral"
                  variant="subtle"
                  size="sm"
                >{{ t('admin.users.adminBadge') }}</UBadge>
                <UBadge
                  v-if="u.plan === 'supporter'"
                  color="primary"
                  variant="subtle"
                  size="sm"
                >{{ t('admin.plans.supporter') }}</UBadge>
              </span>
              <span class="block text-xs font-normal text-(--ui-text-muted)">{{ u.provider }}</span>
            </th>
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
                class="block text-xs text-(--ui-text-muted)"
              >{{ t('admin.users.apiErrors', { count: count(u.apiErrors7d) }) }}</span>
            </td>
            <td class="text-right">
              <AdminUserActions
                :user="u"
                @changed="refresh"
                @deleted="refresh"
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
