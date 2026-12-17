<script setup lang="ts">
import type { ChannelSort, ChannelState, RevealedChannel } from '~~/shared/admin'
import { channelTypes } from '~~/shared/types'
import type { ChannelType } from '~~/shared/types'

const { t } = useI18n()
const { count, date, dateTime, relative } = useFormat()
const localePath = useLocalePath()
useSeoMeta({ title: () => t('admin.nav.channels'), robots: 'noindex' })

const page = ref(1)
const status = ref<ChannelState>('all')
const type = ref<'all' | ChannelType>('all')
const search = ref('')
const q = ref('')
const { sort, dir, toggle } = useTableSort<ChannelSort>('created', 'desc', ['name', 'owner'])

let searchTimer: ReturnType<typeof setTimeout> | undefined
watch(search, (value) => {
  clearTimeout(searchTimer)
  searchTimer = setTimeout(() => {
    q.value = value.trim()
  }, 300)
})
onBeforeUnmount(() => clearTimeout(searchTimer))
watch([q, status, type, sort, dir], () => {
  page.value = 1
})

// Lazy, so the page opens at once with a skeleton; paging, sorting and filtering keep
// the current rows on screen, dimmed, until the next page arrives.
const { data, status: fetchStatus } = await useFetch('/api/admin/channels', {
  key: 'admin-channels',
  query: { page, sort, dir, status, type, q },
  lazy: true,
})
const firstLoad = computed(() => !data.value && fetchStatus.value === 'pending')
const reloading = computed(() => Boolean(data.value) && fetchStatus.value === 'pending')

const now = useState('admin-now', () => Date.now())

const statusOptions = computed(() => (['all', 'ok', 'failing', 'disabled'] as ChannelState[]).map(value => ({ value, label: t(`admin.channels.status.${value}`) })))
const typeOptions = computed(() => [
  { value: 'all', label: t('admin.channels.allTypes') },
  ...channelTypes.map(value => ({ value, label: t(`channel.types.${value}`) })),
])

function channelState(c: { disabledAt: string | null, consecutiveFailures: number }) {
  if (c.disabledAt) return { state: 'critical' as const, label: t('admin.user.channelDisabled') }
  if (c.consecutiveFailures > 0) return { state: 'warning' as const, label: t('admin.user.channelFailing', { count: c.consecutiveFailures }) }
  return { state: 'ok' as const, label: t('admin.user.channelOk') }
}

async function reveal(id: string): Promise<string> {
  const value = await $fetch<RevealedChannel>(`/api/admin/channels/${id}/reveal`, { method: 'POST' })
  const lines = []
  if (value.url) lines.push(`${t('admin.channels.url')}: ${value.url}`)
  if (value.chatId) lines.push(`${t('admin.channels.chatId')}: ${value.chatId}`)
  if (value.url && !value.chatId) {
    lines.push(`${t('admin.channels.signingSecret')}: ${value.signingSecret ? t('admin.channels.set') : t('admin.channels.notSet')}`)
  }
  return lines.join('\n')
}
</script>

<template>
  <section aria-labelledby="admin-channels">
    <h2
      id="admin-channels"
      class="sr-only"
    >
      {{ t('admin.nav.channels') }}
    </h2>
    <div class="mb-4 grid items-start gap-3 sm:grid-cols-3 lg:max-w-3xl">
      <UFormField
        :label="t('admin.channels.search')"
        name="channel-search"
      >
        <UInput
          v-model="search"
          icon="i-lucide-search"
          class="w-full"
          autocomplete="off"
        />
      </UFormField>
      <UFormField
        :label="t('admin.channels.typeLabel')"
        name="channel-type"
      >
        <USelect
          v-model="type"
          :items="typeOptions"
          class="w-full"
        />
      </UFormField>
      <UFormField
        :label="t('admin.user.state')"
        name="channel-status"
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
        :text="t('admin.channels.empty')"
      />
      <DataTable
        v-else
        :caption="t('admin.nav.channels')"
      >
        <thead>
          <tr>
            <SortHeader
              :label="t('admin.user.channel')"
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
              {{ t('admin.user.state') }}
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
              {{ t('admin.user.sent30d') }}
            </th>
            <SortHeader
              :label="t('admin.users.failed30d')"
              column="failed"
              :sort="sort"
              :dir="dir"
              align="right"
              @sort="toggle"
            />
            <th scope="col">
              {{ t('admin.user.lastError') }}
            </th>
            <SortHeader
              :label="t('admin.users.created')"
              column="created"
              :sort="sort"
              :dir="dir"
              @sort="toggle"
            />
            <th scope="col">
              {{ t('admin.channels.destination') }}
            </th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="c in data.items"
            :key="c.id"
          >
            <th
              scope="row"
              class="font-medium"
            >
              {{ c.name }}
              <span class="block text-xs font-normal text-(--ui-text-muted)">{{ t(`channel.types.${c.type}`) }} · {{ c.hint }}</span>
            </th>
            <td>
              <span class="flex flex-wrap items-center gap-2">
                <NuxtLink
                  :to="localePath(`/app/admin/users/${c.ownerId}`)"
                  class="link"
                >{{ c.ownerName }}</NuxtLink>
                <UBadge
                  v-if="c.ownerSuspendedAt"
                  color="warning"
                  variant="subtle"
                  size="sm"
                >{{ t('admin.users.suspendedBadge') }}</UBadge>
              </span>
            </td>
            <td>
              <StatusTag
                :state="channelState(c).state"
                :label="channelState(c).label"
              />
              <span
                class="mt-1 block text-xs text-(--ui-text-muted)"
                :title="dateTime(c.lastSuccessAt)"
              >{{ t('admin.channels.lastSuccess', { when: c.lastSuccessAt ? relative(c.lastSuccessAt, now) : t('admin.never') }) }}</span>
            </td>
            <td class="text-right">
              {{ count(c.watches) }}
            </td>
            <td class="text-right">
              {{ count(c.sent30d) }}
            </td>
            <td
              class="text-right"
              :class="c.failed30d ? 'font-semibold text-red-700 dark:text-red-400' : ''"
            >
              {{ count(c.failed30d) }}
            </td>
            <td>
              <template v-if="c.lastError">
                <span class="text-xs text-(--ui-text-muted)">{{ dateTime(c.lastErrorAt) }}</span>
                <pre class="max-h-24 max-w-xs overflow-auto text-xs break-all whitespace-pre-wrap">{{ c.lastError }}</pre>
              </template>
              <span
                v-else
                class="text-(--ui-text-muted)"
              >-</span>
            </td>
            <td :title="dateTime(c.createdAt)">
              {{ date(c.createdAt) }}
            </td>
            <td>
              <CoveredValue
                :label="t('admin.channels.destinationOf', { name: c.name })"
                :load="() => reveal(c.id)"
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
