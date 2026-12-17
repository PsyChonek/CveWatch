<script setup lang="ts">
import { adminTasks } from '~~/shared/admin'

const { t } = useI18n()
const { count, dateTime, relative, elapsed } = useFormat()
const toast = useToast()
useSeoMeta({ title: () => t('admin.nav.tasks'), robots: 'noindex' })

const page = ref(1)
const task = ref<'all' | typeof adminTasks[number]>('all')
const { dir, toggle } = useTableSort('when', 'desc')
watch([task, dir], () => {
  page.value = 1
})

const [{ data: jobs, refresh: refreshJobs }, { data: errors, refresh: refreshErrors, status: errorsStatus }] = await Promise.all([
  useFetch('/api/admin/jobs', { key: 'admin-jobs' }),
  useFetch('/api/admin/jobs/errors', { key: 'admin-job-errors', query: { page, task, dir } }),
])

const now = useState('admin-now', () => Date.now())

const taskOptions = computed(() => [
  { value: 'all', label: t('admin.tasks.allTasks') },
  ...adminTasks.map(name => ({ value: name, label: name })),
])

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
    await Promise.all([refreshJobs(), refreshErrors()])
    now.value = Date.now()
  }
}
</script>

<template>
  <div>
    <section
      v-if="jobs"
      aria-labelledby="admin-tasks"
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
              <span class="sr-only">{{ t('admin.table.actions') }}</span>
            </th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="item in jobs.tasks"
            :key="item.name"
          >
            <th
              scope="row"
              class="font-mono text-xs font-medium"
            >
              {{ item.name }}
            </th>
            <td>
              <span class="inline-flex items-center gap-2">
                <StatusTag
                  v-if="item.lastRunAt"
                  :state="item.lastFailed ? 'critical' : 'ok'"
                  :label="item.lastFailed ? t('admin.tasks.failed') : t('admin.tasks.ok')"
                />
                <span :title="dateTime(item.lastRunAt)">{{ item.lastRunAt ? relative(item.lastRunAt, now) : t('admin.never') }}</span>
              </span>
            </td>
            <td :title="dateTime(item.lastOkAt)">
              {{ item.lastOkAt ? relative(item.lastOkAt, now) : t('admin.never') }}
            </td>
            <td class="text-right">
              {{ count(item.runs24h) }}
            </td>
            <td
              class="text-right"
              :class="item.failed24h ? 'font-semibold text-red-700 dark:text-red-400' : ''"
            >
              {{ count(item.failed24h) }}
            </td>
            <td class="text-right">
              {{ elapsed(item.avgMs) }}
            </td>
            <td class="text-right">
              <UButton
                size="xs"
                color="neutral"
                variant="outline"
                icon="i-lucide-play"
                :loading="running === item.name"
                :disabled="running !== null && running !== item.name"
                :aria-label="t('admin.tasks.runNowLabel', { task: item.name })"
                @click="runNow(item.name)"
              >
                {{ t('admin.tasks.runNow') }}
              </UButton>
            </td>
          </tr>
        </tbody>
      </DataTable>
    </section>

    <section
      aria-labelledby="admin-errors"
      class="mt-10"
    >
      <SectionHeader
        id="admin-errors"
        :title="t('admin.tasks.errorLog')"
      />
      <div class="mb-4 grid items-start gap-3 sm:grid-cols-2 lg:max-w-2xl">
        <UFormField
          :label="t('admin.tasks.filterTask')"
          name="error-task"
        >
          <USelect
            v-model="task"
            :items="taskOptions"
            class="w-full"
          />
        </UFormField>
      </div>
      <BusyRegion
        v-if="errors"
        :busy="errorsStatus === 'pending'"
      >
        <EmptyState
          v-if="!errors.items.length"
          :text="t('admin.tasks.noErrors')"
          icon="i-lucide-circle-check"
        />
        <DataTable
          v-else
          :caption="t('admin.tasks.errorLog')"
        >
          <thead>
            <tr>
              <SortHeader
                :label="t('admin.tasks.when')"
                column="when"
                sort="when"
                :dir="dir"
                @sort="toggle"
              />
              <th scope="col">
                {{ t('admin.tasks.task') }}
              </th>
              <th
                scope="col"
                class="text-right"
              >
                {{ t('admin.tasks.duration') }}
              </th>
              <th scope="col">
                {{ t('admin.tasks.error') }}
              </th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="e in errors.items"
              :key="e.id"
            >
              <td class="whitespace-nowrap">
                {{ dateTime(e.startedAt) }}
              </td>
              <td class="font-mono text-xs whitespace-nowrap">
                {{ e.job }}
              </td>
              <td class="text-right whitespace-nowrap">
                {{ elapsed(e.durationMs) }}
              </td>
              <td>
                <pre class="max-h-40 max-w-3xl overflow-auto text-xs break-all whitespace-pre-wrap">{{ e.error }}</pre>
              </td>
            </tr>
          </tbody>
        </DataTable>
        <TablePager
          v-model:page="page"
          :total="errors.total"
          :page-size="errors.pageSize"
        />
      </BusyRegion>
    </section>
  </div>
</template>
