<script setup lang="ts">
const { t } = useI18n()
const { dateTime } = useFormat()
useSeoMeta({ title: () => t('status.metaTitle'), description: () => t('status.metaDescription') })

const { data, refresh } = await useFetch('/api/status')
let timer: ReturnType<typeof setInterval> | undefined
onMounted(() => {
  timer = setInterval(refresh, 60000)
})
onBeforeUnmount(() => clearInterval(timer))

const allHealthy = computed(() => data.value?.sources.every(s => !s.stale && !s.failing) ?? false)
</script>

<template>
  <div class="max-w-3xl">
    <h1 class="text-2xl font-semibold tracking-tight">
      {{ t('status.title') }}
    </h1>
    <p class="mt-2 text-(--ui-text-muted)">
      {{ t('status.lead') }}
    </p>
    <template v-if="data">
      <p
        role="status"
        class="mt-6 border p-3 font-medium"
        :class="allHealthy ? 'sev-low' : 'sev-critical'"
        style="border-color: var(--sev)"
      >
        {{ allHealthy ? t('status.allGood') : t('status.problem') }}
      </p>
      <table class="mt-6 w-full text-left text-sm">
        <caption class="sr-only">
          {{ t('status.tableCaption') }}
        </caption>
        <thead class="border-b border-(--ui-border) text-(--ui-text-muted)">
          <tr>
            <th
              scope="col"
              class="py-2 pr-4 font-medium"
            >
              {{ t('status.source') }}
            </th>
            <th
              scope="col"
              class="py-2 pr-4 font-medium"
            >
              {{ t('status.lastSuccess') }}
            </th>
            <th
              scope="col"
              class="py-2 font-medium"
            >
              {{ t('status.state') }}
            </th>
          </tr>
        </thead>
        <tbody class="divide-y divide-(--ui-border)">
          <tr
            v-for="s in data.sources"
            :key="s.name"
          >
            <th
              scope="row"
              class="py-2 pr-4 font-medium"
            >
              {{ t(`status.sources.${s.name}`) }}
            </th>
            <td class="py-2 pr-4">
              {{ s.lastSuccessAt ? dateTime(s.lastSuccessAt) : t('status.never') }}
            </td>
            <td class="py-2">
              <span
                :class="s.stale || s.failing ? 'sev-critical' : 'sev-low'"
                style="color: var(--sev)"
              >
                {{ s.stale ? t('status.stale') : s.failing ? t('status.failing') : t('status.ok') }}
              </span>
            </td>
          </tr>
        </tbody>
      </table>
      <p class="mt-4 text-sm text-(--ui-text-muted)">
        {{ t('status.counts', { total: data.counts?.total ?? 0, day: data.counts?.last24h ?? 0, kev: data.counts?.kev ?? 0 }) }}
      </p>
    </template>
  </div>
</template>
