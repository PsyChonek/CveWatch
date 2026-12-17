<script setup lang="ts">
const { t } = useI18n()
const { count } = useFormat()
useSeoMeta({ title: () => t('status.metaTitle'), description: () => t('status.metaDescription') })

// Lazy: server-rendered in full, while a client navigation shows the page at once.
const [{ data, refresh, status }, { data: facts }] = await Promise.all([
  useFetch('/api/status', { key: 'status', lazy: true }),
  useFetch('/api/status/facts', { key: 'status-facts', lazy: true }),
])
const loading = computed(() => !data.value && status.value === 'pending')

// Ages are measured against a clock fixed at render time, so server and client agree.
const now = useState('status-now', () => Date.now())
let timer: ReturnType<typeof setInterval> | undefined
onMounted(() => {
  timer = setInterval(async () => {
    await refresh()
    now.value = Date.now()
  }, 60000)
})
onBeforeUnmount(() => clearInterval(timer))

type State = 'ok' | 'warning' | 'critical'

const sources = computed(() => (data.value?.sources ?? []).map((s) => {
  const ageMinutes = s.lastSuccessAt ? (now.value - new Date(s.lastSuccessAt).getTime()) / 60000 : null
  const state: State = s.failing ? 'critical' : s.stale ? 'warning' : 'ok'
  const ratio = ageMinutes === null ? 1 : Math.min(1, ageMinutes / s.staleAfterMinutes)
  const stateLabel = state === 'critical' ? t('status.failing') : state === 'warning' ? t('status.stale') : t('status.ok')
  return { ...s, ageMinutes, state, ratio, stateLabel }
}))

const behind = computed(() => sources.value.filter(s => s.state !== 'ok'))
const overall = computed<State>(() => behind.value.some(s => s.state === 'critical') ? 'critical' : behind.value.length ? 'warning' : 'ok')

// A few counts from each source's own data, labelled per source.
function factsFor(name: string) {
  const perSource = facts.value as Record<string, Record<string, number>> | undefined
  return Object.entries(perSource?.[name] ?? {}).map(([key, value]) => ({ key, label: t(`status.facts.${name}.${key}`), value: count(value) }))
}

const hourLegend = computed(() => [
  { key: 'ok', label: t('status.legendOk'), cls: 'bg-green-600 dark:bg-green-500' },
  { key: 'partial', label: t('status.legendPartial'), cls: 'bg-amber-500' },
  { key: 'failed', label: t('status.legendFailed'), cls: 'bg-red-600 dark:bg-red-500' },
  { key: 'none', label: t('status.legendNone'), cls: 'bg-(--ui-bg-accented)' },
])
</script>

<template>
  <div>
    <PageHeader
      :title="t('status.title')"
      :lead="t('status.lead')"
    >
      <template #badge>
        <StatusTag
          v-if="data"
          :state="overall"
          :label="overall === 'ok' ? t('status.ok') : overall === 'critical' ? t('status.failing') : t('status.degraded')"
        />
      </template>
    </PageHeader>

    <template v-if="data">
      <ContentPanel
        role="status"
        :tone="overall === 'ok' ? 'ok' : overall === 'critical' ? 'danger' : 'warning'"
        class="flex items-start gap-3"
      >
        <UIcon
          :name="overall === 'ok' ? 'i-lucide-circle-check' : 'i-lucide-triangle-alert'"
          class="mt-0.5 size-5 shrink-0"
          aria-hidden="true"
        />
        <p class="font-medium text-(--ui-text-highlighted)">
          {{ overall === 'ok'
            ? t('status.allGood')
            : t('status.problem', { sources: behind.map(s => t(`status.sources.${s.name}`)).join(', ') }, behind.length) }}
        </p>
      </ContentPanel>

      <dl class="mt-6 grid grid-cols-2 gap-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4 sm:grid-cols-4">
        <StatTile
          :label="t('status.kpiTotal')"
          :value="count(data.counts?.total)"
        />
        <StatTile
          :label="t('status.kpiDay')"
          :value="count(data.counts?.last24h)"
        />
        <StatTile
          :label="t('status.kpiMonth')"
          :value="count(data.counts?.published30)"
        />
        <StatTile
          :label="t('status.kpiKev')"
          :value="count(data.counts?.kev)"
        />
      </dl>

      <section
        aria-labelledby="sources-title"
        class="mt-10"
      >
        <SectionHeader
          id="sources-title"
          :title="t('status.sourcesTitle')"
        />
        <ul
          class="mb-3 flex flex-wrap gap-x-4 gap-y-1 text-xs text-(--ui-text-muted)"
          :aria-label="t('chart.legend')"
        >
          <li
            v-for="l in hourLegend"
            :key="l.key"
            class="flex items-center gap-1.5"
          >
            <span
              class="size-3 rounded-[2px]"
              :class="l.cls"
              aria-hidden="true"
            />
            {{ l.label }}
          </li>
        </ul>
        <div class="grid gap-4 lg:grid-cols-2">
          <SourceCard
            v-for="s in sources"
            :key="s.name"
            :source="s"
            :facts="factsFor(s.name)"
          />
        </div>
      </section>

      <DataCoverage class="mt-10" />
    </template>

    <template v-else-if="loading">
      <div
        class="flex h-14 items-center rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4"
        aria-hidden="true"
      >
        <span class="skeleton h-4 w-72 max-w-full" />
      </div>
      <dl class="mt-6 grid grid-cols-2 gap-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4 sm:grid-cols-4">
        <StatTile :label="t('status.kpiTotal')" />
        <StatTile :label="t('status.kpiDay')" />
        <StatTile :label="t('status.kpiMonth')" />
        <StatTile :label="t('status.kpiKev')" />
      </dl>
      <section class="mt-10">
        <SectionHeader :title="t('status.sourcesTitle')" />
        <div class="grid gap-4 lg:grid-cols-2">
          <SkeletonPanel
            v-for="n in 4"
            :key="n"
            :height="96"
          />
        </div>
      </section>
    </template>
    <p
      v-else-if="status === 'error'"
      role="alert"
      class="text-sm text-(--ui-error)"
    >
      {{ t('common.error') }}
    </p>

    <p class="mt-10 text-sm text-(--ui-text-muted)">
      <NuxtLinkLocale
        to="/stats"
        class="link"
      >
        {{ t('status.statsLink') }}
      </NuxtLinkLocale>
    </p>
  </div>
</template>
