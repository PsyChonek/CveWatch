<script setup lang="ts">
import type { RunBucket, RunState, RunUnit } from '~~/shared/stats'

// One data source on the status page: freshness against its limit, recent runs as
// hourly or daily cells, run figures and a few counts from the source's own data.
export interface SourceCardData {
  name: string
  state: 'ok' | 'warning' | 'critical'
  stateLabel: string
  ageMinutes: number | null
  ratio: number
  staleAfterMinutes: number
  lastSuccessAt: string | null
  history: { unit: RunUnit, buckets: RunBucket[], runs: number, ok: number, items: number, avgMs: number | null }
}

const props = defineProps<{ source: SourceCardData, facts: { key: string, label: string, value: string }[] }>()
const { t, locale } = useI18n()
const { count, percent, duration, dateTime, elapsed } = useFormat()

const title = computed(() => t(`status.sources.${props.source.name}`))

// The meter fill carries the state; the track is a lighter step of the same hue.
const meterStyles = {
  ok: { fill: 'bg-green-600 dark:bg-green-500', track: 'bg-green-100 dark:bg-green-950' },
  warning: { fill: 'bg-amber-500', track: 'bg-amber-100 dark:bg-amber-950' },
  critical: { fill: 'bg-red-600 dark:bg-red-500', track: 'bg-red-100 dark:bg-red-950' },
}

const cellStyles: Record<RunState, string> = {
  ok: 'bg-green-600 dark:bg-green-500',
  partial: 'bg-amber-500',
  failed: 'bg-red-600 dark:bg-red-500',
  none: 'bg-(--ui-bg-accented)',
}

const unit = computed(() => props.source.history.unit)

const stateCounts = computed(() => {
  const c: Record<RunState, number> = { ok: 0, partial: 0, failed: 0, none: 0 }
  for (const b of props.source.history.buckets) c[b.state]++
  return c
})

const timeFormat = computed(() => new Intl.DateTimeFormat(locale.value, unit.value === 'day'
  ? { day: 'numeric', month: 'short', timeZone: 'UTC' }
  : { hour: '2-digit', minute: '2-digit', timeZone: 'UTC' }))

function cellTitle(b: RunBucket) {
  const time = unit.value === 'day' ? timeFormat.value.format(new Date(b.start)) : `${timeFormat.value.format(new Date(b.start))} UTC`
  return b.runs ? t('status.cellTitle', { time, ok: b.ok, runs: b.runs }) : t('status.cellNone', { time })
}
</script>

<template>
  <article class="flex min-w-0 flex-col gap-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4">
    <header class="flex items-start justify-between gap-3">
      <div class="min-w-0">
        <h3 class="font-semibold text-(--ui-text-highlighted)">
          {{ title }}
        </h3>
        <p class="text-sm text-(--ui-text-muted)">
          {{ t(`status.schedules.${source.name}`) }}
        </p>
      </div>
      <StatusTag
        :state="source.state"
        :label="source.stateLabel"
      />
    </header>

    <div>
      <div
        class="h-2 overflow-hidden rounded-full"
        :class="meterStyles[source.state].track"
        role="meter"
        :aria-label="t('status.meterLabel', { source: title })"
        :aria-valuenow="Math.round(source.ratio * 100)"
        aria-valuemin="0"
        aria-valuemax="100"
        :aria-valuetext="source.ageMinutes === null ? t('status.never') : t('status.ageOfLimit', { age: duration(source.ageMinutes), limit: duration(source.staleAfterMinutes) })"
      >
        <div
          class="h-full rounded-full"
          :class="meterStyles[source.state].fill"
          :style="{ width: `${Math.max(2, source.ratio * 100)}%` }"
        />
      </div>
      <p class="mt-1.5 flex flex-wrap justify-between gap-x-4 text-xs text-(--ui-text-muted)">
        <span :title="source.lastSuccessAt ? dateTime(source.lastSuccessAt) : undefined">
          {{ source.ageMinutes === null ? t('status.never') : t('status.updatedAgo', { age: duration(source.ageMinutes) }) }}
        </span>
        <span>{{ t('status.staleAfter', { limit: duration(source.staleAfterMinutes) }) }}</span>
      </p>
    </div>

    <div>
      <p class="text-sm font-medium text-(--ui-text-highlighted)">
        {{ t(`status.runsTitle.${unit}`) }}
      </p>
      <div
        class="mt-2 flex h-6 gap-[2px]"
        role="img"
        :aria-label="t(`status.stripLabel.${unit}`, { source: title, ...stateCounts })"
      >
        <span
          v-for="b in source.history.buckets"
          :key="b.start"
          class="min-w-0 flex-1 rounded-[2px]"
          :class="cellStyles[b.state]"
          :title="cellTitle(b)"
        />
      </div>
      <p
        class="mt-1 flex justify-between text-xs text-(--ui-text-muted)"
        aria-hidden="true"
      >
        <span>{{ t(`status.stripStart.${unit}`) }}</span>
        <span>{{ t('status.stripEnd') }}</span>
      </p>
      <dl
        v-if="source.history.runs"
        class="mt-3 grid grid-cols-3 gap-3 text-sm"
      >
        <div>
          <dt class="text-(--ui-text-muted)">
            {{ t('status.runs') }}
          </dt>
          <dd class="font-medium text-(--ui-text-highlighted)">
            {{ count(source.history.runs) }}
          </dd>
        </div>
        <div>
          <dt class="text-(--ui-text-muted)">
            {{ t('status.succeeded') }}
          </dt>
          <dd class="font-medium text-(--ui-text-highlighted)">
            {{ percent(source.history.ok / source.history.runs, 1) }}
          </dd>
        </div>
        <div>
          <dt class="text-(--ui-text-muted)">
            {{ t('status.avgRun') }}
          </dt>
          <dd class="font-medium text-(--ui-text-highlighted)">
            {{ elapsed(source.history.avgMs) }}
          </dd>
        </div>
      </dl>
      <p
        v-else
        class="mt-3 text-sm text-(--ui-text-muted)"
      >
        {{ t(`status.noRuns.${unit}`) }}
      </p>
    </div>

    <dl
      v-if="facts.length"
      class="mt-auto grid grid-cols-2 gap-3 border-t border-(--ui-border-muted) pt-3 text-sm"
    >
      <div
        v-for="f in facts"
        :key="f.key"
      >
        <dt class="text-(--ui-text-muted)">
          {{ f.label }}
        </dt>
        <dd class="font-medium text-(--ui-text-highlighted)">
          {{ f.value }}
        </dd>
      </div>
    </dl>
  </article>
</template>
