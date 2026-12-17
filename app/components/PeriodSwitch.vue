<script setup lang="ts">
// Period buttons of the statistics pages. The parent keeps the period in the URL.
import { statsPeriods } from '~~/shared/stats'
import type { StatsPeriod } from '~~/shared/stats'

defineProps<{ modelValue: StatsPeriod }>()
const emit = defineEmits<{ 'update:modelValue': [period: StatsPeriod] }>()
const { t } = useI18n()
const periods = Object.keys(statsPeriods) as StatsPeriod[]
</script>

<template>
  <div
    role="group"
    :aria-label="t('stats.periodLabel')"
    class="flex flex-wrap gap-0.5 self-start rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-0.5 lg:self-auto"
  >
    <button
      v-for="p in periods"
      :key="p"
      type="button"
      :aria-pressed="modelValue === p"
      class="flex h-9 items-center rounded-[calc(var(--ui-radius)-1px)] px-3 text-sm whitespace-nowrap text-(--ui-text-muted) hover:text-(--ui-text) focus-visible:outline-2 focus-visible:outline-(--ui-primary) aria-pressed:bg-(--ui-bg-accented) aria-pressed:font-medium aria-pressed:text-(--ui-text-highlighted)"
      @click="emit('update:modelValue', p)"
    >
      {{ t(`stats.periodShort.${p}`) }}
    </button>
  </div>
</template>
