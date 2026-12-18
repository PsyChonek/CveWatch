<script setup lang="ts">
import { hourLabel, timeZoneNames, weekdayName, weekdays } from '~~/shared/schedule'

// Weekday (when `day` is bound), hour and time zone of a digest or a weekly check-in.
// The fields sit in one grid row, so their inputs share one top edge.
const day = defineModel<number>('day')
const hour = defineModel<number>('hour', { required: true })
const timeZone = defineModel<string>('timeZone', { required: true })
const props = defineProps<{ withDay?: boolean, disabled?: boolean, idPrefix: string }>()

const { t, locale } = useI18n()

const dayOptions = computed(() => weekdays.map((d): { label: string, value: number } => ({ label: weekdayName(d, locale.value), value: d })))
const hourOptions = Array.from({ length: 24 }, (_, h) => ({ label: hourLabel(h), value: h }))
// The stored zone stays selectable even when this browser does not list it.
const zoneOptions = computed(() => {
  const names = timeZoneNames()
  return names.includes(timeZone.value) ? names : [timeZone.value, ...names]
})
</script>

<template>
  <div
    class="grid items-start gap-4"
    :class="props.withDay ? 'sm:grid-cols-[minmax(0,1fr)_7rem_minmax(0,1.5fr)]' : 'sm:grid-cols-[7rem_minmax(0,1fr)]'"
  >
    <UFormField
      v-if="props.withDay"
      :label="t('schedule.day')"
      :name="`${idPrefix}-day`"
    >
      <USelect
        v-model="day"
        :items="dayOptions"
        :disabled="disabled"
        class="w-full"
      />
    </UFormField>
    <UFormField
      :label="t('schedule.hour')"
      :name="`${idPrefix}-hour`"
    >
      <USelect
        v-model="hour"
        :items="hourOptions"
        :disabled="disabled"
        class="w-full"
      />
    </UFormField>
    <UFormField
      :label="t('schedule.timeZone')"
      :name="`${idPrefix}-time-zone`"
    >
      <USelectMenu
        v-model="timeZone"
        :items="zoneOptions"
        :search-input="{ placeholder: t('schedule.timeZoneSearch') }"
        :disabled="disabled"
        virtualize
        class="w-full"
      />
    </UFormField>
  </div>
</template>
