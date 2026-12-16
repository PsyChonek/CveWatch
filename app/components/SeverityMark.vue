<script setup lang="ts">
// A severity "sign": the CVSS score on a solid tile in the sign color, then the label.
// `compact` drops the visible label (kept for screen readers and as a tooltip).
const props = defineProps<{ score: number | null, severity: string | null, compact?: boolean }>()
const { t } = useI18n()
const { score: fmt } = useFormat()

const levels = ['critical', 'high', 'medium', 'low']
const level = computed(() => {
  const l = (props.severity ?? '').toLowerCase()
  return levels.includes(l) ? l : 'none'
})
const label = computed(() => props.score === null ? t('severity.unscored') : t(`severity.${level.value}`))
const scoreText = computed(() => props.score === null ? '-' : fmt(props.score))
</script>

<template>
  <span
    :class="`sev-${level}`"
    class="inline-flex items-center gap-2 whitespace-nowrap"
    :title="compact ? label : undefined"
  >
    <span
      class="inline-flex h-6 min-w-11 items-center justify-center rounded-(--ui-radius) px-1.5 font-mono text-[0.8125rem] font-semibold"
      style="background: var(--sev); color: var(--sev-ink)"
      :aria-hidden="compact ? undefined : 'true'"
    >
      {{ scoreText }}<span
        v-if="compact"
        class="sr-only"
      > {{ label }}</span>
    </span>
    <span
      v-if="!compact"
      class="text-sm font-medium"
      style="color: var(--sev-text)"
    >
      <span class="sr-only">{{ scoreText }} </span>{{ label }}
    </span>
  </span>
</template>
