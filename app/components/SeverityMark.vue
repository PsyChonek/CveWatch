<script setup lang="ts">
const props = defineProps<{ score: number | null, severity: string | null }>()
const { t } = useI18n()
const { score: fmt } = useFormat()

const level = computed(() => (props.severity ?? '').toLowerCase())
const cls = computed(() => ['critical', 'high', 'medium', 'low'].includes(level.value) ? `sev-${level.value}` : 'sev-none')
const label = computed(() => props.score === null
  ? t('severity.unscored')
  : `${fmt(props.score)} ${t(`severity.${['critical', 'high', 'medium', 'low'].includes(level.value) ? level.value : 'none'}`)}`)
</script>

<template>
  <span
    :class="cls"
    class="inline-flex items-center gap-1.5 rounded-sm border px-1.5 py-0.5 font-mono text-xs whitespace-nowrap"
    style="border-color: var(--sev); color: var(--sev)"
  >
    <span
      aria-hidden="true"
      class="size-2 rounded-[1px]"
      style="background: var(--sev)"
    />
    {{ label }}
  </span>
</template>
