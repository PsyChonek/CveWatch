<script setup lang="ts">
defineProps<{ addedAt: string | null }>()
const { t } = useI18n()
const { date } = useFormat()
</script>

<template>
  <span
    v-if="addedAt"
    class="sev-critical inline-flex items-center rounded-sm px-1.5 py-0.5 font-mono text-xs whitespace-nowrap text-white"
    style="background: var(--sev)"
    :title="t('kev.addedOn', { date: date(addedAt) })"
  >
    {{ t('kev.short') }}
  </span>
</template>
