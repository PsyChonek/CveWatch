<script setup lang="ts">
// Hazard tag for CVEs in CISA KEV: black and yellow, the sign for "this is happening".
defineProps<{ addedAt: string | null, ransomware?: boolean | null }>()
const { t } = useI18n()
const { date } = useFormat()
</script>

<template>
  <span
    v-if="addedAt"
    class="inline-flex h-6 items-center gap-1 rounded-(--ui-radius) border px-1.5 text-xs font-semibold whitespace-nowrap"
    style="background: var(--hazard-ink); color: var(--hazard); border-color: var(--hazard)"
    :title="t('kev.addedOn', { date: date(addedAt) })"
  >
    <UIcon
      name="i-lucide-triangle-alert"
      class="size-3.5"
      aria-hidden="true"
    />
    {{ ransomware ? t('kev.ransomware') : t('kev.short') }}
  </span>
</template>
