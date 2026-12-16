<script setup lang="ts">
// State label with an icon, so state never relies on color alone. Status colors are
// reserved for state: green ok, amber warning, red critical.
const props = defineProps<{ state: 'ok' | 'warning' | 'critical', label: string }>()

const styles = {
  ok: { icon: 'i-lucide-circle-check', cls: 'border-green-300 bg-green-50 text-green-800 dark:border-green-800 dark:bg-green-950/50 dark:text-green-300' },
  warning: { icon: 'i-lucide-clock-alert', cls: 'border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/50 dark:text-amber-300' },
  critical: { icon: 'i-lucide-circle-x', cls: 'border-red-300 bg-red-50 text-red-800 dark:border-red-800 dark:bg-red-950/50 dark:text-red-300' },
}
const style = computed(() => styles[props.state])
</script>

<template>
  <span
    class="inline-flex h-6 items-center gap-1 rounded-(--ui-radius) border px-1.5 text-xs font-semibold whitespace-nowrap"
    :class="style.cls"
  >
    <UIcon
      :name="style.icon"
      class="size-3.5"
      aria-hidden="true"
    />
    {{ label }}
  </span>
</template>
