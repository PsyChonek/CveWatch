<script setup lang="ts">
// Framed box with a tinted fill. `tone` colors the frame and fill, never a side stripe.
withDefaults(defineProps<{ title?: string, tone?: 'neutral' | 'info' | 'ok' | 'warning' | 'danger' | 'hazard' }>(), { tone: 'neutral' })

const tones = {
  neutral: 'border-(--ui-border) bg-(--ui-bg-elevated)',
  info: 'border-signal-300 bg-signal-50 dark:border-signal-800 dark:bg-signal-950/60',
  ok: 'border-green-300 bg-green-50 dark:border-green-900 dark:bg-green-950/40',
  warning: 'border-amber-300 bg-amber-50 dark:border-amber-800 dark:bg-amber-950/40',
  danger: 'border-red-300 bg-red-50 dark:border-red-900 dark:bg-red-950/40',
  hazard: 'border-(--hazard) bg-(--ui-bg-elevated)',
}
</script>

<template>
  <section
    class="rounded-(--ui-radius) border p-4"
    :class="tones[tone]"
  >
    <h2
      v-if="title"
      class="font-semibold text-(--ui-text-highlighted)"
    >
      {{ title }}
    </h2>
    <slot />
  </section>
</template>
