<script setup lang="ts">
// No value yet (first load) shows a placeholder bar of the same height as the number.
defineProps<{ label: string, value?: string }>()
</script>

<template>
  <div class="min-w-0">
    <dt class="text-sm text-(--ui-text-muted)">
      {{ label }}
    </dt>
    <dd
      v-if="value === undefined"
      class="mt-0.5 flex h-8 items-center"
    >
      <span
        class="skeleton h-6 w-20"
        aria-hidden="true"
      />
    </dd>
    <dd
      v-else
      class="mt-0.5 text-2xl font-semibold text-(--ui-text-highlighted)"
    >
      {{ value }}
    </dd>
  </div>
</template>
