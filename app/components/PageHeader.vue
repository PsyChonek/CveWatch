<script setup lang="ts">
// Page title row: h1, an optional one-line lead, and actions on the right.
defineProps<{ title: string, lead?: string }>()
</script>

<template>
  <header class="mb-6 flex flex-wrap items-end justify-between gap-x-6 gap-y-3">
    <div class="min-w-0">
      <div class="flex flex-wrap items-center gap-3">
        <h1 class="text-2xl font-semibold tracking-tight text-(--ui-text-highlighted) sm:text-3xl">
          {{ title }}
        </h1>
        <slot name="badge" />
      </div>
      <p
        v-if="lead"
        class="mt-1 text-(--ui-text-muted)"
      >
        {{ lead }}
      </p>
    </div>
    <div
      v-if="$slots.actions"
      class="flex flex-wrap items-center gap-2"
    >
      <slot name="actions" />
    </div>
  </header>
</template>
