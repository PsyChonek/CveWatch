<script setup lang="ts">
// h2 row with an optional "see all" link. Pass `id` so the section can use aria-labelledby.
defineProps<{ title: string, id?: string, to?: string, linkLabel?: string }>()
</script>

<template>
  <div class="mb-3 flex items-baseline justify-between gap-4">
    <h2
      :id="id"
      class="text-lg font-semibold tracking-tight text-(--ui-text-highlighted)"
    >
      {{ title }}
    </h2>
    <NuxtLink
      v-if="to"
      :to="to"
      class="link inline-flex items-center gap-1 text-sm"
    >
      {{ linkLabel }}
      <UIcon
        name="i-lucide-arrow-right"
        class="size-4"
        aria-hidden="true"
      />
    </NuxtLink>
  </div>
</template>
