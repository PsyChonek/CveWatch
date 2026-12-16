<script setup lang="ts">
defineProps<{ text: string, icon?: string }>()
</script>

<template>
  <div class="flex flex-col items-center gap-3 rounded-(--ui-radius) border border-dashed border-(--ui-border-accented) px-4 py-10 text-center text-(--ui-text-muted)">
    <UIcon
      :name="icon ?? 'i-lucide-inbox'"
      class="size-6"
      aria-hidden="true"
    />
    <p>{{ text }}</p>
    <slot />
  </div>
</template>
