<script setup lang="ts">
defineProps<{ label: string, value: string }>()
</script>

<template>
  <div class="min-w-0">
    <dt class="text-sm text-(--ui-text-muted)">
      {{ label }}
    </dt>
    <dd class="mt-0.5 text-2xl font-semibold tabular-nums text-(--ui-text-highlighted)">
      {{ value }}
    </dd>
  </div>
</template>
