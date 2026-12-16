<script setup lang="ts">
// Frame and horizontal scroll for a `.data-table`. Put <thead>/<tbody> in the slot.
defineProps<{ caption: string }>()
</script>

<template>
  <div class="overflow-x-auto rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated)">
    <table class="data-table">
      <caption class="sr-only">
        {{ caption }}
      </caption>
      <slot />
    </table>
  </div>
</template>
