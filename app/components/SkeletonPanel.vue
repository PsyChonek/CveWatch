<script setup lang="ts">
// Stand-in for a framed chart or list panel: a title line, a subtitle line and a body
// of the given height in pixels, so the page keeps its shape while it loads.
withDefaults(defineProps<{ height?: number }>(), { height: 160 })
const { t } = useI18n()
</script>

<template>
  <div role="status">
    <span class="sr-only">{{ t('common.loading') }}</span>
    <div
      aria-hidden="true"
      class="rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4"
    >
      <span class="skeleton h-4 w-40" />
      <span class="skeleton mt-2 h-3 w-56 max-w-full" />
      <span
        class="skeleton mt-4 w-full"
        :style="{ height: `${height}px` }"
      />
    </div>
  </div>
</template>
