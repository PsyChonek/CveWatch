<script setup lang="ts">
// Keeps the current results on screen while they reload (a filter, sort or page
// change) and dims them under a spinner, instead of swapping them for a skeleton.
// Both wait 150 ms, so an answer that comes back quickly never flickers.
defineProps<{ busy: boolean }>()
const { t } = useI18n()
</script>

<template>
  <div
    class="relative"
    :aria-busy="busy"
  >
    <div
      class="transition-opacity duration-200"
      :class="busy ? 'opacity-50 delay-150' : 'opacity-100'"
    >
      <slot />
    </div>
    <div
      v-if="busy"
      class="pointer-events-none absolute inset-0 flex justify-center pt-12"
    >
      <div
        role="status"
        class="busy-spinner sticky top-32 flex h-fit items-center gap-2 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) px-3 py-2 text-sm text-(--ui-text-muted) shadow-sm"
      >
        <UIcon
          name="i-lucide-loader-circle"
          class="size-4 animate-spin text-(--ui-primary) motion-reduce:animate-none"
          aria-hidden="true"
        />
        {{ t('common.loading') }}
      </div>
    </div>
  </div>
</template>

<style scoped>
.busy-spinner {
  animation: busy-in 0.2s ease-out 0.15s both;
}

@keyframes busy-in {
  from {
    opacity: 0;
  }
}
</style>
