<script setup lang="ts">
// Horizontal bars, one per named row, on one baseline: name, bar, value. The share sits
// in the bar's accessible text and the title, the bar end shows only the count.
export interface BarListItem {
  key: string
  label: string
  value: number
  color: string
}

const props = defineProps<{ items: BarListItem[], title: string, subtitle?: string }>()
const { count, percent } = useFormat()

const max = computed(() => Math.max(1, ...props.items.map(i => i.value)))
const total = computed(() => props.items.reduce((s, i) => s + i.value, 0))
</script>

<template>
  <figure class="min-w-0 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4">
    <figcaption>
      <p class="font-semibold text-(--ui-text-highlighted)">
        {{ title }}
      </p>
      <p
        v-if="subtitle"
        class="text-sm text-(--ui-text-muted)"
      >
        {{ subtitle }}
      </p>
    </figcaption>
    <dl class="mt-4 space-y-3">
      <div
        v-for="item in items"
        :key="item.key"
        class="grid grid-cols-[6.5rem_1fr] items-center gap-3 text-sm"
        :title="`${item.label}: ${count(item.value)} (${percent(total ? item.value / total : 0, 0)})`"
      >
        <dt class="truncate text-(--ui-text-muted)">
          {{ item.label }}
        </dt>
        <dd class="flex min-w-0 items-center gap-2">
          <span
            class="h-4 rounded-r-[4px]"
            :style="{ width: `${(item.value / max) * 85}%`, background: item.color, minWidth: item.value ? '2px' : '0' }"
            aria-hidden="true"
          />
          <span class="font-medium whitespace-nowrap text-(--ui-text-highlighted)">{{ count(item.value) }}</span>
          <span class="sr-only">({{ percent(total ? item.value / total : 0, 0) }})</span>
        </dd>
      </div>
    </dl>
  </figure>
</template>
