<script setup lang="ts">
// Stand-in for the ruled lists of the signed-in app (watches, channels, tokens,
// alert history) while their first load runs: a name line and a detail line per row.
// `plain` drops the outer rules, for a list that sits inside a panel.
withDefaults(defineProps<{ rows?: number, plain?: boolean }>(), { rows: 3 })
const { t } = useI18n()

const widths = ['w-40', 'w-56', 'w-32', 'w-48']
</script>

<template>
  <div role="status">
    <span class="sr-only">{{ t('common.loading') }}</span>
    <ul
      aria-hidden="true"
      class="divide-y divide-(--ui-border)"
      :class="{ 'border-y border-(--ui-border)': !plain }"
    >
      <li
        v-for="row in rows"
        :key="row"
        class="flex flex-wrap items-center gap-x-6 gap-y-1 py-3"
      >
        <div class="min-w-0 flex-1">
          <div class="flex h-6 items-center">
            <span
              class="skeleton h-4"
              :class="widths[(row - 1) % widths.length]"
            />
          </div>
          <div class="flex h-5 items-center">
            <span class="skeleton h-3 w-2/3 max-w-80" />
          </div>
        </div>
        <span class="skeleton h-3.5 w-44" />
      </li>
    </ul>
  </div>
</template>
