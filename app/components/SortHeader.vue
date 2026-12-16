<script setup lang="ts">
// Column header that sorts its table. The button carries the label so keyboard and
// screen reader users can sort; aria-sort on the <th> announces the current order.
const props = defineProps<{
  label: string
  column: string
  sort: string
  dir: 'asc' | 'desc'
  align?: 'left' | 'right'
}>()
const emit = defineEmits<{ sort: [column: string] }>()
const { t } = useI18n()

const active = computed(() => props.sort === props.column)
const ariaSort = computed(() => active.value ? (props.dir === 'asc' ? 'ascending' : 'descending') : 'none')
const icon = computed(() => !active.value ? 'i-lucide-chevrons-up-down' : props.dir === 'asc' ? 'i-lucide-chevron-up' : 'i-lucide-chevron-down')
</script>

<template>
  <th
    scope="col"
    :aria-sort="ariaSort"
    :class="align === 'right' ? 'text-right' : ''"
  >
    <button
      type="button"
      class="inline-flex items-center gap-1 rounded-sm hover:text-(--ui-text-highlighted) focus-visible:outline-2 focus-visible:outline-(--ui-primary)"
      :class="[align === 'right' ? 'flex-row-reverse' : '', active ? 'text-(--ui-text-highlighted)' : '']"
      :title="t('admin.table.sortBy', { column: label })"
      @click="emit('sort', column)"
    >
      {{ label }}
      <UIcon
        :name="icon"
        class="size-3.5 shrink-0"
        aria-hidden="true"
      />
    </button>
  </th>
</template>
