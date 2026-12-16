<script setup lang="ts">
import { pageRange } from '~~/shared/paging'

// "26-50 of 312" and numbered pages under a server-paged table.
const props = defineProps<{ total: number, pageSize: number }>()
const page = defineModel<number>('page', { required: true })
const { t } = useI18n()
const { count } = useFormat()

const range = computed(() => pageRange(page.value, props.pageSize, props.total, Number.MAX_SAFE_INTEGER))
</script>

<template>
  <div
    v-if="total"
    class="mt-3 flex flex-wrap items-center justify-between gap-3"
  >
    <p
      class="text-sm text-(--ui-text-muted)"
      aria-live="polite"
    >
      {{ t('admin.table.range', { from: count(range.from), to: count(range.to), total: count(total) }) }}
    </p>
    <UPagination
      v-if="range.pages > 1"
      v-model:page="page"
      :total="total"
      :items-per-page="pageSize"
      size="sm"
    />
  </div>
</template>
