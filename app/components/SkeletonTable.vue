<script setup lang="ts">
// Stand-in for a `.data-table` while its first page loads, in the same frame and row
// height so nothing jumps when the rows arrive. `lead` narrow columns come before the
// wide one (the first of several is hidden on phones, like the CVE id column), `trail`
// narrow columns after it (hidden on phones).
const props = withDefaults(defineProps<{ rows?: number, lead?: number, trail?: number, twoLine?: boolean }>(), {
  rows: 6,
  lead: 1,
  trail: 2,
  twoLine: true,
})
const { t } = useI18n()

// Varied line lengths read as text instead of a striped block.
const widths = ['w-3/4', 'w-2/3', 'w-5/6', 'w-1/2', 'w-4/5', 'w-3/5']
const width = (row: number) => widths[row % widths.length]
const leadHidden = (col: number) => props.lead > 1 && col === 0
</script>

<template>
  <div role="status">
    <span class="sr-only">{{ t('common.loading') }}</span>
    <div
      aria-hidden="true"
      class="overflow-hidden rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated)"
    >
      <table class="data-table">
        <thead>
          <tr>
            <th
              v-for="col in lead"
              :key="`l${col}`"
              :class="{ 'hidden sm:table-cell': leadHidden(col - 1) }"
            >
              <span class="flex items-center"><span class="skeleton h-3.5 w-12" />&#8203;</span>
            </th>
            <th class="w-full">
              <span class="flex items-center"><span class="skeleton h-3.5 w-20" />&#8203;</span>
            </th>
            <th
              v-for="col in trail"
              :key="`t${col}`"
              class="hidden sm:table-cell"
            >
              <span class="flex items-center"><span class="skeleton h-3.5 w-14" />&#8203;</span>
            </th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="row in rows"
            :key="row"
          >
            <td
              v-for="col in lead"
              :key="`l${col}`"
              :class="{ 'hidden sm:table-cell': leadHidden(col - 1) }"
            >
              <span
                class="skeleton h-5"
                :class="leadHidden(col - 1) ? 'w-28' : 'w-12'"
              />
            </td>
            <td class="max-w-0">
              <div class="flex h-5 items-center">
                <span
                  class="skeleton h-3.5"
                  :class="width(row)"
                />
              </div>
              <div
                v-if="twoLine"
                class="mt-1 flex h-4 items-center"
              >
                <span class="skeleton h-3 w-1/3" />
              </div>
            </td>
            <td
              v-for="col in trail"
              :key="`t${col}`"
              class="hidden sm:table-cell"
            >
              <span class="skeleton h-3.5 w-16" />
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
