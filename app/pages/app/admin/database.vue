<script setup lang="ts">
const { t } = useI18n()
const { count, bytes } = useFormat()
useSeoMeta({ title: () => t('admin.nav.database'), robots: 'noindex' })

const { data } = await useFetch('/api/admin/overview', { key: 'admin-overview' })

// A handful of tables, so this one sorts in the browser.
type Column = 'name' | 'rows' | 'bytes' | 'indexBytes'
const { sort, dir, toggle } = useTableSort<Column>('bytes', 'desc', ['name'])
const tables = computed(() => {
  const rows = [...(data.value?.database.tables ?? [])]
  const factor = dir.value === 'asc' ? 1 : -1
  return rows.sort((a, b) => sort.value === 'name' ? a.name.localeCompare(b.name) * factor : (a[sort.value] - b[sort.value]) * factor)
})

const columns = computed(() => [
  { column: 'name', label: t('admin.db.table') },
  { column: 'rows', label: t('admin.db.rows'), align: 'right' as const },
  { column: 'bytes', label: t('admin.db.size'), align: 'right' as const },
  { column: 'indexBytes', label: t('admin.db.indexes'), align: 'right' as const },
])
</script>

<template>
  <section
    v-if="data"
    aria-labelledby="admin-db"
  >
    <SectionHeader
      id="admin-db"
      :title="t('admin.db.totalTitle', { size: bytes(data.database.bytes) })"
    />
    <DataTable :caption="t('admin.nav.database')">
      <thead>
        <tr>
          <SortHeader
            v-for="c in columns"
            :key="c.column"
            :label="c.label"
            :column="c.column"
            :sort="sort"
            :dir="dir"
            :align="c.align"
            @sort="toggle"
          />
        </tr>
      </thead>
      <tbody>
        <tr
          v-for="tbl in tables"
          :key="tbl.name"
        >
          <th
            scope="row"
            class="font-mono text-xs font-medium"
          >
            {{ tbl.name }}
          </th>
          <td class="text-right">
            {{ count(tbl.rows) }}
          </td>
          <td class="text-right">
            {{ bytes(tbl.bytes) }}
          </td>
          <td class="text-right">
            {{ bytes(tbl.indexBytes) }}
          </td>
        </tr>
      </tbody>
    </DataTable>
    <p class="mt-2 text-xs text-(--ui-text-muted)">
      {{ t('admin.db.estimate') }}
    </p>
  </section>
</template>
