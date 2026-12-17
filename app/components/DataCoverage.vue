<script setup lang="ts">
// The date ranges each stored data set covers, from /api/coverage.
const { t } = useI18n()
const { count, date } = useFormat()

const { data } = await useFetch('/api/coverage', { key: 'coverage', lazy: true })

function cveNote(complete: string | null, oldest: string | null) {
  if (!complete) return ''
  if (!oldest || oldest >= complete) return t('coverage.cvesNoteComplete')
  return t('coverage.cvesNote', { oldest: date(oldest) })
}

const rows = computed(() => {
  const c = data.value
  if (!c) return []
  return [
    // From is where the complete range starts: older CVEs that changed later are stored
    // too, and their much older publish dates would read as full coverage.
    { key: 'cves', label: t('coverage.cves'), count: c.cves.count, from: c.completeFrom ?? c.cves.from, to: c.cves.to, note: cveNote(c.completeFrom, c.cves.from) },
    { key: 'kev', label: t('coverage.kev'), count: c.kev.count, from: c.kev.from, to: c.kev.to, note: t('coverage.kevNote') },
    { key: 'ghsa', label: t('coverage.ghsa'), count: c.ghsa.count, from: c.ghsa.from, to: c.ghsa.to, note: t('coverage.ghsaNote') },
    { key: 'epss', label: t('coverage.epss'), count: c.epss.count, from: null, to: c.epss.updated, note: t('coverage.epssNote') },
    { key: 'releases', label: t('coverage.releases'), count: c.releases.count, from: c.releases.from, to: c.releases.to, note: t('coverage.releasesNote') },
    { key: 'names', label: t('coverage.names'), count: c.names.count, from: null, to: c.names.updated, note: t('coverage.namesNote') },
  ]
})
</script>

<template>
  <section
    v-if="data"
    aria-labelledby="coverage-title"
  >
    <SectionHeader
      id="coverage-title"
      :title="t('coverage.title')"
    />
    <p class="mb-3 max-w-prose text-sm text-(--ui-text-muted)">
      {{ t('coverage.lead') }}
    </p>
    <!-- Phones get a stacked list: five columns do not fit next to the notes. -->
    <ul class="divide-y divide-(--ui-border-muted) rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) md:hidden">
      <li
        v-for="r in rows"
        :key="r.key"
        class="p-3"
      >
        <div class="flex items-baseline justify-between gap-3">
          <span class="font-medium text-(--ui-text-highlighted)">{{ r.label }}</span>
          <span class="tabular-nums">{{ t('coverage.recordCount', { count: count(r.count) }) }}</span>
        </div>
        <p class="mt-0.5 text-sm tabular-nums">
          {{ r.from ? `${date(r.from)} - ${date(r.to)}` : r.to ? date(r.to) : '-' }}
        </p>
        <p class="mt-1 text-sm text-(--ui-text-muted)">
          {{ r.note }}
        </p>
      </li>
    </ul>
    <DataTable
      :caption="t('coverage.title')"
      class="hidden md:block"
    >
      <thead>
        <tr>
          <th scope="col">
            {{ t('coverage.dataSet') }}
          </th>
          <th
            scope="col"
            class="text-right"
          >
            {{ t('coverage.records') }}
          </th>
          <th scope="col">
            {{ t('coverage.from') }}
          </th>
          <th scope="col">
            {{ t('coverage.to') }}
          </th>
          <th
            scope="col"
            class="w-full"
          >
            {{ t('coverage.note') }}
          </th>
        </tr>
      </thead>
      <tbody>
        <tr
          v-for="r in rows"
          :key="r.key"
        >
          <th
            scope="row"
            class="font-medium whitespace-nowrap text-(--ui-text-highlighted)"
          >
            {{ r.label }}
          </th>
          <td class="text-right whitespace-nowrap">
            {{ count(r.count) }}
          </td>
          <td class="whitespace-nowrap">
            {{ r.from ? date(r.from) : '-' }}
          </td>
          <td class="whitespace-nowrap">
            {{ r.to ? date(r.to) : '-' }}
          </td>
          <td class="text-sm text-(--ui-text-muted)">
            {{ r.note }}
          </td>
        </tr>
      </tbody>
    </DataTable>
  </section>
</template>
