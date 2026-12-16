<script setup lang="ts">
import { parseCvssVector } from '~~/shared/cvss'

// The base metrics of a CVSS vector in plain words. The meter shows where the value
// sits between the least and the most risky option of that metric; the text next
// to it carries the same meaning, so the meter is decoration.
const props = defineProps<{ vector: string }>()
const { t } = useI18n()

const parsed = computed(() => parseCvssVector(props.vector))

// Impact metrics share one vocabulary: CVSS 4 splits them into the vulnerable
// system (VC) and other systems (SC).
const impactGroup: Record<string, string> = { C: 'C', VC: 'C', SC: 'C', I: 'I', VI: 'I', SI: 'I', A: 'A', VA: 'A', SA: 'A' }

const rows = computed(() => (parsed.value?.metrics ?? []).map((m) => {
  const group = impactGroup[m.key]
  return {
    ...m,
    label: t(`cvss.metric.${m.key}`),
    valueLabel: t(group ? `cvss.value.impact.${m.value}` : `cvss.value.${m.key}.${m.value}`),
    hint: t(`cvss.hint.${group ?? m.key}.${m.value}`),
  }
}))
</script>

<template>
  <section aria-labelledby="cvss-title">
    <h2
      id="cvss-title"
      class="mb-1 text-lg font-semibold"
    >
      {{ t('cvss.title', { version: parsed?.version ?? '' }) }}
    </h2>
    <p class="mb-3 font-mono text-xs break-all text-(--ui-text-muted)">
      {{ vector }}
    </p>
    <DataTable
      v-if="parsed"
      :caption="t('cvss.title', { version: parsed.version })"
    >
      <thead>
        <tr>
          <th scope="col">
            {{ t('cvss.metricHead') }}
          </th>
          <th scope="col">
            {{ t('cvss.valueHead') }}
          </th>
          <th
            scope="col"
            class="hidden w-full sm:table-cell"
          >
            {{ t('cvss.meaningHead') }}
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
            class="font-normal whitespace-nowrap text-(--ui-text-muted)"
          >
            {{ r.label }}
          </th>
          <td class="whitespace-nowrap">
            <span class="flex items-center gap-2">
              <span
                class="flex gap-0.5"
                aria-hidden="true"
              >
                <span
                  v-for="n in r.levels"
                  :key="n"
                  class="h-3 w-1.5 rounded-[1px]"
                  :class="n <= r.rank + 1 ? 'bg-(--chart-ink)' : 'bg-(--ui-bg-accented)'"
                />
              </span>
              <span class="font-medium text-(--ui-text-highlighted)">{{ r.valueLabel }}</span>
            </span>
            <span class="mt-0.5 block text-xs whitespace-normal text-(--ui-text-muted) sm:hidden">{{ r.hint }}</span>
          </td>
          <td class="hidden text-sm text-(--ui-text-muted) sm:table-cell">
            {{ r.hint }}
          </td>
        </tr>
      </tbody>
    </DataTable>
    <p
      v-if="parsed"
      class="mt-2 text-xs text-(--ui-text-muted)"
    >
      {{ t('cvss.meterNote') }}
    </p>
  </section>
</template>
