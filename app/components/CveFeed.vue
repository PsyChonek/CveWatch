<script setup lang="ts">
import type { LocationQuery } from 'vue-router'
import { activePreset, normalizeCwe, publishedWindows, severityRanges } from '~~/shared/cve-filters'
import type { SeverityPreset } from '~~/shared/cve-filters'
import type { CveListItem } from '~/components/CveTable.vue'

const props = defineProps<{ kevOnly?: boolean }>()
const { t } = useI18n()
const route = useRoute()
const router = useRouter()

// Every filter lives in the URL, so a filtered view can be shared and survives reload.
const filterKeys = ['severity', 'minCvss', 'maxCvss', 'unscored', 'minEpss', 'within', 'from', 'to', 'vendor', 'cwe', 'kev', 'ransomware', 'sort'] as const
type FilterKey = typeof filterKeys[number]

const str = (v: LocationQuery[string] | undefined) => (Array.isArray(v) ? v[0] : v) ?? ''
const num = (v: LocationQuery[string] | undefined) => {
  const n = Number.parseFloat(str(v))
  return Number.isFinite(n) ? n : undefined
}

const q = ref(str(route.query.q))
const page = computed(() => Math.max(1, Number(route.query.page ?? 1) || 1))

const query = computed(() => {
  const out: Record<string, string | number | undefined> = { q: str(route.query.q) || undefined, page: page.value }
  for (const key of filterKeys) out[key] = str(route.query[key]) || undefined
  if (props.kevOnly) out.kev = '1'
  return out
})

// Explicit key: the feed and the KEV page render this same component, and the
// auto-generated key would make them share one cached result.
const { data, status } = await useFetch<{ hasMore: boolean, items: CveListItem[] }>('/api/cves', {
  key: props.kevOnly ? 'cves-kev' : 'cves-feed',
  query,
})

function push(patch: Partial<Record<FilterKey | 'q' | 'page', string | number | undefined>>) {
  const next: Record<string, string | undefined> = { ...route.query as Record<string, string>, page: undefined }
  for (const [k, v] of Object.entries(patch)) next[k] = v === undefined || v === '' ? undefined : String(v)
  router.push({ query: next })
}

function search() {
  push({ q: q.value.trim() })
}

function goTo(p: number) {
  push({ page: p > 1 ? p : undefined })
}

// Severity buttons are presets for the CVSS range.
const preset = computed(() => activePreset({
  severity: (str(route.query.severity) || undefined) as SeverityPreset | undefined,
  minCvss: num(route.query.minCvss),
  maxCvss: num(route.query.maxCvss),
}))
const anyScore = computed(() => !route.query.severity && !route.query.minCvss && !route.query.maxCvss)

const severityOptions = computed(() => [
  { label: t('feed.anySeverity'), value: 'ANY' as const },
  ...(Object.keys(severityRanges) as SeverityPreset[]).map(k => ({ label: t(`severity.${k.toLowerCase()}`), value: k })),
])

function setSeverity(value: SeverityPreset | 'ANY') {
  const range = value === 'ANY' ? undefined : severityRanges[value]
  push({ severity: undefined, minCvss: range?.[0], maxCvss: range?.[1] })
}

const kevView = computed(() => props.kevOnly || Boolean(route.query.kev || route.query.ransomware))
const sortOptions = computed(() => [
  { label: t('feed.sortPublished'), value: 'published' },
  { label: t('feed.sortCvss'), value: 'cvss' },
  { label: t('feed.sortEpss'), value: 'epss' },
  ...(kevView.value ? [{ label: t('feed.sortKev'), value: 'kev' }] : []),
])
const sort = computed({
  get: () => str(route.query.sort) || (kevView.value ? 'kev' : 'published'),
  set: (value: string) => push({ sort: value }),
})

// The panel edits a draft; Apply writes it to the URL in one navigation.
const draft = reactive({
  minCvss: undefined as number | undefined,
  maxCvss: undefined as number | undefined,
  minEpss: undefined as number | undefined,
  window: 'any',
  from: '',
  to: '',
  vendor: '',
  cwe: '',
  unscored: false,
  kev: false,
  ransomware: false,
})

function loadDraft() {
  const severity = str(route.query.severity) as SeverityPreset | ''
  const range = severity ? severityRanges[severity] : undefined
  draft.minCvss = num(route.query.minCvss) ?? range?.[0]
  draft.maxCvss = num(route.query.maxCvss) ?? range?.[1]
  draft.minEpss = num(route.query.minEpss)
  draft.from = str(route.query.from)
  draft.to = str(route.query.to)
  draft.window = str(route.query.within) || (draft.from || draft.to ? 'custom' : 'any')
  draft.vendor = str(route.query.vendor)
  draft.cwe = str(route.query.cwe)
  draft.unscored = route.query.unscored === '1'
  draft.kev = route.query.kev === '1'
  draft.ransomware = route.query.ransomware === '1'
}
loadDraft()
watch(() => route.query, loadDraft)

const windowOptions = computed(() => [
  { label: t('feed.anyTime'), value: 'any' },
  ...Object.keys(publishedWindows).map(w => ({ label: t(`feed.window.${w}`), value: w })),
  { label: t('feed.customRange'), value: 'custom' },
])

const cweInvalid = computed(() => draft.cwe.trim() !== '' && !normalizeCwe(draft.cwe))

// Number inputs hand back '' when cleared.
const numOrUndefined = (v: number | string | undefined) => (typeof v === 'number' && Number.isFinite(v) ? v : undefined)

function apply() {
  if (cweInvalid.value) return
  const custom = draft.window === 'custom'
  push({
    severity: undefined,
    minCvss: numOrUndefined(draft.minCvss),
    maxCvss: numOrUndefined(draft.maxCvss),
    minEpss: numOrUndefined(draft.minEpss) || undefined,
    within: custom || draft.window === 'any' ? undefined : draft.window,
    from: custom ? draft.from : undefined,
    to: custom ? draft.to : undefined,
    vendor: draft.vendor.trim(),
    cwe: normalizeCwe(draft.cwe) ?? undefined,
    unscored: draft.unscored ? '1' : undefined,
    kev: draft.kev && !props.kevOnly ? '1' : undefined,
    ransomware: draft.ransomware ? '1' : undefined,
  })
}

function reset() {
  push(Object.fromEntries(filterKeys.filter(k => k !== 'sort').map(k => [k, undefined])))
}

// Filters set beyond the severity presets, shown as a count on the toggle.
const activeCount = computed(() => {
  const qy = route.query
  let n = 0
  if ((qy.minCvss || qy.maxCvss) && !preset.value) n++
  if (qy.unscored) n++
  if (qy.minEpss) n++
  if (qy.within || qy.from || qy.to) n++
  if (qy.vendor) n++
  if (qy.cwe) n++
  if (qy.kev && !props.kevOnly) n++
  if (qy.ransomware) n++
  return n
})
const panelOpen = ref(activeCount.value > 0)
</script>

<template>
  <div>
    <div class="mb-3 flex flex-col gap-3 sm:flex-row sm:items-center">
      <form
        role="search"
        class="flex flex-1 gap-2"
        @submit.prevent="search"
      >
        <UInput
          v-model="q"
          name="q"
          icon="i-lucide-search"
          class="flex-1"
          size="lg"
          :aria-label="t('feed.search')"
          :placeholder="t('feed.searchPlaceholder')"
        />
        <UButton
          type="submit"
          size="lg"
        >
          {{ t('feed.apply') }}
        </UButton>
      </form>
      <UButton
        size="lg"
        color="neutral"
        variant="outline"
        icon="i-lucide-sliders-horizontal"
        class="self-start sm:self-auto"
        :aria-expanded="panelOpen"
        aria-controls="feed-filters"
        @click="panelOpen = !panelOpen"
      >
        {{ t('feed.filters') }}
        <span
          v-if="activeCount"
          class="rounded-sm bg-(--ui-primary) px-1.5 text-xs font-semibold text-(--ui-bg)"
        >
          {{ activeCount }}<span class="sr-only"> ({{ t('feed.activeFilters') }})</span>
        </span>
      </UButton>
    </div>

    <div class="mb-4 flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
      <div
        role="group"
        :aria-label="t('feed.severity')"
        class="flex flex-wrap gap-0.5 self-start rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-0.5"
      >
        <button
          v-for="o in severityOptions"
          :key="o.value"
          type="button"
          :aria-pressed="o.value === 'ANY' ? anyScore : preset === o.value"
          class="flex h-9 items-center gap-2 rounded-[calc(var(--ui-radius)-1px)] px-3 text-sm whitespace-nowrap text-(--ui-text-muted) hover:text-(--ui-text) focus-visible:outline-2 focus-visible:outline-(--ui-primary) aria-pressed:bg-(--ui-bg-accented) aria-pressed:font-medium aria-pressed:text-(--ui-text-highlighted)"
          @click="setSeverity(o.value)"
        >
          <span
            v-if="o.value !== 'ANY'"
            :class="`sev-${o.value.toLowerCase()}`"
            class="size-2.5 rounded-[2px]"
            style="background: var(--sev)"
            aria-hidden="true"
          />
          {{ o.label }}
        </button>
      </div>
      <div class="flex items-center gap-2 self-start lg:self-auto">
        <label
          for="feed-sort"
          class="text-sm text-(--ui-text-muted)"
        >{{ t('feed.sort') }}</label>
        <USelect
          id="feed-sort"
          v-model="sort"
          :items="sortOptions"
          size="lg"
          class="w-52"
        />
      </div>
    </div>

    <form
      v-show="panelOpen"
      id="feed-filters"
      class="mb-6 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4"
      :aria-label="t('feed.filters')"
      @submit.prevent="apply"
    >
      <div class="grid items-start gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <UFormField
          :label="t('feed.minCvss')"
          name="minCvss"
        >
          <UInput
            v-model.number="draft.minCvss"
            type="number"
            inputmode="decimal"
            min="0"
            max="10"
            step="0.1"
            placeholder="0"
            class="w-full"
          />
        </UFormField>
        <UFormField
          :label="t('feed.maxCvss')"
          name="maxCvss"
        >
          <UInput
            v-model.number="draft.maxCvss"
            type="number"
            inputmode="decimal"
            min="0"
            max="10"
            step="0.1"
            placeholder="10"
            class="w-full"
          />
        </UFormField>
        <UFormField
          :label="t('feed.minEpss')"
          name="minEpss"
          :help="t('feed.minEpssHelp')"
        >
          <UInput
            v-model.number="draft.minEpss"
            type="number"
            inputmode="decimal"
            min="0"
            max="100"
            step="1"
            placeholder="0"
            class="w-full"
          >
            <template #trailing>
              <span class="text-sm text-(--ui-text-muted)">%</span>
            </template>
          </UInput>
        </UFormField>
        <UFormField
          :label="t('feed.published')"
          name="within"
        >
          <USelect
            v-model="draft.window"
            :items="windowOptions"
            class="w-full"
          />
        </UFormField>
        <template v-if="draft.window === 'custom'">
          <UFormField
            :label="t('feed.from')"
            name="from"
          >
            <UInput
              v-model="draft.from"
              type="date"
              class="w-full"
            />
          </UFormField>
          <UFormField
            :label="t('feed.to')"
            name="to"
          >
            <UInput
              v-model="draft.to"
              type="date"
              class="w-full"
            />
          </UFormField>
        </template>
        <UFormField
          :label="t('feed.vendor')"
          name="vendor"
          :help="t('feed.vendorHelp')"
        >
          <UInput
            v-model="draft.vendor"
            maxlength="100"
            class="w-full"
          />
        </UFormField>
        <UFormField
          :label="t('feed.cwe')"
          name="cwe"
          :help="cweInvalid ? undefined : t('feed.cweHelp')"
          :error="cweInvalid ? t('feed.cweInvalid') : undefined"
        >
          <UInput
            v-model="draft.cwe"
            maxlength="12"
            placeholder="CWE-79"
            class="w-full"
          />
        </UFormField>
      </div>

      <fieldset class="mt-4 flex flex-wrap gap-x-6 gap-y-2">
        <legend class="sr-only">
          {{ t('feed.options') }}
        </legend>
        <UCheckbox
          v-model="draft.unscored"
          :label="t('feed.includeUnscored')"
        />
        <UCheckbox
          v-if="!kevOnly"
          v-model="draft.kev"
          :label="t('feed.kevOnly')"
        />
        <UCheckbox
          v-model="draft.ransomware"
          :label="t('feed.ransomwareOnly')"
        />
      </fieldset>

      <div class="mt-4 flex flex-wrap gap-2">
        <UButton type="submit">
          {{ t('feed.applyFilters') }}
        </UButton>
        <UButton
          color="neutral"
          variant="ghost"
          :disabled="!activeCount && anyScore"
          @click="reset"
        >
          {{ t('feed.reset') }}
        </UButton>
      </div>
    </form>

    <p
      v-if="status === 'error'"
      role="alert"
      class="text-sm text-(--ui-error)"
    >
      {{ t('common.error') }}
    </p>
    <EmptyState
      v-else-if="data && !data.items.length"
      icon="i-lucide-search-x"
      :text="t('feed.empty')"
    />
    <CveTable
      v-else-if="data"
      :items="data.items"
      :variant="kevOnly ? 'kev' : 'feed'"
      :caption="kevOnly ? t('kevPage.title') : t('feed.title')"
    />

    <nav
      v-if="data && (page > 1 || data.hasMore)"
      :aria-label="t('feed.pagination')"
      class="mt-4 flex items-center justify-between gap-3"
    >
      <UButton
        color="neutral"
        variant="outline"
        icon="i-lucide-arrow-left"
        :disabled="page <= 1"
        @click="goTo(page - 1)"
      >
        {{ t('feed.newer') }}
      </UButton>
      <span class="text-sm text-(--ui-text-muted)">{{ t('feed.page', { page }) }}</span>
      <UButton
        color="neutral"
        variant="outline"
        trailing-icon="i-lucide-arrow-right"
        :disabled="!data.hasMore"
        @click="goTo(page + 1)"
      >
        {{ t('feed.older') }}
      </UButton>
    </nav>
  </div>
</template>
