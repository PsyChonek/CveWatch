<script setup lang="ts">
import { activePreset, normalizeCwe, publishedWindows, severityRanges } from '~~/shared/cve-filters'
import type { SeverityPreset } from '~~/shared/cve-filters'

// Search, severity presets and the filter panel for the CVE feed and the statistics
// page. Everything is read from and written to the URL. `showWindow` hides the
// publication window field where the page has its own period control; extra controls
// (sort order, period) go in the `controls` slot at the end of the preset row.
const props = withDefaults(defineProps<{ kevOnly?: boolean, showWindow?: boolean, panelId?: string }>(), { showWindow: true, panelId: 'cve-filters' })
const { t } = useI18n()
const { route, push } = useCveQuery()

const q = ref(queryString(route.query.q))
watch(() => route.query.q, v => (q.value = queryString(v)))

function search() {
  push({ q: q.value.trim() })
}

// Severity buttons are presets for the CVSS range.
const preset = computed(() => activePreset({
  severity: (queryString(route.query.severity) || undefined) as SeverityPreset | undefined,
  minCvss: queryNumber(route.query.minCvss),
  maxCvss: queryNumber(route.query.maxCvss),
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

// The panel edits a draft; Apply writes it to the URL in one navigation.
const draft = reactive({
  minCvss: undefined as number | undefined,
  maxCvss: undefined as number | undefined,
  minEpss: undefined as number | undefined,
  window: 'any',
  from: '',
  to: '',
  vendor: '',
  product: '',
  cwe: '',
  unscored: false,
  kev: false,
  ransomware: false,
})

function loadDraft() {
  const severity = queryString(route.query.severity) as SeverityPreset | ''
  const range = severity ? severityRanges[severity] : undefined
  draft.minCvss = queryNumber(route.query.minCvss) ?? range?.[0]
  draft.maxCvss = queryNumber(route.query.maxCvss) ?? range?.[1]
  draft.minEpss = queryNumber(route.query.minEpss)
  draft.from = queryString(route.query.from)
  draft.to = queryString(route.query.to)
  draft.window = queryString(route.query.within) || (draft.from || draft.to ? 'custom' : 'any')
  draft.vendor = queryString(route.query.vendor)
  draft.product = queryString(route.query.product)
  draft.cwe = queryString(route.query.cwe)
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
    ...(props.showWindow
      ? {
          within: custom || draft.window === 'any' ? undefined : draft.window,
          from: custom ? draft.from : undefined,
          to: custom ? draft.to : undefined,
        }
      : {}),
    vendor: draft.vendor.trim(),
    product: draft.product.trim(),
    cwe: normalizeCwe(draft.cwe) ?? undefined,
    unscored: draft.unscored ? '1' : undefined,
    kev: draft.kev && !props.kevOnly ? '1' : undefined,
    ransomware: draft.ransomware ? '1' : undefined,
  })
}

// Clears filters, keeps the search text, sort order and (without the window field) the period.
function reset() {
  const keys = cveFilterKeys.filter(k => k !== 'sort' && (props.showWindow || !['within', 'from', 'to'].includes(k)))
  push(Object.fromEntries(keys.map(k => [k, undefined])))
}

// Filters set beyond the severity presets, shown as a count on the toggle.
const activeCount = computed(() => {
  const qy = route.query
  let n = 0
  if ((qy.minCvss || qy.maxCvss) && !preset.value) n++
  if (qy.unscored) n++
  if (qy.minEpss) n++
  if (props.showWindow && (qy.within || qy.from || qy.to)) n++
  if (qy.vendor) n++
  if (qy.product) n++
  if (qy.cwe) n++
  if (qy.kev && !props.kevOnly) n++
  if (qy.ransomware) n++
  return n
})
const panelOpen = ref(activeCount.value > 0)

// Vendor and product names as the records spell them, offered while typing. The
// product list follows the vendor field, so "Microsoft" narrows it to Microsoft's.
interface Suggestion { value: string, vendor: string, count: number }
const suggestions = reactive({ vendor: [] as Suggestion[], product: [] as Suggestion[] })
const timers: Partial<Record<'vendor' | 'product', ReturnType<typeof setTimeout>>> = {}
function suggest(field: 'vendor' | 'product') {
  clearTimeout(timers[field])
  const q = draft[field].trim()
  if (q.length < 2) {
    suggestions[field] = []
    return
  }
  timers[field] = setTimeout(async () => {
    try {
      suggestions[field] = await $fetch<Suggestion[]>('/api/products', {
        query: { field, q, vendor: field === 'product' ? draft.vendor.trim() || undefined : undefined },
      })
    }
    catch {
      suggestions[field] = []
    }
  }, 200)
}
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
        :aria-controls="panelId"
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
      <slot name="controls" />
    </div>

    <form
      v-show="panelOpen"
      :id="panelId"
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
          v-if="showWindow"
          :label="t('feed.published')"
          name="within"
        >
          <USelect
            v-model="draft.window"
            :items="windowOptions"
            class="w-full"
          />
        </UFormField>
        <template v-if="showWindow && draft.window === 'custom'">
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
            autocomplete="off"
            :list="`${panelId}-vendors`"
            class="w-full"
            @update:model-value="suggest('vendor')"
          />
          <datalist :id="`${panelId}-vendors`">
            <option
              v-for="s in suggestions.vendor"
              :key="s.value"
              :value="s.value"
            />
          </datalist>
        </UFormField>
        <UFormField
          :label="t('feed.product')"
          name="product"
          :help="t('feed.productHelp')"
        >
          <UInput
            v-model="draft.product"
            maxlength="100"
            autocomplete="off"
            :list="`${panelId}-products`"
            class="w-full"
            @update:model-value="suggest('product')"
          />
          <datalist :id="`${panelId}-products`">
            <option
              v-for="s in suggestions.product"
              :key="`${s.vendor}/${s.value}`"
              :value="s.value"
              :label="s.vendor"
            />
          </datalist>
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
  </div>
</template>
