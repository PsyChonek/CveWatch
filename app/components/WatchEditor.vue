<script setup lang="ts">
import { suggestionsFor } from '~~/shared/aliases'
import { inventoryRule, ruleCoversItem } from '~~/shared/catalog'
import type { InventoryItem } from '~~/shared/catalog'
import { maxModuleLength, maxModules, osNames, profileFacts, profileSize } from '~~/shared/profile'
import type { OsName, WatchProfile } from '~~/shared/profile'
import { completeConditions, matchFor } from '~~/shared/routes'
import { watchConditionFields } from '~~/shared/conditions'
import type { ChannelRoute } from '~~/shared/routes'
import { defaultTimeZone, localTimeZone } from '~~/shared/schedule'
import type { WatchMode } from '~~/shared/schedule'
import { templateProblems } from '~~/shared/template'
import { aiTriageModes, defaultAiTriage, defaultFilters, ecosystems } from '~~/shared/types'
import type { AiTriage, Ecosystem, WatchFilters, WatchRule } from '~~/shared/types'
import type { RouteDraft } from '~/components/ChannelRouteEditor.vue'
import type { CveListItem } from '~/components/CveTable.vue'

interface EditableRule {
  key: number
  type: WatchRule['type']
  value: string
  vendor: string
  product: string
  ecosystem: Ecosystem
  name: string
  // Versions the user runs, comma separated; product and package rules only.
  versions: string
  // Terms that take a product name out of a product rule, comma separated.
  exclude: string
}

export interface WatchModel {
  id?: string
  // Set by an AI agent or the API; shown here, never sent back, so saving keeps it.
  key?: string | null
  name: string
  enabled: boolean
  rules: WatchRule[]
  filters: WatchFilters
  mode: WatchMode
  digestHour: number
  digestDay?: number
  digestTimeZone?: string
  channelIds: string[]
  routes?: ChannelRoute[]
  profile?: WatchProfile
  aiTriage?: AiTriage
}

// initialTerm: a keyword to start a new watch with (from a CVE page). initialRules and
// initialName: rules to start with (from a catalog product or the team's inventory).
const props = defineProps<{ initial?: WatchModel, initialTerm?: string, initialRules?: WatchRule[], initialName?: string }>()
const { t } = useI18n()
const localePath = useLocalePath()
const toast = useToast()
// A viewer sees the watch as it is; the server refuses their changes anyway.
const team = useTeam()
const readonly = computed(() => !team.allows('write'))

const { data: channels } = await useFetch('/api/channels')
// The team's inventory: rules to suggest, and product names for the product conditions.
// Lazy, so the form never waits for it.
const { data: inventory } = await useFetch<InventoryItem[]>('/api/inventory', { key: 'inventory', lazy: true })

let nextKey = 1
function toEditable(rule: WatchRule): EditableRule {
  return {
    key: nextKey++,
    type: rule.type,
    value: rule.type === 'keyword' || rule.type === 'repo' ? rule.value : '',
    vendor: rule.type === 'product' ? rule.vendor ?? '' : '',
    product: rule.type === 'product' ? rule.product : '',
    ecosystem: rule.type === 'package' ? rule.ecosystem : 'npm',
    name: rule.type === 'package' ? rule.name : '',
    versions: rule.type === 'product' || rule.type === 'package' ? (rule.versions ?? []).join(', ') : '',
    exclude: rule.type === 'product' ? (rule.exclude ?? []).join(', ') : '',
  }
}

// "4.17.20, 4.17.21" to a clean list; the server limits the count and length too.
function parseVersions(text: string): string[] {
  return [...new Set(text.split(/[\s,]+/).map(v => v.trim().slice(0, 64)).filter(Boolean))].slice(0, 20)
}

function toRule(r: EditableRule): WatchRule | null {
  const versions = parseVersions(r.versions)
  const withVersions = versions.length ? { versions } : {}
  switch (r.type) {
    case 'keyword': return r.value.trim().length >= 2 ? { type: 'keyword', value: r.value.trim() } : null
    case 'repo': return /^[\w.-]+\/[\w.-]+$/.test(r.value.trim()) ? { type: 'repo', value: r.value.trim().toLowerCase() } : null
    case 'product': {
      const exclude = [...new Set(r.exclude.split(',').map(v => v.trim().slice(0, 100)).filter(v => v.length >= 2))].slice(0, 10)
      return r.product.trim().length >= 2 ? { type: 'product', product: r.product.trim(), ...(r.vendor.trim() ? { vendor: r.vendor.trim() } : {}), ...withVersions, ...(exclude.length ? { exclude } : {}) } : null
    }
    case 'package': return r.name.trim() ? { type: 'package', ecosystem: r.ecosystem, name: r.name.trim(), ...withVersions } : null
  }
}

const name = ref(props.initial?.name ?? '')
const enabled = ref(props.initial?.enabled ?? true)
const rules = ref<EditableRule[]>((props.initial?.rules ?? []).map(toEditable))
const filters = reactive<WatchFilters>({ ...defaultFilters, ...props.initial?.filters })
const excludeText = ref(filters.exclude.join(', '))
const mode = ref<WatchMode>(props.initial?.mode ?? 'instant')
const digestHour = ref(props.initial?.digestHour ?? 7)
const digestDay = ref(props.initial?.digestDay ?? 1)
const digestTimeZone = ref(props.initial?.digestTimeZone ?? defaultTimeZone)
// A new watch starts in the browser's zone; the server knows only UTC, so set it here.
onMounted(() => {
  if (!props.initial) digestTimeZone.value = localTimeZone()
})
const channelIds = ref<string[]>(props.initial?.channelIds ?? [])
// One draft per channel, so unticking and ticking a channel again keeps what was typed.
const routes = reactive<Record<string, RouteDraft>>({})
for (const route of props.initial?.routes ?? []) routes[route.channelId] = { conditions: route.conditions, match: route.match ?? 'all', template: route.template ?? '' }
for (const c of channels.value ?? []) routes[c.id] ??= { conditions: [], match: 'all', template: '' }
// The relevance check: how a verdict of "not relevant" is handled, and the facts the
// verdict reads. Each fact is Not set, Yes or No, and Not set is never sent.
type Answer = 'unset' | 'yes' | 'no'
const triageHints: Record<AiTriage, string> = {
  off: 'watch.triageHintOff',
  label: 'watch.triageHintLabel',
  downgrade: 'watch.triageHintDowngrade',
  suppress: 'watch.triageHintSuppress',
}
const triageNames: Record<AiTriage, string> = {
  off: 'watch.triageOff',
  label: 'watch.triageLabel',
  downgrade: 'watch.triageDowngrade',
  suppress: 'watch.triageSuppress',
}
const booleanFacts = profileFacts.filter(f => f.type === 'boolean')
const osFact = profileFacts.find(f => f.id === 'os')!
const modulesFact = profileFacts.find(f => f.id === 'modules')!
const aiTriage = ref<AiTriage>(props.initial?.aiTriage ?? defaultAiTriage)
const answers = reactive<Record<string, Answer>>({})
for (const fact of booleanFacts) {
  const stored = props.initial?.profile?.[fact.id]
  answers[fact.id] = stored === true ? 'yes' : stored === false ? 'no' : 'unset'
}
const osSelected = ref<OsName[]>(props.initial?.profile?.os ?? [])
const modulesText = ref((props.initial?.profile?.modules ?? []).join(', '))
const quickTerm = ref('')
const suggestions = ref<WatchRule[]>([])
const saving = ref(false)
const confirmDelete = ref(false)

if (props.initialTerm) {
  rules.value.push(toEditable({ type: 'keyword', value: props.initialTerm.slice(0, 100) }))
  if (!name.value) name.value = props.initialTerm.slice(0, 80)
}
for (const rule of props.initialRules ?? []) rules.value.push(toEditable(rule))
if (props.initialName && !name.value) name.value = props.initialName.slice(0, 80)
if (!props.initial && channels.value) channelIds.value = channels.value.filter(c => !c.disabledAt).map(c => c.id)

const typeOptions = computed(() => [
  { label: t('rule.keyword'), value: 'keyword' },
  { label: t('rule.product'), value: 'product' },
  { label: t('rule.package'), value: 'package' },
  { label: t('rule.repo'), value: 'repo' },
])
const ecosystemOptions = ecosystems.map(e => ({ label: e, value: e }))
// The presets plus the stored value when it is not one of them (typed here or set
// through the API), so the select never shows a blank for a valid filter.
function thresholdOptions(anyLabel: string, presets: number[], current: number | null, label: (v: number) => string) {
  const values = current === null || presets.includes(current) ? presets : [...presets, current].sort((a, b) => a - b)
  return [{ label: anyLabel, value: -1 }, ...values.map(value => ({ label: label(value), value }))]
}
const cvssLabel = (v: number) => `${v.toFixed(1)}+`
const epssLabel = (v: number) => `${+(v * 100).toFixed(2)}%+`
const cvssOptions = computed(() => thresholdOptions(t('filter.anyScore'), [4, 7, 9], filters.minCvss, cvssLabel))
const epssOptions = computed(() => thresholdOptions(t('filter.anyEpss'), [0.01, 0.1, 0.5], filters.minEpss, epssLabel))

// What the user types into the select's search box: "6.5", "6,5", "5%" or "7+".
// CVSS keeps one decimal, EPSS is typed as a percentage and keeps two decimals of it.
function typedNumber(text: string): number | null {
  const cleaned = text.trim().replace(',', '.').replace(/[%+\s]/g, '')
  const n = Number(cleaned)
  return cleaned && Number.isFinite(n) ? n : null
}
function typedCvss(text: string): number | null {
  const n = typedNumber(text)
  return n !== null && n >= 0 && n <= 10 ? Math.round(n * 10) / 10 : null
}
function typedEpss(text: string): number | null {
  const n = typedNumber(text)
  return n !== null && n >= 0 && n <= 100 ? Math.round(n * 100) / 10000 : null
}
const triageOptions = computed(() => aiTriageModes.map(mode => ({ label: t(triageNames[mode]), value: mode })))
const answerOptions = computed(() => [
  { label: t('profile.unset'), value: 'unset' },
  { label: t('profile.yes'), value: 'yes' },
  { label: t('profile.no'), value: 'no' },
])
const osOptions = computed(() => osNames.map(os => ({ label: t(`profile.os.${os}`), value: os })))
const modeOptions = computed(() => [
  { label: t('watch.modeInstant'), value: 'instant' },
  { label: t('watch.modeDaily'), value: 'daily' },
  { label: t('watch.modeWeekly'), value: 'weekly' },
])

const minCvss = computed({
  get: () => filters.minCvss ?? -1,
  set: (v: number) => { filters.minCvss = v < 0 ? null : v },
})
const minEpss = computed({
  get: () => filters.minEpss ?? -1,
  set: (v: number) => { filters.minEpss = v < 0 ? null : v },
})
// Out-of-range input is ignored; the create row already says what is allowed.
function setTypedCvss(text: string) {
  const v = typedCvss(text)
  if (v !== null) minCvss.value = v
}
function setTypedEpss(text: string) {
  const v = typedEpss(text)
  if (v !== null) minEpss.value = v
}

const cleanRules = computed(() => rules.value.map(toRule).filter((r): r is WatchRule => r !== null))
const cleanFilters = computed<WatchFilters>(() => {
  const conditions = completeConditions(filters.conditions)
  return {
    ...filters,
    exclude: excludeText.value.split(',').map(s => s.trim()).filter(s => s.length >= 2).slice(0, 50),
    conditions,
    match: matchFor(conditions, filters.match),
  }
})

const cleanProfile = computed<WatchProfile>(() => {
  const profile: Record<string, unknown> = {}
  for (const fact of booleanFacts) {
    if (answers[fact.id] !== 'unset') profile[fact.id] = answers[fact.id] === 'yes'
  }
  if (osSelected.value.length) profile.os = osSelected.value
  const modules = modulesText.value.split(/[,;\n]+/).map(m => m.trim().slice(0, maxModuleLength)).filter(Boolean).slice(0, maxModules)
  if (modules.length) profile.modules = modules
  return profile as WatchProfile
})
const profileCount = computed(() => profileSize(cleanProfile.value))

// The filter box shows up only once the list is long enough to need it.
const filterFrom = 8
const ruleFilter = ref('')
const visibleRules = computed(() => {
  const needle = ruleFilter.value.trim().toLowerCase()
  if (!needle) return rules.value
  return rules.value.filter(r => [t(`rule.${r.type}`), r.value, r.vendor, r.product, r.exclude, r.name, r.versions, r.type === 'package' ? r.ecosystem : '']
    .some(text => text.toLowerCase().includes(needle)))
})

// A new rule lands at the end of a table that scrolls on its own, so bring it into view.
async function reveal(key: number, focus: boolean) {
  ruleFilter.value = ''
  await nextTick()
  const row = document.querySelector<HTMLElement>(`[data-rule-key="${key}"]`)
  row?.scrollIntoView({ block: 'nearest' })
  if (focus) row?.querySelector('input')?.focus()
}

function addRule(rule: WatchRule) {
  const key = JSON.stringify(rule)
  if (cleanRules.value.some(r => JSON.stringify(r) === key)) return
  const editable = toEditable(rule)
  rules.value.push(editable)
  void reveal(editable.key, false)
}

function addEmptyRule() {
  const editable = toEditable({ type: 'keyword', value: '' })
  rules.value.push(editable)
  void reveal(editable.key, true)
}

function removeRule(key: number) {
  rules.value = rules.value.filter(r => r.key !== key)
}

function addQuick() {
  const term = quickTerm.value.trim()
  if (term.length < 2) return
  addRule({ type: 'keyword', value: term })
  suggestions.value = suggestionsFor(term).filter(s => !(s.type === 'keyword' && s.value.toLowerCase() === term.toLowerCase()))
  quickTerm.value = ''
}

// Inventory items no rule stands for yet, as rules to add with one click.
const inventorySuggestions = computed(() => (inventory.value ?? [])
  .filter(item => !cleanRules.value.some(rule => ruleCoversItem(rule, item)))
  .map(item => ({ item, rule: inventoryRule(item) }))
  .filter((s): s is { item: InventoryItem, rule: WatchRule } => s.rule !== null))
function addInventory(rules: WatchRule[]) {
  for (const rule of rules) addRule(rule)
}
const inventoryNames = computed(() => [...new Set((inventory.value ?? []).filter(i => i.kind === 'product').map(i => i.product))])
provide(inventoryNamesKey, inventoryNames)

const hasVersionRules = computed(() => rules.value.some(r => r.type === 'product' || r.type === 'package'))

function describe(rule: WatchRule): string {
  switch (rule.type) {
    case 'keyword': return `${t('rule.keyword')}: ${rule.value}`
    case 'product': return `${t('rule.product')}: ${rule.vendor ? `${rule.vendor} / ` : ''}${rule.product}${rule.exclude?.length ? ` (${t('rule.excludeShort', { terms: rule.exclude.join(', ') })})` : ''}`
    case 'package': return `${t('rule.package')}: ${rule.ecosystem}:${rule.name}`
    case 'repo': return `${t('rule.repo')}: ${rule.value}`
  }
}

// Live preview of what the watch would have caught in the last 30 days.
const preview = ref<{ total: number, items: CveListItem[] } | null>(null)
const previewLoading = ref(false)
let previewTimer: ReturnType<typeof setTimeout> | undefined
watch([cleanRules, cleanFilters], () => {
  clearTimeout(previewTimer)
  if (!cleanRules.value.length) {
    preview.value = null
    return
  }
  previewTimer = setTimeout(async () => {
    previewLoading.value = true
    try {
      preview.value = await $fetch('/api/watches/preview', { method: 'POST', body: { rules: cleanRules.value, filters: cleanFilters.value, days: 30 } })
    }
    catch {
      preview.value = null
    }
    finally {
      previewLoading.value = false
    }
  }, 500)
}, { deep: true, immediate: import.meta.client })

// Only channels that are linked and have a condition or a text get a route.
const cleanRoutes = computed(() => channelIds.value.flatMap((channelId) => {
  const draft = routes[channelId]
  if (!draft) return []
  const conditions = completeConditions(draft.conditions)
  const template = draft.template.trim()
  const match = matchFor(conditions, draft.match)
  return conditions.length || template ? [{ channelId, conditions, match, template: template || null }] : []
}))
const badRoute = computed(() => channelIds.value.some(channelId => templateProblems(routes[channelId]?.template ?? '').length > 0))

async function save() {
  if (!cleanRules.value.length) {
    toast.add({ title: t('watch.needRule'), color: 'error' })
    return
  }
  if (badRoute.value) {
    toast.add({ title: t('route.fixTemplate'), color: 'error' })
    return
  }
  saving.value = true
  const body = {
    name: name.value.trim() || cleanRules.value.map(describe)[0]!.slice(0, 80),
    enabled: enabled.value,
    rules: cleanRules.value,
    filters: cleanFilters.value,
    mode: mode.value,
    digestHour: digestHour.value,
    digestDay: digestDay.value,
    digestTimeZone: digestTimeZone.value,
    channelIds: channelIds.value,
    routes: cleanRoutes.value,
    profile: cleanProfile.value,
    aiTriage: aiTriage.value,
  }
  try {
    const saved = props.initial?.id
      ? await $fetch<{ id: string }>(`/api/watches/${props.initial.id}`, { method: 'PUT', body })
      : await $fetch<{ id: string }>('/api/watches', { method: 'POST', body })
    toast.add({ title: t('watch.saved'), color: 'success' })
    if (!props.initial?.id) await navigateTo(localePath(`/app/watches/${saved.id}`))
  }
  catch (err) {
    const message = (err as { data?: { statusMessage?: string } }).data?.statusMessage
    toast.add({ title: t('watch.saveFailed'), description: message, color: 'error' })
  }
  finally {
    saving.value = false
  }
}

async function remove() {
  if (!props.initial?.id) return
  await $fetch(`/api/watches/${props.initial.id}`, { method: 'DELETE' })
  toast.add({ title: t('watch.deleted') })
  await navigateTo(localePath('/app'))
}
</script>

<template>
  <form
    class="space-y-6"
    @submit.prevent="save"
  >
    <ViewerNotice v-if="readonly" />
    <fieldset
      :disabled="readonly"
      class="min-w-0 space-y-6"
    >
      <section class="form-panel grid items-start gap-4 sm:grid-cols-[1fr_auto]">
        <UFormField
          :label="t('watch.name')"
          name="name"
          :help="t('watch.nameHelp')"
        >
          <UInput
            v-model="name"
            class="w-full"
            maxlength="80"
          />
        </UFormField>
        <div class="flex min-h-[3.75rem] items-center sm:pt-6">
          <USwitch
            v-model="enabled"
            :label="t('watch.enabled')"
          />
        </div>
        <UFormField
          v-if="initial?.key"
          :label="t('watch.key')"
          name="key"
          :help="t('watch.keyHelp')"
        >
          <UInput
            :model-value="initial.key"
            class="w-full font-mono"
            readonly
          />
        </UFormField>
      </section>

      <section
        aria-labelledby="rules-title"
        class="form-panel"
      >
        <h2
          id="rules-title"
          class="text-lg font-semibold"
        >
          {{ t('watch.rulesTitle') }}
        </h2>
        <p class="mt-1 text-sm text-(--ui-text-muted)">
          {{ t('watch.rulesHelp') }}
        </p>

        <div class="mt-4 grid items-start gap-3 sm:grid-cols-[1fr_auto]">
          <UFormField
            :label="t('watch.quickAdd')"
            name="quick"
            :help="t('watch.quickHelp')"
          >
            <UInput
              v-model="quickTerm"
              class="w-full"
              autocomplete="off"
              @keydown.enter.prevent="addQuick"
            />
          </UFormField>
          <div class="sm:pt-6">
            <UButton
              color="neutral"
              variant="outline"
              @click="addQuick"
            >
              {{ t('watch.add') }}
            </UButton>
          </div>
        </div>

        <div
          v-if="suggestions.length"
          class="mt-3 rounded-(--ui-radius) bg-(--ui-bg) p-3 text-sm"
          aria-live="polite"
        >
          <p class="font-medium">
            {{ t('watch.suggestTitle') }}
          </p>
          <p class="text-(--ui-text-muted)">
            {{ t('watch.suggestBody') }}
          </p>
          <div class="mt-2 flex flex-wrap gap-2">
            <UButton
              v-for="s in suggestions"
              :key="JSON.stringify(s)"
              size="xs"
              color="neutral"
              variant="outline"
              @click="addRule(s); suggestions = suggestions.filter(x => x !== s)"
            >
              + {{ describe(s) }}
            </UButton>
          </div>
        </div>

        <div
          v-if="inventorySuggestions.length && !readonly"
          class="mt-3 rounded-(--ui-radius) bg-(--ui-bg) p-3 text-sm"
        >
          <div class="flex flex-wrap items-baseline justify-between gap-2">
            <p class="font-medium">
              {{ t('inventory.suggestTitle') }}
            </p>
            <UButton
              size="xs"
              variant="link"
              @click="addInventory(inventorySuggestions.map(s => s.rule))"
            >
              {{ t('inventory.suggestAll', { count: inventorySuggestions.length }) }}
            </UButton>
          </div>
          <p class="text-(--ui-text-muted)">
            {{ t('inventory.suggestBody') }}
          </p>
          <div class="mt-2 flex flex-wrap gap-2">
            <UButton
              v-for="s in inventorySuggestions.slice(0, 30)"
              :key="s.item.id"
              size="xs"
              color="neutral"
              variant="outline"
              @click="addInventory([s.rule])"
            >
              + {{ describe(s.rule) }}
            </UButton>
          </div>
        </div>

        <div
          v-if="rules.length > filterFrom"
          class="mt-4 flex flex-wrap items-center gap-3"
        >
          <UInput
            v-model="ruleFilter"
            class="w-full sm:w-72"
            size="sm"
            icon="i-lucide-search"
            autocomplete="off"
            :aria-label="t('watch.rulesFilter')"
            :placeholder="t('watch.rulesFilter')"
          />
          <span class="text-sm text-(--ui-text-muted)">
            {{ ruleFilter.trim() ? t('watch.rulesShown', { shown: visibleRules.length, count: rules.length }) : t('watch.rulesCount', { count: rules.length }) }}
          </span>
        </div>

        <!-- One line per rule and a capped height, so a watch with dozens of rules stays one screen tall. -->
        <DataTable
          v-if="rules.length"
          class="data-table-dense mt-4 max-h-[32rem] overflow-y-auto"
          :caption="t('watch.rulesTitle')"
        >
          <thead class="max-sm:hidden">
            <tr>
              <th
                scope="col"
                class="w-36"
              >
                {{ t('watch.rulesColType') }}
              </th>
              <th
                scope="col"
                class="w-44"
              >
                {{ t('watch.rulesColScope') }}
              </th>
              <th scope="col">
                {{ t('watch.rulesColName') }}
              </th>
              <th
                scope="col"
                class="w-56"
              >
                {{ t('watch.rulesColVersions') }}
              </th>
              <th
                scope="col"
                class="w-10"
              >
                <span class="sr-only">{{ t('rule.remove') }}</span>
              </th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="r in visibleRules"
              :key="r.key"
              :data-rule-key="r.key"
              class="max-sm:grid max-sm:grid-cols-[1fr_auto] max-sm:items-center"
            >
              <td>
                <USelect
                  v-model="r.type"
                  size="sm"
                  class="w-full"
                  :items="typeOptions"
                  :aria-label="t('rule.type')"
                />
              </td>
              <td
                v-if="r.type === 'keyword' || r.type === 'repo'"
                colspan="2"
                class="max-sm:col-span-2"
              >
                <UInput
                  v-model="r.value"
                  size="sm"
                  class="w-full"
                  :aria-label="t(r.type === 'keyword' ? 'rule.keyword' : 'rule.repo')"
                  :placeholder="r.type === 'keyword' ? t('rule.keywordPlaceholder') : 'keycloak/keycloak'"
                />
              </td>
              <template v-else-if="r.type === 'product'">
                <td class="max-sm:col-span-2">
                  <UInput
                    v-model="r.vendor"
                    size="sm"
                    class="w-full"
                    :aria-label="t('rule.vendor')"
                    :placeholder="t('rule.vendorPlaceholder')"
                  />
                </td>
                <td class="max-sm:col-span-2">
                  <UInput
                    v-model="r.product"
                    size="sm"
                    class="w-full"
                    :aria-label="t('rule.product')"
                    :placeholder="t('rule.productPlaceholder')"
                  />
                  <UInput
                    v-model="r.exclude"
                    size="sm"
                    class="mt-1 w-full"
                    :aria-label="t('rule.exclude')"
                    :placeholder="t('rule.excludePlaceholder')"
                  />
                </td>
              </template>
              <template v-else>
                <td class="max-sm:col-span-2">
                  <USelect
                    v-model="r.ecosystem"
                    size="sm"
                    class="w-full"
                    :items="ecosystemOptions"
                    :aria-label="t('rule.ecosystem')"
                  />
                </td>
                <td class="max-sm:col-span-2">
                  <UInput
                    v-model="r.name"
                    size="sm"
                    class="w-full"
                    :aria-label="t('rule.packageName')"
                    placeholder="lodash"
                  />
                </td>
              </template>
              <td
                class="max-sm:col-span-2"
                :class="{ 'max-sm:hidden': r.type === 'keyword' || r.type === 'repo' }"
              >
                <UInput
                  v-if="r.type === 'product' || r.type === 'package'"
                  v-model="r.versions"
                  size="sm"
                  class="w-full"
                  :aria-label="t('rule.versions')"
                  :placeholder="t('rule.versionsPlaceholder')"
                />
              </td>
              <td class="max-sm:col-start-2 max-sm:row-start-1">
                <UButton
                  size="sm"
                  color="neutral"
                  variant="ghost"
                  icon="i-lucide-x"
                  :aria-label="t('rule.remove')"
                  @click="removeRule(r.key)"
                />
              </td>
            </tr>
            <tr v-if="!visibleRules.length">
              <td
                colspan="5"
                class="text-(--ui-text-muted)"
              >
                {{ t('watch.rulesNoMatch') }}
              </td>
            </tr>
          </tbody>
        </DataTable>
        <p
          v-if="hasVersionRules"
          class="mt-2 text-sm text-(--ui-text-muted)"
        >
          {{ t('watch.versionsHelp') }}
        </p>
        <UButton
          class="mt-3"
          size="sm"
          color="neutral"
          variant="outline"
          @click="addEmptyRule"
        >
          {{ t('watch.addRow') }}
        </UButton>
      </section>

      <section
        aria-labelledby="filters-title"
        class="form-panel"
      >
        <h2
          id="filters-title"
          class="text-lg font-semibold"
        >
          {{ t('watch.filtersTitle') }}
        </h2>
        <div class="mt-4 grid items-start gap-4 sm:grid-cols-3">
          <UFormField
            :label="t('filter.minCvss')"
            name="minCvss"
          >
            <USelectMenu
              v-model="minCvss"
              :items="cvssOptions"
              value-key="value"
              :search-input="{ placeholder: t('filter.customCvss') }"
              :create-item="{ position: 'top', when: 'always' }"
              class="w-full"
              @create="setTypedCvss"
            >
              <template #create-item-label="{ item }">
                {{ typedCvss(item) === null ? t('filter.cvssRange') : t('filter.useValue', { value: cvssLabel(typedCvss(item)!) }) }}
              </template>
            </USelectMenu>
          </UFormField>
          <UFormField
            :label="t('filter.minEpss')"
            name="minEpss"
            :help="t('filter.minEpssHelp')"
          >
            <USelectMenu
              v-model="minEpss"
              :items="epssOptions"
              value-key="value"
              :search-input="{ placeholder: t('filter.customEpss') }"
              :create-item="{ position: 'top', when: 'always' }"
              class="w-full"
              @create="setTypedEpss"
            >
              <template #create-item-label="{ item }">
                {{ typedEpss(item) === null ? t('filter.epssRange') : t('filter.useValue', { value: epssLabel(typedEpss(item)!) }) }}
              </template>
            </USelectMenu>
          </UFormField>
          <UFormField
            :label="t('filter.exclude')"
            name="exclude"
            :help="t('filter.excludeHelp')"
          >
            <UInput
              v-model="excludeText"
              class="w-full"
            />
          </UFormField>
        </div>
        <fieldset class="mt-4">
          <legend class="text-sm font-medium">
            {{ t('filter.vectorTitle') }}
          </legend>
          <div class="mt-2 grid items-start gap-3 sm:grid-cols-3">
            <UCheckbox
              v-model="filters.networkOnly"
              :label="t('filter.networkOnly')"
              :description="t('filter.networkOnlyHelp')"
            />
            <UCheckbox
              v-model="filters.noPrivileges"
              :label="t('filter.noPrivileges')"
              :description="t('filter.noPrivilegesHelp')"
            />
            <UCheckbox
              v-model="filters.noUserInteraction"
              :label="t('filter.noUserInteraction')"
              :description="t('filter.noUserInteractionHelp')"
            />
          </div>
          <p class="mt-2 text-sm text-(--ui-text-muted)">
            {{ t('filter.vectorHelp') }}
          </p>
        </fieldset>
        <div class="mt-4 grid items-start gap-3 sm:grid-cols-2">
          <UCheckbox
            v-model="filters.includeUnscored"
            :label="t('filter.includeUnscored')"
            :description="t('filter.includeUnscoredHelp')"
          />
          <UCheckbox
            v-model="filters.includeUnscoredEpss"
            :label="t('filter.includeUnscoredEpss')"
            :description="t('filter.includeUnscoredEpssHelp')"
          />
          <UCheckbox
            v-model="filters.kevBypass"
            :label="t('filter.kevBypass')"
            :description="t('filter.kevBypassHelp')"
          />
          <UCheckbox
            v-model="filters.kevOnly"
            :label="t('filter.kevOnly')"
          />
          <UCheckbox
            v-model="filters.notifyKev"
            :label="t('filter.notifyKev')"
            :description="t('filter.notifyKevHelp')"
          />
          <UCheckbox
            v-model="filters.notifyReleases"
            :label="t('filter.notifyReleases')"
            :description="t('filter.notifyReleasesHelp')"
          />
        </div>
        <fieldset class="mt-6">
          <legend class="text-sm font-medium">
            {{ t('filter.conditionsTitle') }}
          </legend>
          <ConditionRows
            v-model="filters.conditions"
            v-model:match="filters.match"
            class="mt-2"
            :label="t('filter.conditionsTitle')"
            :match-label="t('filter.matchLabel')"
            :fields="watchConditionFields"
          />
          <p class="mt-2 text-sm text-(--ui-text-muted)">
            {{ t('filter.conditionsHelp') }}
          </p>
        </fieldset>
      </section>

      <section
        aria-labelledby="triage-title"
        class="form-panel"
      >
        <h2
          id="triage-title"
          class="text-lg font-semibold"
        >
          {{ t('watch.triageTitle') }}
        </h2>
        <p class="mt-1 text-sm text-(--ui-text-muted)">
          {{ t('watch.triageHelp') }}
        </p>
        <div class="mt-4 grid items-start gap-4 sm:grid-cols-2">
          <UFormField
            :label="t('watch.triageMode')"
            name="aiTriage"
            :help="t(triageHints[aiTriage])"
          >
            <USelect
              v-model="aiTriage"
              :items="triageOptions"
              class="w-full"
            />
          </UFormField>
        </div>

        <details class="mt-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg)">
          <summary class="flex cursor-pointer flex-wrap items-baseline gap-x-3 px-3 py-2 text-sm">
            <span class="font-medium">{{ t('profile.title') }}</span>
            <span class="text-(--ui-text-muted)">{{ profileCount ? t('profile.countSet', { count: profileCount }) : t('profile.none') }}</span>
          </summary>
          <div class="space-y-4 border-t border-(--ui-border) p-3">
            <p class="text-sm text-(--ui-text-muted)">
              {{ t('profile.help') }}
            </p>
            <div class="grid items-start gap-4 sm:grid-cols-2">
              <UFormField
                v-for="fact in booleanFacts"
                :key="fact.id"
                :label="t(fact.labelKey)"
                :name="`profile-${fact.id.replace('.', '-')}`"
                :help="t(fact.hintKey)"
              >
                <USelect
                  v-model="answers[fact.id]"
                  :items="answerOptions"
                  class="w-full"
                />
              </UFormField>
            </div>
            <fieldset>
              <legend class="text-sm font-medium">
                {{ t(osFact.labelKey) }}
              </legend>
              <UCheckboxGroup
                v-model="osSelected"
                class="mt-2"
                orientation="horizontal"
                :items="osOptions"
              />
              <p class="mt-2 text-sm text-(--ui-text-muted)">
                {{ t(osFact.hintKey) }}
              </p>
            </fieldset>
            <UFormField
              :label="t(modulesFact.labelKey)"
              name="profile-modules"
              :help="t(modulesFact.hintKey)"
            >
              <UInput
                v-model="modulesText"
                class="w-full"
                autocomplete="off"
              />
            </UFormField>
          </div>
        </details>
      </section>

      <section
        aria-labelledby="delivery-title"
        class="form-panel"
      >
        <h2
          id="delivery-title"
          class="text-lg font-semibold"
        >
          {{ t('watch.deliveryTitle') }}
        </h2>
        <div class="mt-4 space-y-4">
          <URadioGroup
            v-model="mode"
            :legend="t('watch.mode')"
            orientation="horizontal"
            :items="modeOptions"
          />
          <ScheduleFields
            v-if="mode !== 'instant'"
            v-model:day="digestDay"
            v-model:hour="digestHour"
            v-model:time-zone="digestTimeZone"
            :with-day="mode === 'weekly'"
            id-prefix="digest"
            class="sm:max-w-2xl"
          />
        </div>
        <fieldset class="mt-4">
          <legend class="text-sm font-medium">
            {{ t('watch.channels') }}
          </legend>
          <p
            v-if="channels && !channels.length"
            class="mt-1 text-sm text-(--ui-text-muted)"
          >
            {{ t('watch.noChannels') }}
            <NuxtLink
              :to="localePath('/app/channels')"
              class="underline"
            >{{ t('app.addChannel') }}</NuxtLink>
          </p>
          <ul class="mt-2 space-y-3">
            <li
              v-for="c in channels ?? []"
              :key="c.id"
            >
              <UCheckbox
                :model-value="channelIds.includes(c.id)"
                :label="c.name"
                :description="`${t(`channel.types.${c.type}`)}${c.disabledAt ? ` - ${t('channel.disabled')}` : ''}`"
                @update:model-value="(v) => channelIds = v ? [...channelIds, c.id] : channelIds.filter(id => id !== c.id)"
              />
              <ChannelRouteEditor
                v-if="channelIds.includes(c.id) && routes[c.id]"
                v-model="routes[c.id]!"
                :channel-type="c.type"
                :triage-off="aiTriage === 'off'"
                :channel-template="c.template"
                :channel-id="c.id"
                class="mt-2 sm:ml-7"
              />
            </li>
          </ul>
        </fieldset>
      </section>
    </fieldset>

    <div
      v-if="!readonly"
      class="flex flex-wrap gap-3"
    >
      <UButton
        type="submit"
        :loading="saving"
      >
        {{ t('watch.save') }}
      </UButton>
      <template v-if="initial?.id">
        <UButton
          v-if="!confirmDelete"
          color="neutral"
          variant="outline"
          @click="confirmDelete = true"
        >
          {{ t('watch.delete') }}
        </UButton>
        <UButton
          v-else
          color="error"
          @click="remove"
        >
          {{ t('watch.confirmDelete') }}
        </UButton>
      </template>
    </div>

    <section
      aria-labelledby="preview-title"
      aria-live="polite"
    >
      <h2
        id="preview-title"
        class="text-lg font-semibold"
      >
        {{ t('watch.previewTitle') }}
      </h2>
      <p class="mt-1 text-sm text-(--ui-text-muted)">
        <template v-if="previewLoading">
          {{ t('common.loading') }}
        </template>
        <template v-else-if="preview">
          {{ t('watch.previewCount', { count: preview.total }) }}
        </template>
        <template v-else>
          {{ t('watch.previewEmpty') }}
        </template>
      </p>
      <CveTable
        v-if="preview?.items.length"
        class="mt-3"
        variant="compact"
        :caption="t('watch.previewTitle')"
        :items="preview.items.slice(0, 25)"
      />
    </section>
  </form>
</template>
