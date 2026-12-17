<script setup lang="ts">
import { suggestionsFor } from '~~/shared/aliases'
import { maxModuleLength, maxModules, osNames, profileFacts, profileSize } from '~~/shared/profile'
import type { OsName, WatchProfile } from '~~/shared/profile'
import { completeConditions } from '~~/shared/routes'
import type { ChannelRoute } from '~~/shared/routes'
import { unknownPlaceholders } from '~~/shared/template'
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
}

export interface WatchModel {
  id?: string
  // Set by an AI agent or the API; shown here, never sent back, so saving keeps it.
  key?: string | null
  name: string
  enabled: boolean
  rules: WatchRule[]
  filters: WatchFilters
  mode: 'instant' | 'daily'
  digestHour: number
  channelIds: string[]
  routes?: ChannelRoute[]
  profile?: WatchProfile
  aiTriage?: AiTriage
}

const props = defineProps<{ initial?: WatchModel, initialTerm?: string }>()
const { t } = useI18n()
const localePath = useLocalePath()
const toast = useToast()

const { data: channels } = await useFetch('/api/channels')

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
    case 'product': return r.product.trim().length >= 2 ? { type: 'product', product: r.product.trim(), ...(r.vendor.trim() ? { vendor: r.vendor.trim() } : {}), ...withVersions } : null
    case 'package': return r.name.trim() ? { type: 'package', ecosystem: r.ecosystem, name: r.name.trim(), ...withVersions } : null
  }
}

const name = ref(props.initial?.name ?? '')
const enabled = ref(props.initial?.enabled ?? true)
const rules = ref<EditableRule[]>((props.initial?.rules ?? []).map(toEditable))
const filters = reactive<WatchFilters>({ ...defaultFilters, ...props.initial?.filters })
const excludeText = ref(filters.exclude.join(', '))
const mode = ref<'instant' | 'daily'>(props.initial?.mode ?? 'instant')
const digestHour = ref(props.initial?.digestHour ?? 7)
const channelIds = ref<string[]>(props.initial?.channelIds ?? [])
// One draft per channel, so unticking and ticking a channel again keeps what was typed.
const routes = reactive<Record<string, RouteDraft>>({})
for (const route of props.initial?.routes ?? []) routes[route.channelId] = { conditions: route.conditions, template: route.template ?? '' }
for (const c of channels.value ?? []) routes[c.id] ??= { conditions: [], template: '' }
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
if (!props.initial && channels.value) channelIds.value = channels.value.filter(c => !c.disabledAt).map(c => c.id)

const typeOptions = computed(() => [
  { label: t('rule.keyword'), value: 'keyword' },
  { label: t('rule.product'), value: 'product' },
  { label: t('rule.package'), value: 'package' },
  { label: t('rule.repo'), value: 'repo' },
])
const ecosystemOptions = ecosystems.map(e => ({ label: e, value: e }))
const cvssOptions = computed(() => [
  { label: t('filter.anyScore'), value: -1 },
  { label: '4.0+', value: 4 },
  { label: '7.0+', value: 7 },
  { label: '9.0+', value: 9 },
])
const epssOptions = computed(() => [
  { label: t('filter.anyEpss'), value: -1 },
  { label: '1%+', value: 0.01 },
  { label: '10%+', value: 0.1 },
  { label: '50%+', value: 0.5 },
])
const triageOptions = computed(() => aiTriageModes.map(mode => ({ label: t(triageNames[mode]), value: mode })))
const answerOptions = computed(() => [
  { label: t('profile.unset'), value: 'unset' },
  { label: t('profile.yes'), value: 'yes' },
  { label: t('profile.no'), value: 'no' },
])
const osOptions = computed(() => osNames.map(os => ({ label: t(`profile.os.${os}`), value: os })))
const hourOptions = Array.from({ length: 24 }, (_, h) => ({ label: `${String(h).padStart(2, '0')}:00 UTC`, value: h }))

const minCvss = computed({
  get: () => filters.minCvss ?? -1,
  set: (v: number) => { filters.minCvss = v < 0 ? null : v },
})
const minEpss = computed({
  get: () => filters.minEpss ?? -1,
  set: (v: number) => { filters.minEpss = v < 0 ? null : v },
})

const cleanRules = computed(() => rules.value.map(toRule).filter((r): r is WatchRule => r !== null))
const cleanFilters = computed<WatchFilters>(() => ({
  ...filters,
  exclude: excludeText.value.split(',').map(s => s.trim()).filter(s => s.length >= 2).slice(0, 50),
}))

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

function addRule(rule: WatchRule) {
  const key = JSON.stringify(rule)
  if (cleanRules.value.some(r => JSON.stringify(r) === key)) return
  rules.value.push(toEditable(rule))
}

function addQuick() {
  const term = quickTerm.value.trim()
  if (term.length < 2) return
  addRule({ type: 'keyword', value: term })
  suggestions.value = suggestionsFor(term).filter(s => !(s.type === 'keyword' && s.value.toLowerCase() === term.toLowerCase()))
  quickTerm.value = ''
}

const hasVersionRules = computed(() => rules.value.some(r => r.type === 'product' || r.type === 'package'))

function describe(rule: WatchRule): string {
  switch (rule.type) {
    case 'keyword': return `${t('rule.keyword')}: ${rule.value}`
    case 'product': return `${t('rule.product')}: ${rule.vendor ? `${rule.vendor} / ` : ''}${rule.product}`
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
  return conditions.length || template ? [{ channelId, conditions, template: template || null }] : []
}))
const badRoute = computed(() => channelIds.value.some(channelId => unknownPlaceholders(routes[channelId]?.template ?? '').length > 0))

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

// Each part of the form is its own framed panel on the page fill, so the form reads as
// a set of grouped fields instead of one long sheet.
const panel = 'rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4 sm:p-6'
</script>

<template>
  <form
    class="space-y-6"
    @submit.prevent="save"
  >
    <section
      class="grid items-start gap-4 sm:grid-cols-[1fr_auto]"
      :class="panel"
    >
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
      :class="panel"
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

      <ul class="mt-4 space-y-3">
        <li
          v-for="(r, index) in rules"
          :key="r.key"
          class="grid items-start gap-2 sm:grid-cols-[9rem_1fr_1fr_auto]"
        >
          <USelect
            v-model="r.type"
            :items="typeOptions"
            :aria-label="t('rule.type')"
          />
          <template v-if="r.type === 'keyword'">
            <UInput
              v-model="r.value"
              class="sm:col-span-2"
              :aria-label="t('rule.keyword')"
              :placeholder="t('rule.keywordPlaceholder')"
            />
          </template>
          <template v-else-if="r.type === 'repo'">
            <UInput
              v-model="r.value"
              class="sm:col-span-2"
              :aria-label="t('rule.repo')"
              placeholder="keycloak/keycloak"
            />
          </template>
          <template v-else-if="r.type === 'product'">
            <UInput
              v-model="r.vendor"
              :aria-label="t('rule.vendor')"
              :placeholder="t('rule.vendorPlaceholder')"
            />
            <UInput
              v-model="r.product"
              :aria-label="t('rule.product')"
              :placeholder="t('rule.productPlaceholder')"
            />
          </template>
          <template v-else>
            <USelect
              v-model="r.ecosystem"
              :items="ecosystemOptions"
              :aria-label="t('rule.ecosystem')"
            />
            <UInput
              v-model="r.name"
              :aria-label="t('rule.packageName')"
              placeholder="lodash"
            />
          </template>
          <UInput
            v-if="r.type === 'product' || r.type === 'package'"
            v-model="r.versions"
            class="sm:col-span-2 sm:col-start-2 sm:row-start-2"
            :aria-label="t('rule.versions')"
            :placeholder="t('rule.versionsPlaceholder')"
          />
          <UButton
            class="sm:col-start-4 sm:row-start-1"
            color="neutral"
            variant="ghost"
            icon="i-lucide-x"
            :aria-label="t('rule.remove')"
            @click="rules.splice(index, 1)"
          />
        </li>
      </ul>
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
        @click="rules.push(toEditable({ type: 'keyword', value: '' }))"
      >
        {{ t('watch.addRow') }}
      </UButton>
    </section>

    <section
      aria-labelledby="filters-title"
      :class="panel"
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
          <USelect
            v-model="minCvss"
            :items="cvssOptions"
            class="w-full"
          />
        </UFormField>
        <UFormField
          :label="t('filter.minEpss')"
          name="minEpss"
          :help="t('filter.minEpssHelp')"
        >
          <USelect
            v-model="minEpss"
            :items="epssOptions"
            class="w-full"
          />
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
    </section>

    <section
      aria-labelledby="triage-title"
      :class="panel"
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
      :class="panel"
    >
      <h2
        id="delivery-title"
        class="text-lg font-semibold"
      >
        {{ t('watch.deliveryTitle') }}
      </h2>
      <div class="mt-4 grid items-start gap-4 sm:grid-cols-2">
        <URadioGroup
          v-model="mode"
          :legend="t('watch.mode')"
          :items="[{ label: t('watch.modeInstant'), value: 'instant' }, { label: t('watch.modeDaily'), value: 'daily' }]"
        />
        <UFormField
          v-if="mode === 'daily'"
          :label="t('watch.digestHour')"
          name="digestHour"
        >
          <USelect
            v-model="digestHour"
            :items="hourOptions"
            class="w-full"
          />
        </UFormField>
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
              class="mt-2 sm:ml-7"
            />
          </li>
        </ul>
      </fieldset>
    </section>

    <div class="flex flex-wrap gap-3">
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
