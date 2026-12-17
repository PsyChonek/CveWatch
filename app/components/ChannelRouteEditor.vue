<script setup lang="ts">
import type { Condition, ConditionMatch } from '~~/shared/conditions'
import { previewSpans } from '~~/shared/message-preview'
import type { PreviewStyle } from '~~/shared/message-preview'
import { completeConditions } from '~~/shared/routes'
import { maxTemplateLength, renderTemplate, sampleTemplateItem, templateVariableNames, unknownPlaceholders } from '~~/shared/template'
import { presetTemplate, templatePresetIds } from '~~/shared/template-presets'
import type { TemplatePresetId } from '~~/shared/template-presets'
import type { ChannelType } from '~~/shared/types'

// The optional part of a watch's channel link: which alerts go to this channel and how
// its message reads. Closed by default, so a simple watch stays simple.
export interface RouteDraft {
  conditions: Condition[]
  // "all" (the default) or "any"; only offered with two or more conditions.
  match: ConditionMatch
  template: string
}

const draft = defineModel<RouteDraft>({ required: true })
// `triageOff`: the watch has the relevance check off, so a condition on the verdict has
// nothing to read and always passes.
const props = defineProps<{ channelType: ChannelType, triageOff?: boolean }>()
const { t } = useI18n()
const id = useId()

const area = useTemplateRef<{ textareaRef: HTMLTextAreaElement | null }>('area')

const conditionCount = computed(() => completeConditions(draft.value.conditions).length)
const matchItems = computed(() => [
  { value: 'all' as const, label: t('route.matchAll') },
  { value: 'any' as const, label: t('route.matchAny') },
])
const verdictIgnored = computed(() => props.triageOff === true && completeConditions(draft.value.conditions).some(c => c.field === 'verdict'))

function setMatch(match: ConditionMatch) {
  draft.value = { ...draft.value, match }
}

const summary = computed(() => {
  const parts: string[] = []
  const count = conditionCount.value
  if (count) parts.push(t(count > 1 && draft.value.match === 'any' ? 'route.summaryConditionsAny' : 'route.summaryConditions', { count }))
  if (draft.value.template.trim()) parts.push(t('route.summaryText'))
  return parts.length ? parts.join(', ') : t('route.summaryAll')
})

const unknown = computed(() => unknownPlaceholders(draft.value.template))
const unknownText = computed(() => (unknown.value.length ? t('route.unknownPlaceholder', { names: unknown.value.map(n => `{{${n}}}`).join(', ') }) : undefined))
const preview = computed(() => renderTemplate(draft.value.template.trim(), sampleTemplateItem))
// Styled like the channel shows it, as elements rather than HTML.
const previewText = computed(() => previewSpans(preview.value, props.channelType))
const spanTags: Record<PreviewStyle | 'plain', string> = { plain: 'span', bold: 'strong', italic: 'em', strike: 's', code: 'code' }

function setTemplate(template: string) {
  draft.value = { ...draft.value, template }
}

// The preset the text was filled from, until the user edits it. Clearing it on edit lets
// the same preset be picked again to start over.
const preset = ref<TemplatePresetId>()
// The text a preset replaced, so picking one never loses the user's own text for good.
const replaced = ref<string | null>(null)

const presetItems = computed(() => templatePresetIds.map(value => ({
  value,
  label: t(`route.preset.${value}.name`),
  description: t(`route.preset.${value}.description`),
})))

function applyPreset(id: TemplatePresetId) {
  const current = draft.value.template
  replaced.value = current.trim() && !templatePresetIds.some(p => presetTemplate(p, props.channelType) === current) ? current : null
  preset.value = id
  setTemplate(presetTemplate(id, props.channelType))
}

function editTemplate(template: string) {
  preset.value = undefined
  replaced.value = null
  setTemplate(template)
}

function restoreReplaced() {
  if (replaced.value === null) return
  preset.value = undefined
  setTemplate(replaced.value)
  replaced.value = null
  nextTick(() => area.value?.textareaRef?.focus())
}

// At the cursor when the textarea is reachable, at the end otherwise.
function insert(name: string) {
  const text = `{{${name}}}`
  const current = draft.value.template
  const el = area.value?.textareaRef
  const start = el?.selectionStart ?? current.length
  const end = el?.selectionEnd ?? start
  editTemplate((current.slice(0, start) + text + current.slice(end)).slice(0, maxTemplateLength))
  nextTick(() => {
    el?.focus()
    el?.setSelectionRange(start + text.length, start + text.length)
  })
}
</script>

<template>
  <details class="rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg)">
    <summary class="flex cursor-pointer flex-wrap items-baseline gap-x-3 px-3 py-2 text-sm">
      <span class="font-medium">{{ t('route.summary') }}</span>
      <span class="text-(--ui-text-muted)">{{ summary }}</span>
    </summary>
    <div class="space-y-6 border-t border-(--ui-border) p-3">
      <div>
        <h3 class="text-sm font-medium">
          {{ t('route.conditionsTitle') }}
        </h3>
        <ConditionRows
          v-model="draft.conditions"
          class="mt-2"
          :label="t('route.conditionsTitle')"
        />
        <p class="mt-2 text-sm text-(--ui-text-muted)">
          {{ t('route.conditionsHelp') }}
        </p>
        <UFormField
          v-if="conditionCount > 1"
          :label="t('route.matchLabel')"
          :name="`${id}-match`"
          :help="t('route.matchHelp')"
          class="mt-3 max-w-sm"
        >
          <USelect
            :model-value="draft.match"
            :items="matchItems"
            class="w-full"
            @update:model-value="(v: ConditionMatch) => setMatch(v)"
          />
        </UFormField>
        <UAlert
          v-if="verdictIgnored"
          class="mt-3"
          color="warning"
          variant="subtle"
          icon="i-lucide-info"
          :description="t('route.verdictOffHint')"
        />
      </div>

      <div>
        <UFormField
          :label="t('route.presetLabel')"
          :name="`${id}-preset`"
          :help="t('route.presetHelp')"
          class="max-w-sm"
        >
          <USelect
            :model-value="preset"
            :items="presetItems"
            :placeholder="t('route.presetPlaceholder')"
            class="w-full"
            @update:model-value="(v: TemplatePresetId) => applyPreset(v)"
          />
        </UFormField>
        <div
          aria-live="polite"
          class="mb-4 mt-2"
        >
          <UButton
            v-if="replaced !== null"
            size="xs"
            color="neutral"
            variant="outline"
            icon="i-lucide-undo-2"
            @click="restoreReplaced"
          >
            {{ t('route.presetUndo') }}
          </UButton>
        </div>
        <UFormField
          :label="t('route.textTitle')"
          :name="`${id}-template`"
          :help="props.channelType === 'webhook' ? t('route.textHelpWebhook') : t('route.textHelp')"
          :error="unknownText"
        >
          <UTextarea
            ref="area"
            :model-value="draft.template"
            class="w-full"
            :rows="3"
            :maxlength="maxTemplateLength"
            autoresize
            @update:model-value="(v: string) => editTemplate(v)"
          />
        </UFormField>
        <div
          class="mt-2 flex flex-wrap items-center gap-2"
          role="group"
          :aria-label="t('route.variables')"
        >
          <span class="text-sm text-(--ui-text-muted)">{{ t('route.variables') }}:</span>
          <UButton
            v-for="name in templateVariableNames"
            :key="name"
            size="xs"
            color="neutral"
            variant="outline"
            class="font-mono"
            :aria-label="t('route.insertVariable', { name })"
            @click="insert(name)"
          >
            {{ name }}
          </UButton>
        </div>
        <div
          class="mt-3"
          aria-live="polite"
        >
          <p class="text-sm font-medium">
            {{ t('route.preview', { channel: t(`channel.types.${props.channelType}`) }) }}
          </p>
          <div
            v-if="preview"
            class="mt-1 whitespace-pre-wrap break-words border border-(--ui-border) bg-(--ui-bg) p-3 text-sm"
          >
            <component
              :is="spanTags[span.style ?? 'plain']"
              v-for="(span, index) in previewText"
              :key="index"
              :class="span.style === 'code' ? 'rounded-sm bg-(--ui-bg-elevated) px-1 font-mono text-[0.85em]' : undefined"
            >
              {{ span.text }}
            </component>
          </div>
          <p
            v-else
            class="mt-1 text-sm text-(--ui-text-muted)"
          >
            {{ t('route.previewDefault') }}
          </p>
        </div>
      </div>
    </div>
  </details>
</template>
