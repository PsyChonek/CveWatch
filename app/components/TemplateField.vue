<script setup lang="ts">
import { previewSpans } from '~~/shared/message-preview'
import type { PreviewStyle } from '~~/shared/message-preview'
import { identityEscaping, maxTemplateLength, renderTemplate, templateProblems, templateSampleIds, templateSamples, templateSectionNames, templateVariableNames } from '~~/shared/template'
import type { TemplateEscaping, TemplateSampleId } from '~~/shared/template'
import { presetTemplate, templatePresetIds } from '~~/shared/template-presets'
import type { TemplatePresetId } from '~~/shared/template-presets'
import type { ChannelType } from '~~/shared/types'

// A message template with its presets, variables, checks and a live preview. Used for a
// watch's text per channel (ChannelRouteEditor) and for a channel's default text.
const text = defineModel<string>({ required: true })
// `fallback`: the text used while this one is empty (a watch falls back to the channel's
// default). Shown in the preview so the user sees what will really go out.
// `testChannelId`: offer a button that sends a sample CVE with this text to that channel.
const props = defineProps<{ channelType: ChannelType, label: string, fallback?: string | null, testChannelId?: string }>()
const { t } = useI18n()
const toast = useToast()
const id = useId()

const area = useTemplateRef<{ textareaRef: HTMLTextAreaElement | null }>('area')

const problemText = computed(() => {
  const problems = templateProblems(text.value).map((p) => {
    switch (p.code) {
      case 'unknownPlaceholder': return t('route.unknownPlaceholder', { names: p.names.map(n => `{{${n}}}`).join(', ') })
      case 'unknownSection': return t('route.unknownSection', { names: p.names.join(', ') })
      case 'unclosedSection': return t('route.unclosedSection', { name: `{{#${p.names[0]}}}` })
      case 'strayClose': return t('route.strayClose', { name: `{{/${p.names[0]}}}` })
      case 'nestedSection': return t('route.nestedSection', { flag: p.names[0], close: `{{/${p.names[0]}}}` })
    }
  })
  return problems.length ? problems.join(' ') : undefined
})

const usesFallback = computed(() => !text.value.trim() && Boolean(props.fallback?.trim()))
// Chat channels turn {{link}} into a link on the CVE id; the preview shows the id.
const previewEscaping: TemplateEscaping = { ...identityEscaping, link: (_url, label) => label }
// Which sample alert the preview and the test message use, so sections that are off for
// a KEV entry ({{^kev}}, the other severities) can be checked too.
const sample = ref<TemplateSampleId>('kev')
const sampleItems = computed(() => templateSampleIds.map(value => ({ value, label: t(`route.sample.${value}`) })))
const preview = computed(() => renderTemplate((usesFallback.value ? props.fallback! : text.value).trim(), templateSamples[sample.value], props.channelType === 'webhook' ? identityEscaping : previewEscaping))
// Styled like the channel shows it, as elements rather than HTML.
const previewText = computed(() => previewSpans(preview.value, props.channelType))
const spanTags: Record<PreviewStyle | 'plain', string> = { plain: 'span', bold: 'strong', italic: 'em', strike: 's', code: 'code' }

const help = computed(() => {
  if (props.channelType === 'webhook') return t('route.textHelpWebhook')
  if (props.channelType === 'slack') return t('route.textHelpSlack', { link: '{{link}}' })
  return `${t('route.textHelp')} ${t('route.textHelpLink', { link: '{{link}}' })}`
})
const sectionsHelp = computed(() => t('route.sectionsHelp', { open: '{{#kev}}', close: '{{/kev}}', inverse: '{{^kev}}', names: templateSectionNames.join(', ') }))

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

function applyPreset(presetId: TemplatePresetId) {
  const current = text.value
  replaced.value = current.trim() && !templatePresetIds.some(p => presetTemplate(p, props.channelType) === current) ? current : null
  preset.value = presetId
  text.value = presetTemplate(presetId, props.channelType)
}

function edit(value: string) {
  preset.value = undefined
  replaced.value = null
  text.value = value
}

function restoreReplaced() {
  if (replaced.value === null) return
  preset.value = undefined
  text.value = replaced.value
  replaced.value = null
  nextTick(() => area.value?.textareaRef?.focus())
}

const testing = ref(false)
async function sendTest() {
  if (!props.testChannelId) return
  testing.value = true
  try {
    const template = (usesFallback.value ? props.fallback! : text.value).trim() || null
    const res = await $fetch<{ ok: boolean, error: string | null }>(`/api/channels/${props.testChannelId}/test`, { method: 'POST', body: { template, sample: sample.value } })
    toast.add(res.ok ? { title: t('channel.testOk'), color: 'success' } : { title: t('channel.testFailed'), description: res.error ?? undefined, color: 'error' })
  }
  catch (err) {
    toast.add({ title: t('channel.testFailed'), description: (err as { data?: { statusMessage?: string } }).data?.statusMessage, color: 'error' })
  }
  finally {
    testing.value = false
  }
}

// At the cursor when the textarea is reachable, at the end otherwise.
function insert(name: string) {
  const token = `{{${name}}}`
  const current = text.value
  const el = area.value?.textareaRef
  const start = el?.selectionStart ?? current.length
  const end = el?.selectionEnd ?? start
  edit((current.slice(0, start) + token + current.slice(end)).slice(0, maxTemplateLength))
  nextTick(() => {
    el?.focus()
    el?.setSelectionRange(start + token.length, start + token.length)
  })
}
</script>

<template>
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
      :label="props.label"
      :name="`${id}-template`"
      :help="help"
      :error="problemText"
    >
      <UTextarea
        ref="area"
        :model-value="text"
        class="w-full"
        :rows="3"
        :maxlength="maxTemplateLength"
        :placeholder="usesFallback ? t('route.fallbackPlaceholder') : undefined"
        autoresize
        @update:model-value="(v: string) => edit(v)"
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
    <p class="mt-2 text-sm text-(--ui-text-muted)">
      <span class="font-medium">{{ t('route.sections') }}:</span> {{ sectionsHelp }}
    </p>
    <div
      class="mt-3"
      aria-live="polite"
    >
      <div class="flex flex-wrap items-center gap-2">
        <p class="text-sm font-medium">
          {{ t(usesFallback ? 'route.previewFallback' : 'route.preview', { channel: t(`channel.types.${props.channelType}`) }) }}
        </p>
        <USelect
          v-model="sample"
          :items="sampleItems"
          :aria-label="t('route.sample.label')"
          size="xs"
          class="w-full sm:w-64"
        />
      </div>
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
      <UButton
        v-if="props.testChannelId"
        class="mt-2"
        size="xs"
        color="neutral"
        variant="outline"
        icon="i-lucide-send"
        :loading="testing"
        :disabled="Boolean(problemText)"
        @click="sendTest"
      >
        {{ t('route.sendTest') }}
      </UButton>
    </div>
  </div>
</template>
