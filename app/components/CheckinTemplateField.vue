<script setup lang="ts">
import { checkinProblems, checkinSampleIds, checkinSamples, checkinSectionNames, checkinStyle, checkinStyleIds, checkinVariableNames, renderCheckin, tidyCheckin } from '~~/shared/checkin'
import type { CheckinSampleId, CheckinStyleId } from '~~/shared/checkin'
import { previewSpans } from '~~/shared/message-preview'
import type { PreviewStyle } from '~~/shared/message-preview'
import { identityEscaping, maxTemplateLength } from '~~/shared/template'
import type { TemplateEscaping } from '~~/shared/template'
import type { ChannelType } from '~~/shared/types'

// The weekly check-in text of a channel: a style to start from, the variables and flags,
// a live preview on a sample week and a button that sends it now. Mirrors TemplateField,
// which does the same for alert texts.
const text = defineModel<string>({ required: true })
// `sendChannelId`: offer a button that sends the check-in with this text to that channel.
const props = defineProps<{ channelType: ChannelType, sendChannelId?: string }>()
const { t } = useI18n()
const toast = useToast()
const id = useId()

const area = useTemplateRef<{ textareaRef: HTMLTextAreaElement | null }>('area')

const problemText = computed(() => {
  const problems = checkinProblems(text.value).map((p) => {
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

const builtIn = computed(() => !text.value.trim())
const sample = ref<CheckinSampleId>('busy')
const sampleItems = computed(() => checkinSampleIds.map(value => ({ value, label: t(`checkin.sample.${value}`) })))
// Chat channels turn {{link}} into a link; the preview shows its label.
const previewEscaping: TemplateEscaping = { ...identityEscaping, link: (_url, label) => label }
const preview = computed(() => {
  const template = builtIn.value ? checkinStyle('plain', props.channelType) : text.value
  return tidyCheckin(renderCheckin(template, checkinSamples[sample.value], props.channelType === 'webhook' ? identityEscaping : previewEscaping))
})
const previewText = computed(() => previewSpans(preview.value, props.channelType))
const spanTags: Record<PreviewStyle | 'plain', string> = { plain: 'span', bold: 'strong', italic: 'em', strike: 's', code: 'code' }

const help = computed(() => (props.channelType === 'webhook' ? t('checkin.textHelpWebhook') : t('checkin.textHelp', { link: '{{link}}' })))
const sectionsHelp = computed(() => t('checkin.sectionsHelp', { open: '{{#quiet}}', close: '{{/quiet}}', inverse: '{{^quiet}}', names: checkinSectionNames.join(', ') }))

// The style the text was filled from, until the user edits it.
const style = ref<CheckinStyleId>()
const styleItems = computed(() => checkinStyleIds.map(value => ({
  value,
  label: t(`checkin.style.${value}.name`),
  description: t(`checkin.style.${value}.description`),
})))

function applyStyle(styleId: CheckinStyleId) {
  style.value = styleId
  text.value = checkinStyle(styleId, props.channelType)
}

function edit(value: string) {
  style.value = undefined
  text.value = value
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

const sending = ref(false)
async function sendNow() {
  if (!props.sendChannelId) return
  sending.value = true
  try {
    const res = await $fetch<{ ok: boolean, error: string | null }>(`/api/channels/${props.sendChannelId}/test-checkin`, { method: 'POST', body: { template: text.value.trim() || null } })
    toast.add(res.ok ? { title: t('checkin.sent'), color: 'success' } : { title: t('channel.testFailed'), description: res.error ?? undefined, color: 'error' })
  }
  catch (err) {
    toast.add({ title: t('channel.testFailed'), description: (err as { data?: { statusMessage?: string } }).data?.statusMessage, color: 'error' })
  }
  finally {
    sending.value = false
  }
}
</script>

<template>
  <div>
    <UFormField
      :label="t('checkin.styleLabel')"
      :name="`${id}-style`"
      :help="t('checkin.styleHelp')"
      class="mb-4 max-w-sm"
    >
      <USelect
        :model-value="style"
        :items="styleItems"
        :placeholder="t('checkin.stylePlaceholder')"
        class="w-full"
        @update:model-value="(v: CheckinStyleId) => applyStyle(v)"
      />
    </UFormField>
    <UFormField
      :label="t('checkin.text')"
      :name="`${id}-text`"
      :help="help"
      :error="problemText"
    >
      <UTextarea
        ref="area"
        :model-value="text"
        class="w-full font-mono text-sm"
        :rows="4"
        :maxlength="maxTemplateLength"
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
        v-for="name in checkinVariableNames"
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
          {{ t(builtIn ? 'checkin.previewBuiltIn' : 'checkin.preview', { channel: t(`channel.types.${props.channelType}`) }) }}
        </p>
        <USelect
          v-model="sample"
          :items="sampleItems"
          :aria-label="t('checkin.sample.label')"
          size="xs"
          class="w-full sm:w-64"
        />
      </div>
      <div class="mt-1 whitespace-pre-wrap break-words border border-(--ui-border) bg-(--ui-bg) p-3 text-sm">
        <component
          :is="spanTags[span.style ?? 'plain']"
          v-for="(span, index) in previewText"
          :key="index"
          :class="span.style === 'code' ? 'rounded-sm bg-(--ui-bg-elevated) px-1 font-mono text-[0.85em]' : undefined"
        >
          {{ span.text }}
        </component>
      </div>
      <div
        v-if="props.sendChannelId"
        class="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1"
      >
        <UButton
          size="xs"
          color="neutral"
          variant="outline"
          icon="i-lucide-send"
          :loading="sending"
          :disabled="Boolean(problemText)"
          @click="sendNow"
        >
          {{ t('checkin.sendNow') }}
        </UButton>
        <span class="text-xs text-(--ui-text-muted)">{{ t('checkin.sendNowHelp') }}</span>
      </div>
    </div>
  </div>
</template>
