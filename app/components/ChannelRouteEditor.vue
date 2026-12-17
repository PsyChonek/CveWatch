<script setup lang="ts">
import type { Condition, ConditionMatch } from '~~/shared/conditions'
import { completeConditions } from '~~/shared/routes'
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
// nothing to read and always passes. `channelTemplate`: the channel's default text, used
// while this watch has none of its own.
const props = defineProps<{ channelId?: string, channelType: ChannelType, triageOff?: boolean, channelTemplate?: string | null }>()
const { t } = useI18n()
const id = useId()

const conditionCount = computed(() => completeConditions(draft.value.conditions).length)
const matchItems = computed(() => [
  { value: 'all' as const, label: t('route.matchAll') },
  { value: 'any' as const, label: t('route.matchAny') },
])
const verdictIgnored = computed(() => props.triageOff === true && completeConditions(draft.value.conditions).some(c => c.field === 'verdict'))

function setMatch(match: ConditionMatch) {
  draft.value = { ...draft.value, match }
}

const template = computed({
  get: () => draft.value.template,
  set: (value: string) => { draft.value = { ...draft.value, template: value } },
})

const summary = computed(() => {
  const parts: string[] = []
  const count = conditionCount.value
  if (count) parts.push(t(count > 1 && draft.value.match === 'any' ? 'route.summaryConditionsAny' : 'route.summaryConditions', { count }))
  if (draft.value.template.trim()) parts.push(t('route.summaryText'))
  else if (props.channelTemplate?.trim()) parts.push(t('route.summaryChannelText'))
  return parts.length ? parts.join(', ') : t('route.summaryAll')
})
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

      <TemplateField
        v-model="template"
        :channel-type="props.channelType"
        :label="t('route.textTitle')"
        :fallback="props.channelTemplate"
        :test-channel-id="props.channelId"
      />
    </div>
  </details>
</template>
