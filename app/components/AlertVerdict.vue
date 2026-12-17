<script setup lang="ts">
import type { Feedback } from '~~/shared/triage'

// What the relevance check made of one alert in the watch history: the verdict, where the
// alert went, why, which facts the rule read, and a way to say the verdict was right or
// wrong. The answer is a label kept with the alert, nothing more.
export interface AlertVerdictModel {
  id: string
  triageStatus: 'none' | 'pending' | 'done' | 'timed_out'
  outcome: 'checking' | 'sent' | 'digest' | 'digest_sent' | 'not_sent'
  verdict: {
    value: 'relevant' | 'unsure' | 'not_relevant'
    reason: string
    reasonKey: string | null
    reasonParams: Record<string, string | number>
    facts: string[]
  } | null
  feedback: Feedback | null
}

const props = defineProps<{ alert: AlertVerdictModel }>()
const { t, te } = useI18n()
const toast = useToast()
const team = useTeam()
const canRate = computed(() => team.allows('write'))

const feedback = ref<Feedback | null>(props.alert.feedback)
const saving = ref(false)
watch(() => props.alert.feedback, value => (feedback.value = value))

const icons = { relevant: 'i-lucide-shield-alert', unsure: 'i-lucide-circle-help', not_relevant: 'i-lucide-shield-check' } as const

const chip = computed(() => {
  const { verdict, triageStatus } = props.alert
  if (verdict) return { icon: icons[verdict.value], text: t(`verdict.label.${verdict.value}`) }
  if (triageStatus === 'pending') return { icon: 'i-lucide-loader', text: t('alertVerdict.pending') }
  return { icon: 'i-lucide-circle-slash', text: t('alertVerdict.none') }
})

// The stored English reason is the fallback for a rule this build has no text for yet.
const reason = computed(() => {
  const { verdict } = props.alert
  if (!verdict) return props.alert.triageStatus === 'timed_out' ? t('alertVerdict.timedOut') : ''
  return verdict.reasonKey && te(verdict.reasonKey) ? t(verdict.reasonKey, verdict.reasonParams) : verdict.reason
})

const facts = computed(() => (props.alert.verdict?.facts ?? []).map(id => t(`profile.fact.${id.replace('.', '_')}.label`)))

async function rate(answer: Feedback) {
  // Pressing the active answer takes it back.
  const next = feedback.value === answer ? null : answer
  saving.value = true
  try {
    await $fetch(`/api/alerts/${props.alert.id}/feedback`, { method: 'POST', body: { feedback: next } })
    feedback.value = next
  }
  catch {
    toast.add({ title: t('alertVerdict.feedbackFailed'), color: 'error' })
  }
  finally {
    saving.value = false
  }
}
</script>

<template>
  <div class="space-y-1.5">
    <p class="flex flex-wrap items-center gap-x-2 gap-y-1">
      <span class="inline-flex h-6 items-center gap-1 rounded-(--ui-radius) border border-(--ui-border-accented) bg-(--ui-bg-muted) px-1.5 text-xs font-semibold whitespace-nowrap">
        <UIcon
          :name="chip.icon"
          class="size-3.5"
          aria-hidden="true"
        />
        {{ chip.text }}
      </span>
      <span class="text-(--ui-text-muted)">{{ t(`alertVerdict.outcome.${alert.outcome}`) }}</span>
    </p>
    <p
      v-if="reason"
      class="text-(--ui-text-muted)"
    >
      {{ reason }}
    </p>
    <p
      v-if="facts.length"
      class="text-(--ui-text-dimmed)"
    >
      {{ t('alertVerdict.basedOn') }}: {{ facts.join(', ') }}
    </p>
    <div
      v-if="alert.verdict && canRate"
      role="group"
      :aria-label="t('alertVerdict.feedbackTitle')"
      class="flex flex-wrap items-center gap-2 pt-0.5"
    >
      <span class="text-(--ui-text-muted)">{{ t('alertVerdict.feedbackTitle') }}</span>
      <div class="flex gap-2">
        <UButton
          size="sm"
          :color="feedback === 'correct' ? 'primary' : 'neutral'"
          :variant="feedback === 'correct' ? 'subtle' : 'outline'"
          icon="i-lucide-thumbs-up"
          :aria-pressed="feedback === 'correct'"
          :disabled="saving"
          @click="rate('correct')"
        >
          {{ t('alertVerdict.correct') }}
        </UButton>
        <UButton
          size="sm"
          :color="feedback === 'wrong' ? 'primary' : 'neutral'"
          :variant="feedback === 'wrong' ? 'subtle' : 'outline'"
          icon="i-lucide-thumbs-down"
          :aria-pressed="feedback === 'wrong'"
          :disabled="saving"
          @click="rate('wrong')"
        >
          {{ t('alertVerdict.wrong') }}
        </UButton>
      </div>
    </div>
  </div>
</template>
