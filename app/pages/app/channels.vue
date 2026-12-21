<script setup lang="ts">
import { hourLabel, localTimeZone, weekdayName } from '~~/shared/schedule'
import { checkinProblems } from '~~/shared/checkin'
import { templateProblems } from '~~/shared/template'

definePageMeta({ middleware: 'auth' })
const { t, locale } = useI18n()
const toast = useToast()
const config = useRuntimeConfig()
const { dateTime } = useFormat()
const team = useTeam()
const canWrite = computed(() => team.allows('write'))
useSeoMeta({ title: () => t('channel.title'), robots: 'noindex' })

// Lazy: the page and its add form show at once, the list fills in.
const { data: channels, refresh, status } = await useFetch('/api/channels', { lazy: true })
const loading = computed(() => !channels.value && status.value === 'pending')

type WebhookType = 'slack' | 'discord' | 'teams' | 'webhook'
const form = reactive({ type: 'slack' as WebhookType, name: '', url: '', heartbeat: true })
const typeOptions = computed(() => (['slack', 'discord', 'teams', 'webhook'] as const).map(v => ({ label: t(`channel.types.${v}`), value: v })))
const adding = ref(false)
const createdSecret = ref<string | null>(null)
const telegramName = ref('Telegram')
const telegramGroup = ref(false)
const telegramLink = ref<string | null>(null)
const telegramEnabled = computed(() => Boolean(config.public.telegramBotUsername))
const testing = ref<string | null>(null)

function errorText(err: unknown): string | undefined {
  return (err as { data?: { statusMessage?: string } }).data?.statusMessage
}

async function add() {
  adding.value = true
  createdSecret.value = null
  try {
    // The check-in starts on Monday 08:00 in the browser's zone; the list below changes it.
    const res = await $fetch<{ signingSecret: string | null }>('/api/channels', { method: 'POST', body: { ...form, name: form.name || t(`channel.types.${form.type}`), heartbeatTimeZone: localTimeZone() } })
    createdSecret.value = res.signingSecret
    form.url = ''
    form.name = ''
    toast.add({ title: t('channel.added'), color: 'success' })
    await refresh()
  }
  catch (err) {
    toast.add({ title: t('channel.addFailed'), description: errorText(err), color: 'error' })
  }
  finally {
    adding.value = false
  }
}

async function connectTelegram() {
  try {
    const res = await $fetch<{ url: string }>('/api/telegram/link', { method: 'POST', body: { name: telegramName.value || 'Telegram', group: telegramGroup.value } })
    telegramLink.value = res.url
  }
  catch (err) {
    toast.add({ title: t('channel.addFailed'), description: errorText(err), color: 'error' })
  }
}

async function test(id: string) {
  testing.value = id
  try {
    const res = await $fetch<{ ok: boolean, error: string | null }>(`/api/channels/${id}/test`, { method: 'POST' })
    toast.add(res.ok ? { title: t('channel.testOk'), color: 'success' } : { title: t('channel.testFailed'), description: res.error ?? undefined, color: 'error' })
    await refresh()
  }
  finally {
    testing.value = null
  }
}

async function patch(id: string, body: Record<string, unknown>) {
  await $fetch(`/api/channels/${id}`, { method: 'PATCH', body })
  await refresh()
}

// Each field of the check-in schedule saves on its own, like the switches.
async function patchSchedule(id: string, body: Record<string, unknown>) {
  try {
    await patch(id, body)
  }
  catch (err) {
    toast.add({ title: t('channel.scheduleFailed'), description: errorText(err), color: 'error' })
  }
}

function scheduleText(c: { heartbeatDay: number, heartbeatHour: number, heartbeatTimeZone: string }) {
  return t('channel.scheduleAt', { day: weekdayName(c.heartbeatDay, locale.value), time: hourLabel(c.heartbeatHour), zone: c.heartbeatTimeZone })
}

// The default message text of each channel, edited in place and saved on its own.
const templates = reactive<Record<string, string>>({})
watch(channels, (list) => {
  for (const c of list ?? []) templates[c.id] ??= c.template ?? ''
}, { immediate: true })
const savingTemplate = ref<string | null>(null)
const templateBad = (id: string) => templateProblems(templates[id] ?? '').length > 0
const templateChanged = (c: { id: string, template: string | null }) => (templates[c.id] ?? '').trim() !== (c.template ?? '')

async function saveTemplate(id: string) {
  savingTemplate.value = id
  try {
    await patch(id, { template: templates[id]?.trim() || null })
    toast.add({ title: t('channel.templateSaved'), color: 'success' })
  }
  catch (err) {
    toast.add({ title: t('channel.templateFailed'), description: errorText(err), color: 'error' })
  }
  finally {
    savingTemplate.value = null
  }
}

// The weekly check-in text of each channel, edited and saved like the default text.
const checkins = reactive<Record<string, string>>({})
watch(channels, (list) => {
  for (const c of list ?? []) checkins[c.id] ??= c.checkinTemplate ?? ''
}, { immediate: true })
const savingCheckin = ref<string | null>(null)
const checkinBad = (id: string) => checkinProblems(checkins[id] ?? '').length > 0
const checkinChanged = (c: { id: string, checkinTemplate: string | null }) => (checkins[c.id] ?? '').trim() !== (c.checkinTemplate ?? '')

async function saveCheckin(id: string) {
  savingCheckin.value = id
  try {
    await patch(id, { checkinTemplate: checkins[id]?.trim() || null })
    toast.add({ title: t('checkin.saved'), color: 'success' })
  }
  catch (err) {
    toast.add({ title: t('checkin.failed'), description: errorText(err), color: 'error' })
  }
  finally {
    savingCheckin.value = null
  }
}

async function remove(id: string) {
  await $fetch(`/api/channels/${id}`, { method: 'DELETE' })
  toast.add({ title: t('channel.removed') })
  await refresh()
}
</script>

<template>
  <div>
    <AppNav />
    <h1 class="text-2xl font-semibold tracking-tight">
      {{ t('channel.title') }}
    </h1>
    <p class="mt-1 text-(--ui-text-muted)">
      {{ t('channel.lead') }}
    </p>
    <ViewerNotice
      v-if="!canWrite"
      class="mt-4"
    />

    <div
      v-if="loading"
      class="form-panel mt-6 py-0 sm:py-0"
    >
      <SkeletonList
        :rows="2"
        plain
      />
    </div>
    <ul
      v-else-if="channels?.length"
      class="form-panel mt-6 divide-y divide-(--ui-border) py-0 sm:py-0"
    >
      <li
        v-for="c in channels"
        :key="c.id"
        class="flex flex-wrap items-center gap-x-6 gap-y-2 py-3"
      >
        <div class="min-w-0 flex-1">
          <p class="flex flex-wrap items-baseline gap-x-2 font-medium">
            {{ c.name }}
            <span class="text-sm font-normal text-(--ui-text-muted)">{{ t(`channel.types.${c.type}`) }}</span>
          </p>
          <p class="font-mono text-xs text-(--ui-text-muted)">
            {{ c.hint }}
          </p>
          <p
            v-if="c.disabledAt"
            class="sev-critical text-sm"
            style="color: var(--sev)"
          >
            {{ t('channel.disabledBecause', { error: c.lastError ?? '' }) }}
          </p>
          <p
            v-else-if="c.lastSuccessAt"
            class="text-xs text-(--ui-text-dimmed)"
          >
            {{ t('channel.lastSuccess', { when: dateTime(c.lastSuccessAt) }) }}
          </p>
        </div>
        <USwitch
          :model-value="c.heartbeat"
          :label="t('channel.heartbeat')"
          :disabled="!canWrite"
          @update:model-value="(v) => patch(c.id, { heartbeat: v })"
        />
        <USwitch
          v-if="c.type !== 'webhook'"
          :model-value="c.groupAlerts"
          :label="t('channel.groupAlerts')"
          :title="t('channel.groupAlertsHelp')"
          :disabled="!canWrite"
          @update:model-value="(v) => patch(c.id, { groupAlerts: v })"
        />
        <div
          v-if="canWrite"
          class="flex gap-2"
        >
          <UButton
            v-if="c.disabledAt"
            size="sm"
            color="neutral"
            variant="outline"
            @click="patch(c.id, { enable: true })"
          >
            {{ t('channel.enable') }}
          </UButton>
          <UButton
            size="sm"
            color="neutral"
            variant="outline"
            :loading="testing === c.id"
            @click="test(c.id)"
          >
            {{ t('channel.test') }}
          </UButton>
          <UButton
            size="sm"
            color="neutral"
            variant="ghost"
            @click="remove(c.id)"
          >
            {{ t('channel.remove') }}
          </UButton>
        </div>
        <details
          v-if="c.heartbeat"
          class="w-full rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg)"
        >
          <summary class="flex cursor-pointer flex-wrap items-baseline gap-x-3 px-3 py-2 text-sm">
            <span class="font-medium">{{ t('channel.scheduleTitle') }}</span>
            <span class="text-(--ui-text-muted)">{{ scheduleText(c) }}</span>
          </summary>
          <div class="border-t border-(--ui-border) p-3">
            <ScheduleFields
              :day="c.heartbeatDay"
              :hour="c.heartbeatHour"
              :time-zone="c.heartbeatTimeZone"
              with-day
              :disabled="!canWrite"
              :id-prefix="`heartbeat-${c.id}`"
              class="sm:max-w-2xl"
              @update:day="(v) => patchSchedule(c.id, { heartbeatDay: v })"
              @update:hour="(v) => patchSchedule(c.id, { heartbeatHour: v })"
              @update:time-zone="(v) => patchSchedule(c.id, { heartbeatTimeZone: v })"
            />
          </div>
        </details>
        <details
          v-if="c.heartbeat && (canWrite || c.checkinTemplate)"
          class="w-full rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg)"
        >
          <summary class="flex cursor-pointer flex-wrap items-baseline gap-x-3 px-3 py-2 text-sm">
            <span class="font-medium">{{ t('checkin.title') }}</span>
            <span class="text-(--ui-text-muted)">{{ c.checkinTemplate ? t('checkin.custom') : t('checkin.builtIn') }}</span>
          </summary>
          <div class="space-y-4 border-t border-(--ui-border) p-3">
            <p class="text-sm text-(--ui-text-muted)">
              {{ t('checkin.help') }}
            </p>
            <CheckinTemplateField
              v-if="checkins[c.id] !== undefined"
              v-model="checkins[c.id]!"
              :channel-type="c.type"
              :send-channel-id="canWrite && !c.disabledAt ? c.id : undefined"
            />
            <UButton
              v-if="canWrite"
              size="sm"
              :loading="savingCheckin === c.id"
              :disabled="checkinBad(c.id) || !checkinChanged(c)"
              @click="saveCheckin(c.id)"
            >
              {{ t('checkin.save') }}
            </UButton>
          </div>
        </details>
        <details
          v-if="canWrite || c.template"
          class="w-full rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg)"
        >
          <summary class="flex cursor-pointer flex-wrap items-baseline gap-x-3 px-3 py-2 text-sm">
            <span class="font-medium">{{ t('channel.templateTitle') }}</span>
            <span class="text-(--ui-text-muted)">{{ c.template ? t('channel.templateSet') : t('channel.templateNone') }}</span>
          </summary>
          <div class="space-y-4 border-t border-(--ui-border) p-3">
            <p class="text-sm text-(--ui-text-muted)">
              {{ t('channel.templateHelp') }}
            </p>
            <TemplateField
              v-if="templates[c.id] !== undefined"
              v-model="templates[c.id]!"
              :channel-type="c.type"
              :label="t('route.textTitle')"
              :test-channel-id="canWrite && !c.disabledAt ? c.id : undefined"
            />
            <UButton
              v-if="canWrite"
              size="sm"
              :loading="savingTemplate === c.id"
              :disabled="templateBad(c.id) || !templateChanged(c)"
              @click="saveTemplate(c.id)"
            >
              {{ t('channel.templateSave') }}
            </UButton>
          </div>
        </details>
      </li>
    </ul>

    <section
      v-if="canWrite"
      aria-labelledby="add-title"
      class="form-panel mt-6"
    >
      <h2
        id="add-title"
        class="text-lg font-semibold"
      >
        {{ t('channel.addTitle') }}
      </h2>
      <form
        class="mt-4 grid items-start gap-4 sm:grid-cols-[10rem_1fr]"
        @submit.prevent="add"
      >
        <UFormField
          :label="t('channel.type')"
          name="type"
        >
          <USelect
            v-model="form.type"
            :items="typeOptions"
            class="w-full"
          />
        </UFormField>
        <UFormField
          :label="t('channel.name')"
          name="name"
        >
          <UInput
            v-model="form.name"
            class="w-full"
            maxlength="80"
            :placeholder="t(`channel.types.${form.type}`)"
          />
        </UFormField>
        <UFormField
          :label="t('channel.url')"
          name="url"
          class="sm:col-span-2"
          :help="t(`channel.urlHelp.${form.type}`)"
          required
        >
          <UInput
            v-model="form.url"
            type="url"
            class="w-full"
            autocomplete="off"
            required
          />
        </UFormField>
        <div class="sm:col-span-2">
          <UCheckbox
            v-model="form.heartbeat"
            :label="t('channel.heartbeat')"
            :description="t('channel.heartbeatHelp')"
          />
        </div>
        <div class="sm:col-span-2">
          <UButton
            type="submit"
            :loading="adding"
          >
            {{ t('channel.add') }}
          </UButton>
        </div>
      </form>
      <div
        v-if="createdSecret"
        role="status"
        class="mt-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg) p-4 text-sm"
      >
        <p class="font-medium">
          {{ t('channel.secretTitle') }}
        </p>
        <p class="text-(--ui-text-muted)">
          {{ t('channel.secretBody') }}
        </p>
        <code class="mt-2 block font-mono text-xs break-all">{{ createdSecret }}</code>
        <a
          href="https://github.com/PsyChonek/CveWatch/blob/main/docs/webhooks.md"
          class="mt-2 inline-block underline underline-offset-2 hover:text-(--ui-text-highlighted)"
        >{{ t('channel.verifyLink') }}</a>
      </div>
    </section>

    <section
      v-if="telegramEnabled"
      aria-labelledby="telegram-title"
      class="form-panel mt-6"
    >
      <h2
        id="telegram-title"
        class="text-lg font-semibold"
      >
        {{ t('channel.telegramTitle') }}
      </h2>
      <p class="mt-1 text-sm text-(--ui-text-muted)">
        {{ t('channel.telegramBody') }}
      </p>
      <div class="mt-4 grid items-start gap-4 sm:grid-cols-[1fr_auto_auto]">
        <UFormField
          :label="t('channel.name')"
          name="telegramName"
        >
          <UInput
            v-model="telegramName"
            class="w-full"
            maxlength="80"
          />
        </UFormField>
        <div class="flex min-h-[2.25rem] items-center sm:mt-6">
          <UCheckbox
            v-model="telegramGroup"
            :label="t('channel.telegramGroup')"
          />
        </div>
        <div class="sm:pt-6">
          <UButton @click="connectTelegram">
            {{ t('channel.telegramConnect') }}
          </UButton>
        </div>
      </div>
      <p
        v-if="telegramLink"
        role="status"
        class="mt-3 text-sm"
      >
        {{ t('channel.telegramOpen') }}
        <a
          :href="telegramLink"
          target="_blank"
          rel="noopener"
          class="font-mono underline break-all"
        >{{ telegramLink }}</a>
      </p>
    </section>
  </div>
</template>
