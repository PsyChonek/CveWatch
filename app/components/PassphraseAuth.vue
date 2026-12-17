<script setup lang="ts">
import { normalizePassphrase, passphraseWordCount, passphraseWords } from '~~/shared/passphrase'

type Step = 'idle' | 'signin' | 'warn' | 'show' | 'confirm'

const { t } = useI18n()
const localePath = useLocalePath()
const { fetch: refreshSession } = useUserSession()

// A model so the login page can hide the other sign-in options while a passphrase flow runs.
const step = defineModel<Step>('step', { default: 'idle' })
const heading = ref<HTMLElement | null>(null)
const entry = ref('')
const error = ref('')
const busy = ref(false)
const understood = ref(false)
const saved = ref(false)
const copied = ref(false)
// Only in memory, never in storage: gone on reload, which then needs a new phrase.
const phrase = ref('')

const words = computed(() => phrase.value.split(' '))
const entered = computed(() => passphraseWords(entry.value).length)

async function go(next: Step) {
  step.value = next
  error.value = ''
  await nextTick()
  heading.value?.focus()
}

function startSignIn() {
  entry.value = ''
  go('signin')
}

function startSignUp() {
  understood.value = false
  saved.value = false
  phrase.value = ''
  go('warn')
}

function statusOf(e: unknown): number | undefined {
  return (e as { statusCode?: number })?.statusCode
}

async function finish() {
  await refreshSession()
  await navigateTo(localePath('/app'))
}

async function signIn() {
  if (entered.value !== passphraseWordCount) {
    error.value = t('login.passphrase.wordCount', { count: passphraseWordCount })
    return
  }
  busy.value = true
  error.value = ''
  try {
    await $fetch('/api/auth/passphrase/login', { method: 'POST', body: { phrase: entry.value } })
    await finish()
  }
  catch (e) {
    const status = statusOf(e)
    error.value = status === 400
      ? t('login.passphrase.invalid')
      : status === 401
        ? t('login.passphrase.unknown')
        : status === 403
          ? t('login.suspended')
          : status === 429 ? t('login.passphrase.tooMany') : t('login.failed')
  }
  finally {
    busy.value = false
  }
}

async function createPhrase() {
  busy.value = true
  error.value = ''
  try {
    const result = await $fetch('/api/auth/passphrase/new', { method: 'POST' })
    phrase.value = result.phrase
    saved.value = false
    copied.value = false
    await go('show')
  }
  catch {
    error.value = t('login.failed')
  }
  finally {
    busy.value = false
  }
}

async function copyPhrase() {
  try {
    await navigator.clipboard.writeText(phrase.value)
    copied.value = true
  }
  catch {
    copied.value = false
  }
}

function toConfirm() {
  entry.value = ''
  go('confirm')
}

async function confirm() {
  if (normalizePassphrase(entry.value) !== phrase.value) {
    error.value = t('login.passphrase.mismatch')
    return
  }
  busy.value = true
  error.value = ''
  try {
    await $fetch('/api/auth/passphrase/register', { method: 'POST', body: { phrase: entry.value } })
    phrase.value = ''
    await finish()
  }
  catch (e) {
    const status = statusOf(e)
    if (status === 410) {
      // The pending phrase is gone (new session, another tab): start over.
      await go('warn')
      error.value = t('login.passphrase.expired')
      return
    }
    error.value = status === 400 ? t('login.passphrase.mismatch') : t('login.failed')
  }
  finally {
    busy.value = false
  }
}
</script>

<template>
  <div>
    <div
      v-if="step === 'idle'"
      class="flex flex-col gap-3"
    >
      <UButton
        size="lg"
        block
        color="neutral"
        variant="outline"
        icon="i-lucide-key-round"
        @click="startSignIn"
      >
        {{ t('login.passphrase.signIn') }}
      </UButton>
      <UButton
        size="lg"
        block
        color="neutral"
        variant="ghost"
        @click="startSignUp"
      >
        {{ t('login.passphrase.create') }}
      </UButton>
    </div>

    <form
      v-else-if="step === 'signin'"
      class="flex flex-col gap-3"
      @submit.prevent="signIn"
    >
      <h2
        ref="heading"
        tabindex="-1"
        class="text-lg font-semibold outline-none"
      >
        {{ t('login.passphrase.signInTitle') }}
      </h2>
      <UFormField
        :label="t('login.passphrase.entryLabel')"
        name="phrase"
        :help="t('login.passphrase.entryHelp', { count: entered, total: passphraseWordCount })"
      >
        <UTextarea
          v-model="entry"
          class="w-full font-mono"
          :rows="3"
          autocomplete="off"
          autocapitalize="off"
          autocorrect="off"
          spellcheck="false"
        />
      </UFormField>
      <p
        v-if="error"
        role="alert"
        class="text-sm text-red-700 dark:text-red-400"
      >
        {{ error }}
      </p>
      <div class="flex gap-2">
        <UButton
          type="submit"
          :loading="busy"
        >
          {{ t('login.passphrase.submit') }}
        </UButton>
        <UButton
          color="neutral"
          variant="ghost"
          @click="go('idle')"
        >
          {{ t('login.passphrase.back') }}
        </UButton>
      </div>
    </form>

    <form
      v-else-if="step === 'warn'"
      class="flex flex-col gap-3"
      @submit.prevent="createPhrase"
    >
      <h2
        ref="heading"
        tabindex="-1"
        class="text-lg font-semibold outline-none"
      >
        {{ t('login.passphrase.warnTitle') }}
      </h2>
      <UAlert
        color="warning"
        variant="subtle"
        icon="i-lucide-triangle-alert"
        :title="t('login.passphrase.warnHeadline')"
        :ui="{ title: 'text-(--ui-text-highlighted)', description: 'text-(--ui-text)' }"
      >
        <template #description>
          <ul class="mt-1 list-disc space-y-1 pl-4">
            <li>{{ t('login.passphrase.warnNoRecovery') }}</li>
            <li>{{ t('login.passphrase.warnNoEmail') }}</li>
            <li>{{ t('login.passphrase.warnAnyone') }}</li>
          </ul>
        </template>
      </UAlert>
      <UCheckbox
        v-model="understood"
        :label="t('login.passphrase.warnAccept')"
      />
      <p
        v-if="error"
        role="alert"
        class="text-sm text-red-700 dark:text-red-400"
      >
        {{ error }}
      </p>
      <div class="flex gap-2">
        <UButton
          type="submit"
          :disabled="!understood"
          :loading="busy"
        >
          {{ t('login.passphrase.warnContinue') }}
        </UButton>
        <UButton
          color="neutral"
          variant="ghost"
          @click="go('idle')"
        >
          {{ t('login.passphrase.back') }}
        </UButton>
      </div>
    </form>

    <div
      v-else-if="step === 'show'"
      class="flex flex-col gap-3"
    >
      <h2
        ref="heading"
        tabindex="-1"
        class="text-lg font-semibold outline-none"
      >
        {{ t('login.passphrase.showTitle') }}
      </h2>
      <p class="text-sm text-(--ui-text-muted)">
        {{ t('login.passphrase.showBody') }}
      </p>
      <ol
        class="grid grid-cols-2 gap-2 sm:grid-cols-3"
        :aria-label="t('login.passphrase.showTitle')"
      >
        <li
          v-for="(word, i) in words"
          :key="i"
          class="flex items-baseline gap-2 rounded-md border border-(--ui-border) px-2 py-1.5 font-mono text-sm"
        >
          <span
            class="w-5 text-right text-xs text-(--ui-text-muted)"
            aria-hidden="true"
          >{{ i + 1 }}</span>
          <span>{{ word }}</span>
        </li>
      </ol>
      <div>
        <UButton
          color="neutral"
          variant="outline"
          size="sm"
          :icon="copied ? 'i-lucide-check' : 'i-lucide-copy'"
          @click="copyPhrase"
        >
          {{ copied ? t('login.passphrase.copied') : t('login.passphrase.copy') }}
        </UButton>
        <span
          class="sr-only"
          aria-live="polite"
        >{{ copied ? t('login.passphrase.copied') : '' }}</span>
      </div>
      <UCheckbox
        v-model="saved"
        :label="t('login.passphrase.showAccept')"
      />
      <div class="flex gap-2">
        <UButton
          :disabled="!saved"
          @click="toConfirm"
        >
          {{ t('login.passphrase.showContinue') }}
        </UButton>
        <UButton
          color="neutral"
          variant="ghost"
          @click="go('idle')"
        >
          {{ t('login.passphrase.cancel') }}
        </UButton>
      </div>
    </div>

    <form
      v-else
      class="flex flex-col gap-3"
      @submit.prevent="confirm"
    >
      <h2
        ref="heading"
        tabindex="-1"
        class="text-lg font-semibold outline-none"
      >
        {{ t('login.passphrase.confirmTitle') }}
      </h2>
      <p class="text-sm text-(--ui-text-muted)">
        {{ t('login.passphrase.confirmBody') }}
      </p>
      <UFormField
        :label="t('login.passphrase.entryLabel')"
        name="phrase"
        :help="t('login.passphrase.entryHelp', { count: entered, total: passphraseWordCount })"
      >
        <UTextarea
          v-model="entry"
          class="w-full font-mono"
          :rows="3"
          autocomplete="off"
          autocapitalize="off"
          autocorrect="off"
          spellcheck="false"
        />
      </UFormField>
      <p
        v-if="error"
        role="alert"
        class="text-sm text-red-700 dark:text-red-400"
      >
        {{ error }}
      </p>
      <div class="flex flex-wrap gap-2">
        <UButton
          type="submit"
          :disabled="entered !== passphraseWordCount"
          :loading="busy"
        >
          {{ t('login.passphrase.confirmSubmit') }}
        </UButton>
        <UButton
          color="neutral"
          variant="ghost"
          @click="go('show')"
        >
          {{ t('login.passphrase.showAgain') }}
        </UButton>
      </div>
    </form>
  </div>
</template>
