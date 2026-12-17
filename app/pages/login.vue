<script setup lang="ts">
const { t } = useI18n()
const route = useRoute()
const localePath = useLocalePath()
const { loggedIn } = useUserSession()
useSeoMeta({ title: () => t('login.metaTitle'), robots: 'noindex' })

if (loggedIn.value) await navigateTo(localePath('/app'))

const { data: providers } = await useFetch('/api/auth/providers')
const failed = computed(() => Boolean(route.query.error))
const suspended = computed(() => route.query.error === 'suspended')
const hasProviders = computed(() => Boolean(providers.value?.github || providers.value?.dev))
const passphraseStep = ref<'idle' | 'signin' | 'warn' | 'show' | 'confirm'>('idle')
</script>

<template>
  <div class="mx-auto max-w-md sm:pt-6">
    <div class="form-panel">
      <div class="text-center">
        <img
          src="/favicon.svg"
          alt=""
          width="40"
          height="40"
          class="mx-auto rounded-lg dark:ring-1 dark:ring-(--ui-border-accented)"
        >
        <h1 class="mt-4 text-2xl font-semibold tracking-tight">
          {{ t('login.title') }}
        </h1>
        <p class="mt-2 text-sm text-(--ui-text-muted)">
          {{ t('login.lead') }}
        </p>
      </div>

      <p
        v-if="failed"
        role="alert"
        class="mt-5 rounded-(--ui-radius) bg-red-50 px-3 py-2 text-sm text-red-700 dark:bg-red-950/40 dark:text-red-400"
      >
        {{ suspended ? t('login.suspended') : t('login.failed') }}
      </p>

      <div class="mt-6">
        <template v-if="hasProviders && passphraseStep === 'idle'">
          <div class="flex flex-col gap-3">
            <UButton
              v-if="providers?.github"
              href="/auth/github"
              external
              size="lg"
              block
              icon="i-simple-icons-github"
            >
              {{ t('login.github') }}
            </UButton>
            <UButton
              v-if="providers?.dev"
              href="/auth/dev?name=alice"
              external
              size="lg"
              block
              color="neutral"
              variant="subtle"
            >
              Dev login (alice)
            </UButton>
          </div>
          <USeparator
            :label="t('login.or')"
            class="my-5"
            :ui="{ label: 'text-xs text-(--ui-text-muted)' }"
          />
        </template>
        <PassphraseAuth v-model:step="passphraseStep" />
      </div>

      <i18n-t
        keypath="login.legal"
        tag="p"
        scope="global"
        class="mt-6 border-t border-(--ui-border) pt-4 text-center text-xs leading-relaxed text-(--ui-text-muted)"
      >
        <template #terms>
          <NuxtLink
            :to="localePath('/terms')"
            class="underline underline-offset-2 hover:text-(--ui-text-highlighted)"
          >{{ t('login.termsLink') }}</NuxtLink>
        </template>
        <template #privacy>
          <NuxtLink
            :to="localePath('/privacy')"
            class="underline underline-offset-2 hover:text-(--ui-text-highlighted)"
          >{{ t('login.privacyLink') }}</NuxtLink>
        </template>
      </i18n-t>
    </div>
  </div>
</template>
