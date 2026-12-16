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
</script>

<template>
  <div class="mx-auto max-w-sm">
    <h1 class="text-2xl font-semibold tracking-tight">
      {{ t('login.title') }}
    </h1>
    <p class="mt-2 text-(--ui-text-muted)">
      {{ t('login.lead') }}
    </p>
    <p
      v-if="failed"
      role="alert"
      class="mt-4 text-sm text-red-700"
    >
      {{ suspended ? t('login.suspended') : t('login.failed') }}
    </p>
    <div
      v-if="providers?.github || providers?.google || providers?.dev"
      class="mt-6 flex flex-col gap-3"
    >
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
        v-if="providers?.google"
        href="/auth/google"
        external
        size="lg"
        block
        color="neutral"
        variant="outline"
        icon="i-simple-icons-google"
      >
        {{ t('login.google') }}
      </UButton>
      <UButton
        v-if="providers?.dev"
        href="/auth/dev?name=alice"
        external
        size="lg"
        block
        color="neutral"
        variant="soft"
      >
        Dev login (alice)
      </UButton>
    </div>
    <p
      v-if="providers?.github || providers?.google || providers?.dev"
      class="my-6 text-center text-xs text-(--ui-text-muted)"
    >
      {{ t('login.or') }}
    </p>
    <PassphraseAuth />
    <p class="mt-8 text-xs text-(--ui-text-muted)">
      {{ t('login.legalPrefix') }}
      <NuxtLink
        :to="localePath('/terms')"
        class="underline"
      >{{ t('footer.terms') }}</NuxtLink>
      {{ t('login.and') }}
      <NuxtLink
        :to="localePath('/privacy')"
        class="underline"
      >{{ t('footer.privacy') }}</NuxtLink>.
    </p>
  </div>
</template>
