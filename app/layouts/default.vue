<script setup lang="ts">
const { t, locale, locales, setLocale } = useI18n()
const localePath = useLocalePath()
const { loggedIn } = useUserSession()
const route = useRoute()
const head = useLocaleHead()
const config = useRuntimeConfig()

useHead(() => ({
  htmlAttrs: { lang: head.value.htmlAttrs?.lang },
  link: [...(head.value.link ?? [])],
  meta: [...(head.value.meta ?? [])],
}))

const nav = computed(() => [
  { to: localePath('/cve'), label: t('nav.feed') },
  { to: localePath('/kev'), label: t('nav.kev') },
  { to: localePath('/status'), label: t('nav.status') },
])

const otherLocale = computed(() => locales.value.find(l => l.code !== locale.value))
const mainId = 'main'

// Move focus to the page content on navigation, for screen reader users.
watch(() => route.fullPath, () => {
  nextTick(() => document.getElementById(mainId)?.focus({ preventScroll: true }))
})

const analyticsSrc = config.public.analytics.src
</script>

<template>
  <div class="flex min-h-dvh flex-col">
    <a
      :href="`#${mainId}`"
      class="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-50 focus:rounded-sm focus:bg-(--ui-bg-elevated) focus:px-3 focus:py-2"
    >{{ t('a11y.skip') }}</a>
    <header class="border-b border-(--ui-border)">
      <div class="mx-auto flex max-w-5xl flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3">
        <NuxtLink
          :to="localePath('/')"
          class="flex items-center gap-2 font-semibold tracking-tight"
        >
          <img
            src="/favicon.svg"
            alt=""
            width="24"
            height="24"
          >
          CveWatch
        </NuxtLink>
        <nav
          :aria-label="t('nav.main')"
          class="flex gap-4 text-sm"
        >
          <NuxtLink
            v-for="item in nav"
            :key="item.to"
            :to="item.to"
            class="text-(--ui-text-muted) hover:text-(--ui-text)"
            active-class="!text-(--ui-text) underline underline-offset-4"
          >
            {{ item.label }}
          </NuxtLink>
        </nav>
        <div class="ml-auto flex items-center gap-3 text-sm">
          <button
            v-if="otherLocale"
            type="button"
            class="text-(--ui-text-muted) hover:text-(--ui-text)"
            :lang="otherLocale.code"
            @click="setLocale(otherLocale.code)"
          >
            {{ otherLocale.name }}
          </button>
          <UButton
            v-if="loggedIn"
            :to="localePath('/app')"
            size="sm"
          >
            {{ t('nav.dashboard') }}
          </UButton>
          <UButton
            v-else
            :to="localePath('/login')"
            size="sm"
          >
            {{ t('nav.signIn') }}
          </UButton>
        </div>
      </div>
    </header>

    <main
      :id="mainId"
      tabindex="-1"
      class="mx-auto w-full max-w-5xl flex-1 px-4 py-8 outline-none"
    >
      <slot />
    </main>

    <footer class="border-t border-(--ui-border) text-sm text-(--ui-text-muted)">
      <div class="mx-auto flex max-w-5xl flex-wrap gap-x-5 gap-y-2 px-4 py-6">
        <span>{{ t('footer.sources') }}</span>
        <NuxtLink
          :to="localePath('/status')"
          class="hover:text-(--ui-text)"
        >{{ t('nav.status') }}</NuxtLink>
        <NuxtLink
          :to="localePath('/privacy')"
          class="hover:text-(--ui-text)"
        >{{ t('footer.privacy') }}</NuxtLink>
        <NuxtLink
          :to="localePath('/terms')"
          class="hover:text-(--ui-text)"
        >{{ t('footer.terms') }}</NuxtLink>
        <a
          href="https://github.com/PsyChonek/CveWatch"
          class="hover:text-(--ui-text)"
        >GitHub</a>
      </div>
    </footer>
    <ConsentBanner v-if="analyticsSrc" />
  </div>
</template>
