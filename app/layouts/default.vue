<script setup lang="ts">
import { namedVulnsLicense, namedVulnsRepo } from '~~/shared/vuln-names'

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
  { to: localePath('/products'), label: t('nav.products') },
  { to: localePath('/stats'), label: t('nav.stats') },
  { to: localePath('/status'), label: t('nav.status') },
  { to: localePath('/guide'), label: t('nav.guide') },
])

const otherLocale = computed(() => locales.value.find(l => l.code !== locale.value))
const mainId = 'main'
const sourceRepo = 'https://github.com/PsyChonek/CveWatch'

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
      class="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-50 focus:rounded-(--ui-radius) focus:bg-(--ui-bg-elevated) focus:px-3 focus:py-2"
    >{{ t('a11y.skip') }}</a>
    <header class="sticky top-0 z-30 border-b border-(--ui-border) bg-(--ui-bg-elevated)/95 backdrop-blur">
      <div class="mx-auto flex max-w-6xl flex-wrap items-center gap-x-6 gap-y-1 px-4 py-2 sm:h-14 sm:flex-nowrap sm:py-0">
        <NuxtLink
          :to="localePath('/')"
          class="flex shrink-0 items-center gap-2 font-semibold tracking-tight text-(--ui-text-highlighted)"
        >
          <img
            src="/favicon.svg"
            alt=""
            width="24"
            height="24"
            class="rounded-md dark:ring-1 dark:ring-(--ui-border-accented)"
          >
          CVEWatch
        </NuxtLink>
        <nav
          :aria-label="t('nav.main')"
          class="order-last -mx-1.5 flex w-[calc(100%+0.75rem)] gap-0.5 overflow-x-auto text-sm sm:order-none sm:mx-0 sm:w-auto sm:gap-1 sm:overflow-visible"
        >
          <NuxtLink
            v-for="item in nav"
            :key="item.to"
            :to="item.to"
            class="shrink-0 rounded-(--ui-radius) px-1.5 py-1.5 whitespace-nowrap text-(--ui-text-muted) sm:px-2.5 hover:text-(--ui-text-highlighted)"
            active-class="bg-(--ui-bg-accented) font-medium !text-(--ui-text-highlighted)"
          >
            {{ item.label }}
          </NuxtLink>
        </nav>
        <div class="ml-auto flex shrink-0 items-center gap-1 text-sm">
          <UButton
            v-if="otherLocale"
            color="neutral"
            variant="ghost"
            :lang="otherLocale.code"
            :aria-label="otherLocale.name"
            @click="setLocale(otherLocale.code)"
          >
            {{ otherLocale.code.toUpperCase() }}
          </UButton>
          <UColorModeButton color="neutral" />
          <UButton
            v-if="loggedIn"
            :to="localePath('/app')"
            class="ml-1"
          >
            {{ t('nav.dashboard') }}
          </UButton>
          <UserMenu v-if="loggedIn" />
          <UButton
            v-else
            :to="localePath('/login')"
            class="ml-1"
          >
            {{ t('nav.signIn') }}
          </UButton>
        </div>
      </div>
    </header>

    <main
      :id="mainId"
      tabindex="-1"
      class="mx-auto w-full max-w-6xl flex-1 px-4 py-8 outline-none sm:py-10"
    >
      <slot />
    </main>

    <footer class="border-t border-(--ui-border) text-sm text-(--ui-text-muted)">
      <div class="mx-auto flex max-w-6xl flex-col gap-3 px-4 py-6">
        <div class="flex flex-col gap-2 lg:flex-row lg:items-center lg:justify-between">
          <div class="flex flex-wrap gap-x-5 gap-y-2">
            <!-- Attribution required by NOTICE (AGPL section 7(b)). Forks keep it. -->
            <i18n-t
              keypath="footer.author"
              tag="span"
              scope="global"
            >
              <template #project>
                <a
                  :href="sourceRepo"
                  class="hover:text-(--ui-text-highlighted) underline underline-offset-2"
                >CVEWatch</a>
              </template>
              <template #name>
                Daniel Vazač
              </template>
            </i18n-t>
            <a
              href="mailto:daniel.vazac@email.cz"
              class="hover:text-(--ui-text-highlighted)"
            >{{ t('footer.contact') }}: daniel.vazac@email.cz</a>
            <i18n-t
              keypath="footer.madeWith"
              tag="span"
              scope="global"
            >
              <template #clusto>
                <a
                  href="https://clusto.app"
                  class="hover:text-(--ui-text-highlighted) underline underline-offset-2"
                >Clusto</a>
              </template>
            </i18n-t>
          </div>
          <nav
            :aria-label="t('footer.nav')"
            class="flex flex-wrap gap-x-5 gap-y-2"
          >
            <NuxtLink
              :to="localePath('/status')"
              class="hover:text-(--ui-text-highlighted)"
            >{{ t('nav.status') }}</NuxtLink>
            <NuxtLink
              :to="localePath('/guide')"
              class="hover:text-(--ui-text-highlighted)"
            >{{ t('nav.guide') }}</NuxtLink>
            <NuxtLink
              :to="localePath('/privacy')"
              class="hover:text-(--ui-text-highlighted)"
            >{{ t('footer.privacy') }}</NuxtLink>
            <NuxtLink
              :to="localePath('/terms')"
              class="hover:text-(--ui-text-highlighted)"
            >{{ t('footer.terms') }}</NuxtLink>
            <a
              :href="sourceRepo"
              class="hover:text-(--ui-text-highlighted)"
            >{{ t('footer.source') }}</a>
          </nav>
        </div>
        <i18n-t
          keypath="footer.sources"
          tag="p"
          scope="global"
          class="text-xs"
        >
          <template #names>
            <a
              :href="namedVulnsRepo"
              class="hover:text-(--ui-text-highlighted) underline underline-offset-2"
            >{{ t('footer.namesDataset') }}</a>
            (<a
              :href="namedVulnsLicense"
              class="hover:text-(--ui-text-highlighted) underline underline-offset-2"
            >CC BY-SA 4.0</a>, {{ t('footer.adapted') }})
          </template>
        </i18n-t>
      </div>
    </footer>
    <ConsentBanner v-if="analyticsSrc" />
  </div>
</template>
