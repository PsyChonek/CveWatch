<script setup lang="ts">
import { defaultFilters } from '~~/shared/types'
import type { CveListItem } from '~/components/CveList.vue'

const { t } = useI18n()
const localePath = useLocalePath()

useSeoMeta({
  title: () => t('home.metaTitle'),
  description: () => t('home.metaDescription'),
  ogTitle: () => t('home.metaTitle'),
  ogDescription: () => t('home.metaDescription'),
  ogType: 'website',
  twitterCard: 'summary',
})

const stack = ref('Keycloak, IIS, nginx')
const preview = ref<{ total: number, items: CveListItem[] } | null>(null)
const previewError = ref(false)
const loading = ref(false)

async function runPreview() {
  const rules = stackToRules(stack.value)
  if (!rules.length) return
  loading.value = true
  previewError.value = false
  try {
    preview.value = await $fetch('/api/watches/preview', {
      method: 'POST',
      body: { rules, filters: { ...defaultFilters, minCvss: 7 }, days: 30 },
    })
  }
  catch {
    previewError.value = true
  }
  finally {
    loading.value = false
  }
}

const { data: latest } = await useFetch('/api/cves', { query: { severity: 'CRITICAL' } })
const { data: kev } = await useFetch('/api/cves', { query: { kev: '1' } })
</script>

<template>
  <div class="space-y-14">
    <section class="max-w-3xl">
      <h1 class="text-3xl font-semibold tracking-tight text-balance sm:text-4xl">
        {{ t('home.title') }}
      </h1>
      <p class="mt-4 text-lg text-(--ui-text-muted)">
        {{ t('home.lead') }}
      </p>
      <div class="mt-6 flex flex-wrap gap-3">
        <UButton
          :to="localePath('/login')"
          size="lg"
        >
          {{ t('home.cta') }}
        </UButton>
        <UButton
          :to="localePath('/cve')"
          size="lg"
          color="neutral"
          variant="outline"
        >
          {{ t('home.browse') }}
        </UButton>
      </div>
    </section>

    <section aria-labelledby="try-title">
      <h2
        id="try-title"
        class="text-xl font-semibold"
      >
        {{ t('home.tryTitle') }}
      </h2>
      <p class="mt-1 text-sm text-(--ui-text-muted)">
        {{ t('home.tryHint') }}
      </p>
      <form
        class="mt-4 grid items-start gap-3 sm:grid-cols-[1fr_auto]"
        @submit.prevent="runPreview"
      >
        <UFormField
          :label="t('home.stackLabel')"
          name="stack"
          :help="t('home.stackHelp')"
        >
          <UInput
            v-model="stack"
            size="lg"
            class="w-full"
            autocomplete="off"
          />
        </UFormField>
        <div class="sm:pt-6">
          <UButton
            type="submit"
            size="lg"
            :loading="loading"
          >
            {{ t('home.tryButton') }}
          </UButton>
        </div>
      </form>
      <div
        aria-live="polite"
        class="mt-4"
      >
        <p
          v-if="previewError"
          class="text-sm text-red-700"
        >
          {{ t('common.error') }}
        </p>
        <template v-else-if="preview">
          <p class="mb-3 text-sm">
            {{ t('home.tryResult', { count: preview.total }) }}
          </p>
          <CveList :items="preview.items.slice(0, 8)" />
          <p class="mt-3 text-sm">
            <NuxtLink
              :to="localePath('/login')"
              class="underline underline-offset-4"
            >{{ t('home.tryCta') }}</NuxtLink>
          </p>
        </template>
      </div>
    </section>

    <section
      aria-labelledby="why-title"
      class="max-w-3xl"
    >
      <h2
        id="why-title"
        class="text-xl font-semibold"
      >
        {{ t('home.whyTitle') }}
      </h2>
      <div class="mt-3 space-y-3 text-(--ui-text-muted)">
        <p>{{ t('home.why1') }}</p>
        <p>{{ t('home.why2') }}</p>
        <p>{{ t('home.why3') }}</p>
      </div>
    </section>

    <section
      v-if="kev?.items.length"
      aria-labelledby="kev-title"
    >
      <div class="mb-3 flex items-baseline justify-between gap-4">
        <h2
          id="kev-title"
          class="text-xl font-semibold"
        >
          {{ t('home.kevTitle') }}
        </h2>
        <NuxtLink
          :to="localePath('/kev')"
          class="text-sm underline underline-offset-4"
        >{{ t('common.seeAll') }}</NuxtLink>
      </div>
      <CveList :items="kev.items.slice(0, 5)" />
    </section>

    <section
      v-if="latest?.items.length"
      aria-labelledby="latest-title"
    >
      <div class="mb-3 flex items-baseline justify-between gap-4">
        <h2
          id="latest-title"
          class="text-xl font-semibold"
        >
          {{ t('home.latestTitle') }}
        </h2>
        <NuxtLink
          :to="localePath('/cve')"
          class="text-sm underline underline-offset-4"
        >{{ t('common.seeAll') }}</NuxtLink>
      </div>
      <CveList :items="latest.items.slice(0, 8)" />
    </section>
  </div>
</template>
