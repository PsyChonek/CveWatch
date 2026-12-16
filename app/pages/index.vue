<script setup lang="ts">
import { defaultFilters } from '~~/shared/types'
import type { CveListItem } from '~/components/CveTable.vue'

const { t } = useI18n()
const localePath = useLocalePath()
const { count, relative } = useFormat()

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

const [{ data: latest }, { data: kev }, { data: status }] = await Promise.all([
  useFetch('/api/cves', { key: 'home-critical', query: { severity: 'CRITICAL' } }),
  useFetch('/api/cves', { key: 'home-kev', query: { kev: '1' } }),
  useFetch('/api/status', { key: 'status' }),
])

// Fixed at render time so the server and the client print the same "x minutes ago".
const now = useState('home-now', () => Date.now())
const lastSync = computed(() => status.value?.sources.find(s => s.name === 'cvelist')?.lastSuccessAt ?? null)
const healthy = computed(() => status.value?.sources.every(s => !s.stale && !s.failing) ?? false)

const points = computed(() => [
  { icon: 'i-lucide-tags', title: t('home.point1Title'), body: t('home.point1') },
  { icon: 'i-lucide-timer', title: t('home.point2Title'), body: t('home.point2') },
  { icon: 'i-lucide-activity', title: t('home.point3Title'), body: t('home.point3') },
])
</script>

<template>
  <div class="space-y-14">
    <section class="grid items-start gap-8 lg:grid-cols-[1fr_26rem] lg:gap-12">
      <div class="lg:pt-4">
        <h1 class="text-4xl font-semibold tracking-tight text-balance text-(--ui-text-highlighted) sm:text-5xl">
          {{ t('home.title') }}
        </h1>
        <p class="mt-4 max-w-2xl text-lg text-(--ui-text-muted)">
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
      </div>

      <ContentPanel aria-labelledby="try-title">
        <h2
          id="try-title"
          class="font-semibold text-(--ui-text-highlighted)"
        >
          {{ t('home.tryTitle') }}
        </h2>
        <form
          class="mt-3 space-y-3"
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
          <UButton
            type="submit"
            size="lg"
            block
            :loading="loading"
          >
            {{ t('home.tryButton') }}
          </UButton>
        </form>
      </ContentPanel>
    </section>

    <dl
      v-if="status"
      class="grid grid-cols-2 gap-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4 sm:grid-cols-4"
    >
      <StatTile
        :label="t('home.statTracked')"
        :value="count(status.counts?.total)"
      />
      <StatTile
        :label="t('home.statDay')"
        :value="count(status.counts?.last24h)"
      />
      <StatTile
        :label="t('home.statKev')"
        :value="count(status.counts?.kev)"
      />
      <div class="min-w-0">
        <dt class="text-sm text-(--ui-text-muted)">
          {{ t('home.statSync') }}
        </dt>
        <dd class="mt-0.5 flex items-center gap-2 text-2xl font-semibold text-(--ui-text-highlighted)">
          <span
            class="size-2.5 rounded-full"
            :class="healthy ? 'bg-green-600' : 'bg-red-600'"
            aria-hidden="true"
          />
          <NuxtLink
            :to="localePath('/status')"
            class="truncate hover:underline"
          >{{ lastSync ? relative(lastSync, now) : '-' }}</NuxtLink>
        </dd>
      </div>
    </dl>

    <section
      v-if="preview || previewError"
      aria-labelledby="result-title"
      aria-live="polite"
    >
      <p
        v-if="previewError"
        role="alert"
        class="text-sm text-(--ui-error)"
      >
        {{ t('common.error') }}
      </p>
      <template v-else-if="preview">
        <SectionHeader
          id="result-title"
          :title="t('home.tryResult', { count: preview.total })"
          :to="localePath('/login')"
          :link-label="t('home.tryCta')"
        />
        <CveTable
          v-if="preview.items.length"
          variant="compact"
          :caption="t('home.tryTitle')"
          :items="preview.items.slice(0, 8)"
        />
        <EmptyState
          v-else
          icon="i-lucide-shield-check"
          :text="t('home.tryNone')"
        />
      </template>
    </section>

    <section
      aria-labelledby="why-title"
    >
      <h2
        id="why-title"
        class="sr-only"
      >
        {{ t('home.whyTitle') }}
      </h2>
      <ul class="grid gap-6 sm:grid-cols-3">
        <li
          v-for="p in points"
          :key="p.title"
          class="flex gap-3"
        >
          <span class="flex size-9 shrink-0 items-center justify-center rounded-(--ui-radius) bg-(--ui-bg-accented) text-(--ui-text-highlighted)">
            <UIcon
              :name="p.icon"
              class="size-5"
              aria-hidden="true"
            />
          </span>
          <div>
            <h3 class="font-semibold text-(--ui-text-highlighted)">
              {{ p.title }}
            </h3>
            <p class="mt-1 text-sm text-(--ui-text-muted)">
              {{ p.body }}
            </p>
          </div>
        </li>
      </ul>
    </section>

    <div class="grid gap-10 lg:grid-cols-2 lg:gap-8">
      <section
        v-if="kev?.items.length"
        aria-labelledby="kev-title"
        class="min-w-0"
      >
        <SectionHeader
          id="kev-title"
          :title="t('home.kevTitle')"
          :to="localePath('/kev')"
          :link-label="t('common.seeAll')"
        />
        <CveTable
          variant="compact"
          all-exploited
          :caption="t('home.kevTitle')"
          :items="kev.items.slice(0, 6)"
        />
      </section>
      <section
        v-if="latest?.items.length"
        aria-labelledby="latest-title"
        class="min-w-0"
      >
        <SectionHeader
          id="latest-title"
          :title="t('home.latestTitle')"
          :to="localePath({ path: '/cve', query: { severity: 'CRITICAL' } })"
          :link-label="t('common.seeAll')"
        />
        <CveTable
          variant="compact"
          :caption="t('home.latestTitle')"
          :items="latest.items.slice(0, 6)"
        />
      </section>
    </div>
  </div>
</template>
