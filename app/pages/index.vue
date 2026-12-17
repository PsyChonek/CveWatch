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

// Lazy: the server renders everything, a client navigation shows the page at once and
// fills the numbers and lists in as they arrive.
const [
  { data: latest, status: latestStatus },
  { data: kev, status: kevStatus },
  { data: status, status: statusStatus },
] = await Promise.all([
  useFetch('/api/cves', { key: 'home-critical', query: { severity: 'CRITICAL' }, lazy: true }),
  useFetch('/api/cves', { key: 'home-kev', query: { kev: '1' }, lazy: true }),
  useFetch('/api/status', { key: 'status', lazy: true }),
])
const latestLoading = computed(() => !latest.value && latestStatus.value === 'pending')
const kevLoading = computed(() => !kev.value && kevStatus.value === 'pending')
const statusLoading = computed(() => !status.value && statusStatus.value === 'pending')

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
      v-if="status || statusLoading"
      class="grid grid-cols-2 gap-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4 sm:grid-cols-4"
    >
      <StatTile
        :label="t('home.statTracked')"
        :value="status ? count(status.counts?.total) : undefined"
      />
      <StatTile
        :label="t('home.statDay')"
        :value="status ? count(status.counts?.last24h) : undefined"
      />
      <StatTile
        :label="t('home.statKev')"
        :value="status ? count(status.counts?.kev) : undefined"
      />
      <div class="min-w-0">
        <dt class="text-sm text-(--ui-text-muted)">
          {{ t('home.statSync') }}
        </dt>
        <dd
          v-if="!status"
          class="mt-0.5 flex h-8 items-center"
        >
          <span
            class="skeleton h-6 w-24"
            aria-hidden="true"
          />
        </dd>
        <dd
          v-else
          class="mt-0.5 flex items-center gap-2 text-2xl font-semibold text-(--ui-text-highlighted)"
        >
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
      v-if="preview || previewError || loading"
      aria-labelledby="result-title"
      aria-live="polite"
    >
      <template v-if="loading && !preview">
        <h2
          id="result-title"
          class="sr-only"
        >
          {{ t('home.tryTitle') }}
        </h2>
        <span
          class="skeleton mb-3 h-5 w-72 max-w-full"
          aria-hidden="true"
        />
        <SkeletonTable :trail="0" />
      </template>
      <p
        v-else-if="previewError"
        role="alert"
        class="text-sm text-(--ui-error)"
      >
        {{ t('common.error') }}
      </p>
      <BusyRegion
        v-else-if="preview"
        :busy="loading"
      >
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
      </BusyRegion>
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
        v-if="kev?.items.length || kevLoading"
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
          v-if="kev"
          variant="compact"
          all-exploited
          :caption="t('home.kevTitle')"
          :items="kev.items.slice(0, 6)"
        />
        <SkeletonTable
          v-else
          :trail="0"
        />
      </section>
      <section
        v-if="latest?.items.length || latestLoading"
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
          v-if="latest"
          variant="compact"
          :caption="t('home.latestTitle')"
          :items="latest.items.slice(0, 6)"
        />
        <SkeletonTable
          v-else
          :trail="0"
        />
      </section>
    </div>
  </div>
</template>
