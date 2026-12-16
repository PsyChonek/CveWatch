<script setup lang="ts">
import type { CveListItem } from '~/components/CveTable.vue'

const props = defineProps<{ kevOnly?: boolean }>()
const { t } = useI18n()
const route = useRoute()
const router = useRouter()

const q = ref(String(route.query.q ?? ''))
const severity = computed(() => String(route.query.severity ?? ''))
const page = computed(() => Math.max(1, Number(route.query.page ?? 1) || 1))

const query = computed(() => ({
  q: route.query.q || undefined,
  severity: route.query.severity || undefined,
  kev: props.kevOnly ? '1' : undefined,
  page: page.value,
}))

// Explicit key: the feed and the KEV page render this same component, and the
// auto-generated key would make them share one cached result.
const { data, status } = await useFetch<{ hasMore: boolean, items: CveListItem[] }>('/api/cves', {
  key: props.kevOnly ? 'cves-kev' : 'cves-feed',
  query,
})

const severityOptions = computed(() => [
  { label: t('feed.anySeverity'), value: '' },
  { label: t('severity.critical'), value: 'CRITICAL' },
  { label: t('severity.high'), value: 'HIGH' },
  { label: t('severity.medium'), value: 'MEDIUM' },
  { label: t('severity.low'), value: 'LOW' },
])

function search() {
  router.push({ query: { ...route.query, q: q.value.trim() || undefined, page: undefined } })
}

function setSeverity(value: string) {
  router.push({ query: { ...route.query, severity: value || undefined, page: undefined } })
}

function goTo(p: number) {
  router.push({ query: { ...route.query, page: p > 1 ? p : undefined } })
}
</script>

<template>
  <div>
    <div class="mb-4 flex flex-col gap-3 lg:flex-row lg:items-center">
      <form
        role="search"
        class="flex flex-1 gap-2"
        @submit.prevent="search"
      >
        <UInput
          v-model="q"
          name="q"
          icon="i-lucide-search"
          class="flex-1"
          size="lg"
          :aria-label="t('feed.search')"
          :placeholder="t('feed.searchPlaceholder')"
        />
        <UButton
          type="submit"
          size="lg"
        >
          {{ t('feed.apply') }}
        </UButton>
      </form>
      <div
        role="group"
        :aria-label="t('feed.severity')"
        class="flex flex-wrap gap-0.5 self-start lg:self-auto rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-0.5"
      >
        <button
          v-for="o in severityOptions"
          :key="o.value"
          type="button"
          :aria-pressed="severity === o.value"
          class="flex h-9 items-center gap-2 rounded-[calc(var(--ui-radius)-1px)] px-3 text-sm whitespace-nowrap text-(--ui-text-muted) hover:text-(--ui-text) focus-visible:outline-2 focus-visible:outline-(--ui-primary) aria-pressed:bg-(--ui-bg-accented) aria-pressed:font-medium aria-pressed:text-(--ui-text-highlighted)"
          @click="setSeverity(o.value)"
        >
          <span
            v-if="o.value"
            :class="`sev-${o.value.toLowerCase()}`"
            class="size-2.5 rounded-[2px]"
            style="background: var(--sev)"
            aria-hidden="true"
          />
          {{ o.label }}
        </button>
      </div>
    </div>

    <p
      v-if="status === 'error'"
      role="alert"
      class="text-sm text-(--ui-error)"
    >
      {{ t('common.error') }}
    </p>
    <EmptyState
      v-else-if="data && !data.items.length"
      icon="i-lucide-search-x"
      :text="t('feed.empty')"
    />
    <CveTable
      v-else-if="data"
      :items="data.items"
      :variant="kevOnly ? 'kev' : 'feed'"
      :caption="kevOnly ? t('kevPage.title') : t('feed.title')"
    />

    <nav
      v-if="data && (page > 1 || data.hasMore)"
      :aria-label="t('feed.pagination')"
      class="mt-4 flex items-center justify-between gap-3"
    >
      <UButton
        color="neutral"
        variant="outline"
        icon="i-lucide-arrow-left"
        :disabled="page <= 1"
        @click="goTo(page - 1)"
      >
        {{ t('feed.newer') }}
      </UButton>
      <span class="text-sm text-(--ui-text-muted)">{{ t('feed.page', { page }) }}</span>
      <UButton
        color="neutral"
        variant="outline"
        trailing-icon="i-lucide-arrow-right"
        :disabled="!data.hasMore"
        @click="goTo(page + 1)"
      >
        {{ t('feed.older') }}
      </UButton>
    </nav>
  </div>
</template>
