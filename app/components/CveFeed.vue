<script setup lang="ts">
import type { CveListItem } from '~/components/CveList.vue'

const props = defineProps<{ kevOnly?: boolean }>()
const { t } = useI18n()
const route = useRoute()
const router = useRouter()

const q = ref(String(route.query.q ?? ''))
const severity = ref(String(route.query.severity ?? ''))
const page = computed(() => Math.max(1, Number(route.query.page ?? 1) || 1))

const query = computed(() => ({
  q: route.query.q || undefined,
  severity: route.query.severity || undefined,
  kev: props.kevOnly ? '1' : undefined,
  page: page.value,
}))

const { data, status } = await useFetch<{ hasMore: boolean, items: CveListItem[] }>('/api/cves', { query })

const severityOptions = computed(() => [
  { label: t('feed.anySeverity'), value: '' },
  { label: t('severity.critical'), value: 'CRITICAL' },
  { label: t('severity.high'), value: 'HIGH' },
  { label: t('severity.medium'), value: 'MEDIUM' },
  { label: t('severity.low'), value: 'LOW' },
])

function apply() {
  router.push({ query: { q: q.value || undefined, severity: severity.value || undefined } })
}

function goTo(p: number) {
  router.push({ query: { ...route.query, page: p > 1 ? p : undefined } })
}
</script>

<template>
  <div>
    <form
      role="search"
      class="mb-6 grid items-start gap-3 sm:grid-cols-[1fr_12rem_auto]"
      @submit.prevent="apply"
    >
      <UFormField
        :label="t('feed.search')"
        name="q"
      >
        <UInput
          v-model="q"
          class="w-full"
          :placeholder="t('feed.searchPlaceholder')"
        />
      </UFormField>
      <UFormField
        :label="t('feed.severity')"
        name="severity"
      >
        <USelect
          v-model="severity"
          class="w-full"
          :items="severityOptions"
        />
      </UFormField>
      <div class="sm:pt-6">
        <UButton type="submit">
          {{ t('feed.apply') }}
        </UButton>
      </div>
    </form>

    <p
      v-if="status === 'error'"
      class="text-sm text-red-700"
    >
      {{ t('common.error') }}
    </p>
    <p
      v-else-if="data && !data.items.length"
      class="text-(--ui-text-muted)"
    >
      {{ t('feed.empty') }}
    </p>
    <CveList
      v-else-if="data"
      :items="data.items"
    />

    <nav
      v-if="data && (page > 1 || data.hasMore)"
      :aria-label="t('feed.pagination')"
      class="mt-6 flex gap-3"
    >
      <UButton
        v-if="page > 1"
        color="neutral"
        variant="outline"
        @click="goTo(page - 1)"
      >
        {{ t('feed.newer') }}
      </UButton>
      <UButton
        v-if="data.hasMore"
        color="neutral"
        variant="outline"
        @click="goTo(page + 1)"
      >
        {{ t('feed.older') }}
      </UButton>
    </nav>
  </div>
</template>
