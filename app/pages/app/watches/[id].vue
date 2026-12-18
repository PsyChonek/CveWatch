<script setup lang="ts">
import type { WatchModel } from '~/components/WatchEditor.vue'

definePageMeta({ middleware: 'auth' })
const { t } = useI18n()
const route = useRoute()
const localePath = useLocalePath()
const { dateTime, score } = useFormat()
const id = String(route.params.id)

const { data: watch, error } = await useFetch<WatchModel>(`/api/watches/${id}`)
if (error.value) throw createError({ statusCode: 404, statusMessage: t('watch.notFound'), fatal: true })
// The history loads after the form, so the watch opens without waiting for it.
const { data: alerts, status: alertsStatus } = await useFetch(`/api/watches/${id}/alerts`, { lazy: true })
const alertsLoading = computed(() => !alerts.value && alertsStatus.value === 'pending')
useSeoMeta({ title: () => watch.value?.name ?? t('app.watches'), robots: 'noindex' })
</script>

<template>
  <div>
    <AppNav />
    <h1 class="mb-6 text-2xl font-semibold tracking-tight">
      {{ watch?.name }}
    </h1>
    <WatchEditor
      v-if="watch"
      :initial="watch"
    />

    <section
      aria-labelledby="history-title"
      class="mt-12"
    >
      <h2
        id="history-title"
        class="text-lg font-semibold"
      >
        {{ t('watch.historyTitle') }}
      </h2>
      <SkeletonList
        v-if="alertsLoading"
        class="mt-3"
      />
      <p
        v-else-if="!alerts?.length"
        class="mt-1 text-sm text-(--ui-text-muted)"
      >
        {{ t('watch.historyEmpty') }}
      </p>
      <ul
        v-else
        class="mt-3 divide-y divide-(--ui-border) border-y border-(--ui-border) text-sm"
      >
        <li
          v-for="a in alerts"
          :key="a.id"
          class="grid gap-1 py-2 sm:grid-cols-[12rem_1fr_auto] sm:gap-4"
        >
          <span class="font-mono">
            <NuxtLink
              v-if="a.kind !== 'release'"
              :to="localePath(`/cve/${a.subjectKey}`)"
              class="underline underline-offset-4"
            >{{ a.subjectKey }}</NuxtLink>
            <a
              v-else
              :href="a.releaseUrl ?? '#'"
              rel="noopener"
              class="underline underline-offset-4"
            >{{ a.subjectKey }}</a>
          </span>
          <span class="text-(--ui-text-muted)">
            {{ t(`alertEvent.${a.event}`) }}<template v-if="a.cvssScore !== null">, CVSS {{ score(a.cvssScore) }}</template>
            - {{ a.cveTitle ?? a.matchedBy }}
          </span>
          <span class="text-(--ui-text-dimmed)">{{ dateTime(a.createdAt) }}</span>
          <AlertVerdict
            v-if="a.triageStatus !== 'none'"
            :alert="a"
            class="sm:col-span-2 sm:col-start-2"
          />
        </li>
      </ul>
    </section>
  </div>
</template>
