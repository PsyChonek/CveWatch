<script setup lang="ts">
definePageMeta({ middleware: 'auth' })
const { t } = useI18n()
const localePath = useLocalePath()
const team = useTeam()
const canWrite = computed(() => team.allows('write'))
useSeoMeta({ title: () => t('app.watchesTitle'), robots: 'noindex' })

// Lazy: a click in the app nav shows the page at once, with the list as a skeleton.
const { data: watches, status } = await useFetch('/api/watches', { lazy: true })
const { data: channels } = await useFetch('/api/channels', { lazy: true })
const loading = computed(() => !watches.value && status.value === 'pending')

function ruleSummary(rules: { type: string, value?: string, product?: string, name?: string }[]): string {
  return rules.slice(0, 5).map(r => r.value ?? r.product ?? r.name).join(', ') + (rules.length > 5 ? ` +${rules.length - 5}` : '')
}
</script>

<template>
  <div>
    <AppNav />
    <div class="mb-4 flex items-center justify-between gap-4">
      <h1 class="text-2xl font-semibold tracking-tight">
        {{ t('app.watchesTitle') }}
      </h1>
      <UButton
        v-if="canWrite"
        :to="localePath('/app/watches/new')"
      >
        {{ t('app.newWatch') }}
      </UButton>
    </div>
    <ViewerNotice
      v-if="!canWrite"
      class="mb-6"
    />

    <div
      v-if="canWrite && channels && !channels.length"
      class="mb-6 border border-(--ui-border) bg-(--ui-bg-elevated) p-4 text-sm"
    >
      <p class="font-medium">
        {{ t('app.noChannelsTitle') }}
      </p>
      <p class="mt-1 text-(--ui-text-muted)">
        {{ t('app.noChannelsBody') }}
      </p>
      <UButton
        :to="localePath('/app/channels')"
        class="mt-3"
        size="sm"
        color="neutral"
        variant="outline"
      >
        {{ t('app.addChannel') }}
      </UButton>
    </div>

    <SkeletonList v-if="loading" />
    <p
      v-else-if="status === 'error'"
      role="alert"
      class="text-sm text-(--ui-error)"
    >
      {{ t('common.error') }}
    </p>
    <p
      v-else-if="watches && !watches.length"
      class="text-(--ui-text-muted)"
    >
      {{ t('app.noWatches') }}
    </p>
    <ul
      v-else-if="watches"
      class="divide-y divide-(--ui-border) border-y border-(--ui-border)"
    >
      <li
        v-for="w in watches"
        :key="w.id"
        class="flex flex-wrap items-center gap-x-6 gap-y-1 py-3"
      >
        <div class="min-w-0 flex-1">
          <NuxtLink
            :to="localePath(`/app/watches/${w.id}`)"
            class="font-medium underline-offset-4 hover:underline"
          >
            {{ w.name }}
          </NuxtLink>
          <UBadge
            v-if="w.key"
            color="neutral"
            variant="subtle"
            size="sm"
            class="ml-2 align-middle font-mono"
          >
            {{ w.key }}
          </UBadge>
          <p class="truncate text-sm text-(--ui-text-muted)">
            {{ ruleSummary(w.rules) }}
          </p>
        </div>
        <p class="text-sm text-(--ui-text-muted)">
          {{ w.enabled ? (w.mode === 'daily' ? t('watch.modeDaily') : t('watch.modeInstant')) : t('watch.paused') }}
          <span aria-hidden="true"> / </span>
          {{ t('app.channelCount', { count: w.channelIds.length }) }}
          <span aria-hidden="true"> / </span>
          {{ t('app.alertCount', { count: w.alertsLast30Days }) }}
        </p>
      </li>
    </ul>
  </div>
</template>
