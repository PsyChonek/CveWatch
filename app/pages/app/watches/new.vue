<script setup lang="ts">
definePageMeta({ middleware: 'auth' })
const { t } = useI18n()
const route = useRoute()
useSeoMeta({ title: () => t('app.newWatch'), robots: 'noindex' })
const team = useTeam()
const canWrite = computed(() => team.allows('write'))
const term = typeof route.query.term === 'string' ? route.query.term : undefined
</script>

<template>
  <div>
    <AppNav />
    <h1 class="mb-6 text-2xl font-semibold tracking-tight">
      {{ t('app.newWatch') }}
    </h1>
    <ViewerNotice v-if="!canWrite" />
    <WatchEditor
      v-else
      :initial-term="term"
    />
  </div>
</template>
