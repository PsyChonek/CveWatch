<script setup lang="ts">
definePageMeta({ middleware: 'auth' })
const { t } = useI18n()
const route = useRoute()
useSeoMeta({ title: () => t('app.newWatch'), robots: 'noindex' })
const term = typeof route.query.term === 'string' ? route.query.term : undefined
</script>

<template>
  <div>
    <AppNav />
    <h1 class="mb-6 text-2xl font-semibold tracking-tight">
      {{ t('app.newWatch') }}
    </h1>
    <WatchEditor :initial-term="term" />
  </div>
</template>
