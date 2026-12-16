<script setup lang="ts">
const { t } = useI18n()
useSeoMeta({
  title: () => t('feed.metaTitle'),
  description: () => t('feed.metaDescription'),
})
</script>

<template>
  <div>
    <h1 class="mb-2 text-2xl font-semibold tracking-tight">
      {{ t('feed.title') }}
    </h1>
    <p class="mb-6 text-(--ui-text-muted)">
      {{ t('feed.lead') }}
    </p>
    <CveFeed />
  </div>
</template>
