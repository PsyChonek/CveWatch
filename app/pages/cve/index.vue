<script setup lang="ts">
const { t } = useI18n()
useSeoMeta({
  title: () => t('feed.metaTitle'),
  description: () => t('feed.metaDescription'),
})
</script>

<template>
  <div>
    <PageHeader
      :title="t('feed.title')"
      :lead="t('feed.lead')"
    />
    <CveFeed />
  </div>
</template>
