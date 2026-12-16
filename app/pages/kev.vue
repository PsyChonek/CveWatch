<script setup lang="ts">
const { t } = useI18n()
useSeoMeta({
  title: () => t('kevPage.metaTitle'),
  description: () => t('kevPage.metaDescription'),
})
</script>

<template>
  <div>
    <h1 class="mb-2 text-2xl font-semibold tracking-tight">
      {{ t('kevPage.title') }}
    </h1>
    <p class="mb-6 max-w-3xl text-(--ui-text-muted)">
      {{ t('kevPage.lead') }}
    </p>
    <CveFeed kev-only />
  </div>
</template>
