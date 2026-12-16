<script setup lang="ts">
const { t } = useI18n()
useSeoMeta({
  title: () => t('kevPage.metaTitle'),
  description: () => t('kevPage.metaDescription'),
})
</script>

<template>
  <div>
    <PageHeader
      :title="t('kevPage.title')"
      :lead="t('kevPage.lead')"
    >
      <template #badge>
        <span
          class="inline-flex h-7 items-center gap-1.5 rounded-(--ui-radius) border px-2 text-sm font-semibold"
          style="background: var(--hazard-ink); color: var(--hazard); border-color: var(--hazard)"
        >
          <UIcon
            name="i-lucide-triangle-alert"
            class="size-4"
            aria-hidden="true"
          />
          CISA KEV
        </span>
      </template>
    </PageHeader>
    <CveFeed kev-only />
  </div>
</template>
