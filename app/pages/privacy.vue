<script setup lang="ts">
const { t, tm, rt } = useI18n()
useSeoMeta({ title: () => t('privacy.metaTitle'), description: () => t('privacy.metaDescription') })
const sections = computed(() => (tm('privacy.sections') as { title: string, body: string }[]).map(s => ({ title: rt(s.title), body: rt(s.body) })))
</script>

<template>
  <article class="max-w-3xl">
    <h1 class="text-2xl font-semibold tracking-tight">
      {{ t('privacy.title') }}
    </h1>
    <p class="mt-1 text-sm text-(--ui-text-muted)">
      {{ t('privacy.updated') }}
    </p>
    <section
      v-for="s in sections"
      :key="s.title"
      class="mt-6"
    >
      <h2 class="text-lg font-semibold">
        {{ s.title }}
      </h2>
      <p class="mt-1 leading-relaxed whitespace-pre-line">
        {{ s.body }}
      </p>
    </section>
  </article>
</template>
