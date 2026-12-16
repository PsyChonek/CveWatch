<script setup lang="ts">
const { t, tm, rt } = useI18n()
useSeoMeta({ title: () => t('terms.metaTitle'), description: () => t('terms.metaDescription') })
const sections = computed(() => (tm('terms.sections') as { title: string, body: string }[]).map(s => ({ title: rt(s.title), body: rt(s.body) })))
</script>

<template>
  <article class="max-w-3xl">
    <h1 class="text-2xl font-semibold tracking-tight">
      {{ t('terms.title') }}
    </h1>
    <p class="mt-1 text-sm text-(--ui-text-muted)">
      {{ t('terms.updated') }}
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
