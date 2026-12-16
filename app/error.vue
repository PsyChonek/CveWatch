<script setup lang="ts">
import type { NuxtError } from '#app'

const props = defineProps<{ error: NuxtError }>()
const { t } = useI18n()
const localePath = useLocalePath()
useSeoMeta({ title: () => String(props.error.statusCode), robots: 'noindex' })
</script>

<template>
  <UApp>
    <NuxtLayout>
      <div class="max-w-xl">
        <p class="font-mono text-sm text-(--ui-text-muted)">
          {{ error.statusCode }}
        </p>
        <h1 class="mt-1 text-2xl font-semibold tracking-tight">
          {{ error.statusCode === 404 ? t('errorPage.notFound') : t('errorPage.generic') }}
        </h1>
        <UButton
          class="mt-6"
          @click="clearError({ redirect: localePath('/') })"
        >
          {{ t('errorPage.home') }}
        </UButton>
      </div>
    </NuxtLayout>
  </UApp>
</template>
