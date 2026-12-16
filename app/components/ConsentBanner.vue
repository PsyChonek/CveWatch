<script setup lang="ts">
// Only rendered when an analytics script is configured. Nothing loads before
// the visitor accepts; the choice is kept with its version and time.
const consentVersion = 1
const storageKey = 'cvewatch-consent'
const { t } = useI18n()
const config = useRuntimeConfig()
const choice = ref<'accepted' | 'rejected' | null>(null)
const open = ref(false)

function load() {
  try {
    const saved = JSON.parse(localStorage.getItem(storageKey) ?? 'null') as { analytics: boolean, version: number } | null
    if (saved?.version === consentVersion) choice.value = saved.analytics ? 'accepted' : 'rejected'
  }
  catch {
    choice.value = null
  }
  open.value = choice.value === null
}

function injectAnalytics() {
  const { src, siteId } = config.public.analytics
  if (!src || document.querySelector('script[data-cvewatch-analytics]')) return
  const s = document.createElement('script')
  s.src = src
  s.defer = true
  s.dataset.cvewatchAnalytics = ''
  if (siteId) {
    s.dataset.domain = siteId
    s.dataset.websiteId = siteId
  }
  document.head.appendChild(s)
}

function save(analytics: boolean) {
  localStorage.setItem(storageKey, JSON.stringify({ analytics, version: consentVersion, at: new Date().toISOString() }))
  choice.value = analytics ? 'accepted' : 'rejected'
  open.value = false
  if (analytics) injectAnalytics()
}

onMounted(() => {
  load()
  if (choice.value === 'accepted') injectAnalytics()
})
</script>

<template>
  <div>
    <section
      v-if="open"
      role="dialog"
      aria-labelledby="consent-title"
      class="fixed inset-x-0 bottom-0 z-40 border-t border-(--ui-border) bg-(--ui-bg-elevated) p-4 pb-[max(1rem,env(safe-area-inset-bottom))]"
    >
      <div class="mx-auto flex max-w-5xl flex-col gap-3 sm:flex-row sm:items-center">
        <div class="flex-1 text-sm">
          <h2
            id="consent-title"
            class="font-medium"
          >
            {{ t('consent.title') }}
          </h2>
          <p class="text-(--ui-text-muted)">
            {{ t('consent.body') }}
          </p>
        </div>
        <div class="flex gap-2">
          <UButton
            color="neutral"
            variant="outline"
            @click="save(false)"
          >
            {{ t('consent.reject') }}
          </UButton>
          <UButton
            color="neutral"
            variant="outline"
            @click="save(true)"
          >
            {{ t('consent.accept') }}
          </UButton>
        </div>
      </div>
    </section>
    <button
      v-else
      type="button"
      class="fixed right-3 bottom-3 z-30 text-xs text-(--ui-text-dimmed) underline"
      @click="open = true"
    >
      {{ t('consent.change') }}
    </button>
  </div>
</template>
