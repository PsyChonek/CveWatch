<script setup lang="ts">
definePageMeta({ middleware: 'auth' })
const { t } = useI18n()
const localePath = useLocalePath()
const { clear } = useUserSession()
useSeoMeta({ title: () => t('account.title'), robots: 'noindex' })
const confirmText = ref('')
const deleting = ref(false)
const confirmWord = computed(() => t('account.confirmWord'))

const { data: account } = await useFetch('/api/account')
const methods = ['github', 'passphrase', 'dev']
const method = computed(() => {
  const provider = account.value?.provider ?? ''
  return methods.includes(provider) ? t(`account.methods.${provider}`) : provider
})

async function deleteAccount() {
  deleting.value = true
  try {
    await $fetch('/api/account', { method: 'DELETE' })
    await clear()
    await navigateTo(localePath('/'))
  }
  finally {
    deleting.value = false
  }
}
</script>

<template>
  <div>
    <AppNav />
    <h1 class="text-2xl font-semibold tracking-tight">
      {{ t('account.title') }}
    </h1>

    <section
      v-if="account"
      class="mt-6 max-w-2xl"
    >
      <h2 class="text-lg font-semibold">
        {{ t('account.signInTitle') }}
      </h2>
      <p class="mt-1 text-sm text-(--ui-text-muted)">
        {{ t('account.signInWith', { method }) }}
      </p>
      <p class="mt-3 text-sm font-medium">
        {{ t('account.adminId') }}
      </p>
      <code class="mt-1 block break-all rounded-md border border-(--ui-border) px-2 py-1.5 font-mono text-xs">{{ account.adminId }}</code>
      <p class="mt-1 text-xs text-(--ui-text-muted)">
        {{ t('account.adminIdHelp') }}
      </p>
    </section>

    <section class="mt-10 max-w-2xl">
      <h2 class="text-lg font-semibold">
        {{ t('account.exportTitle') }}
      </h2>
      <p class="mt-1 text-sm text-(--ui-text-muted)">
        {{ t('account.exportBody') }}
      </p>
      <UButton
        href="/api/account/export"
        external
        class="mt-3"
        color="neutral"
        variant="outline"
      >
        {{ t('account.export') }}
      </UButton>
    </section>

    <section class="mt-10 max-w-2xl">
      <h2 class="text-lg font-semibold">
        {{ t('account.deleteTitle') }}
      </h2>
      <p class="mt-1 text-sm text-(--ui-text-muted)">
        {{ t('account.deleteBody') }}
      </p>
      <form
        class="mt-4 grid items-start gap-3 sm:grid-cols-[1fr_auto]"
        @submit.prevent="deleteAccount"
      >
        <UFormField
          :label="t('account.confirmLabel', { word: confirmWord })"
          name="confirm"
        >
          <UInput
            v-model="confirmText"
            class="w-full"
            autocomplete="off"
          />
        </UFormField>
        <div class="sm:pt-6">
          <UButton
            type="submit"
            color="error"
            :disabled="confirmText.trim().toLowerCase() !== confirmWord.toLowerCase()"
            :loading="deleting"
          >
            {{ t('account.delete') }}
          </UButton>
        </div>
      </form>
    </section>
  </div>
</template>
