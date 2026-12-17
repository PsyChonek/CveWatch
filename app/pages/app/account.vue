<script setup lang="ts">
definePageMeta({ middleware: 'auth' })
const { t } = useI18n()
const localePath = useLocalePath()
const { clear } = useUserSession()
const { count } = useFormat()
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

// Today's counted API and MCP calls against the plan's limits.
const { data: usage } = await useFetch('/api/account/usage')
const usageRows = computed(() => {
  const u = usage.value
  if (!u) return []
  return [
    { key: 'burst', used: '-', limit: t('account.perMinute', { count: count(u.limits.burstPerMinute) }) },
    { key: 'reads', used: count(u.usage.reads), limit: t('account.perDay', { count: count(u.limits.readsPerDay) }) },
    { key: 'heavy', used: count(u.usage.heavy), limit: t('account.perDay', { count: count(u.limits.heavyPerDay) }) },
    { key: 'writes', used: count(u.usage.writes), limit: t('account.perDay', { count: count(u.limits.writesPerDay) }) },
    { key: 'tokens', used: count(u.tokens.active), limit: count(u.tokens.limit) },
  ]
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
      aria-labelledby="signin-title"
      class="form-panel mt-6"
    >
      <h2
        id="signin-title"
        class="text-lg font-semibold"
      >
        {{ t('account.signInTitle') }}
      </h2>
      <p class="mt-1 text-sm text-(--ui-text-muted)">
        {{ t('account.signInWith', { method }) }}
      </p>
      <p class="mt-3 text-sm font-medium">
        {{ t('account.adminId') }}
      </p>
      <code class="mt-1 block break-all rounded-md border border-(--ui-border) bg-(--ui-bg) px-2 py-1.5 font-mono text-xs">{{ account.adminId }}</code>
      <p class="mt-1 text-xs text-(--ui-text-muted)">
        {{ t('account.adminIdHelp') }}
      </p>
    </section>

    <section
      v-if="usage"
      aria-labelledby="usage-title"
      class="form-panel mt-6"
    >
      <h2
        id="usage-title"
        class="text-lg font-semibold"
      >
        {{ t('account.usageTitle') }}
      </h2>
      <p class="mt-1 text-sm text-(--ui-text-muted)">
        {{ t('account.usageBody', { plan: t(`account.plans.${usage.plan}`) }) }}
        <NuxtLink
          :to="localePath('/app/tokens')"
          class="link"
        >{{ t('account.usageTokens') }}</NuxtLink>
      </p>
      <DataTable
        class="mt-3"
        :caption="t('account.usageTitle')"
      >
        <thead>
          <tr>
            <th scope="col">
              {{ t('account.callClass') }}
            </th>
            <th
              scope="col"
              class="text-right"
            >
              {{ t('account.used') }}
            </th>
            <th
              scope="col"
              class="text-right"
            >
              {{ t('account.limit') }}
            </th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="row in usageRows"
            :key="row.key"
          >
            <th
              scope="row"
              class="font-medium"
            >
              {{ t(`account.classes.${row.key}`) }}
            </th>
            <td class="text-right">
              {{ row.used }}
            </td>
            <td class="text-right">
              {{ row.limit }}
            </td>
          </tr>
        </tbody>
      </DataTable>
      <p class="mt-2 text-xs text-(--ui-text-muted)">
        {{ t('account.usageResets') }}
        <template v-if="usage.plan === 'free'">
          {{ t('account.usageSupporter') }}
        </template>
      </p>
    </section>

    <section
      aria-labelledby="export-title"
      class="form-panel mt-6"
    >
      <h2
        id="export-title"
        class="text-lg font-semibold"
      >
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

    <section
      aria-labelledby="delete-title"
      class="form-panel mt-6 border-red-300 dark:border-red-900"
    >
      <h2
        id="delete-title"
        class="text-lg font-semibold"
      >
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
