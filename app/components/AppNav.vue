<script setup lang="ts">
const { t } = useI18n()
const localePath = useLocalePath()
const { user, clear } = useUserSession()

async function signOut() {
  await clear()
  await navigateTo(localePath('/'))
}
</script>

<template>
  <div class="mb-8 flex flex-wrap items-center gap-x-6 gap-y-3 border-b border-(--ui-border) pb-4">
    <nav
      :aria-label="t('app.nav')"
      class="flex gap-4 text-sm"
    >
      <NuxtLink
        :to="localePath('/app')"
        exact-active-class="font-semibold underline underline-offset-4"
      >{{ t('app.watches') }}</NuxtLink>
      <NuxtLink
        :to="localePath('/app/channels')"
        active-class="font-semibold underline underline-offset-4"
      >{{ t('app.channels') }}</NuxtLink>
      <NuxtLink
        :to="localePath('/app/account')"
        active-class="font-semibold underline underline-offset-4"
      >{{ t('app.account') }}</NuxtLink>
      <NuxtLink
        v-if="user?.admin"
        :to="localePath('/app/admin')"
        active-class="font-semibold underline underline-offset-4"
      >{{ t('app.admin') }}</NuxtLink>
    </nav>
    <div class="ml-auto flex items-center gap-3 text-sm">
      <img
        v-if="user?.avatarUrl"
        :src="user.avatarUrl"
        alt=""
        width="24"
        height="24"
        class="rounded-full"
      >
      <span>{{ user?.name }}</span>
      <UButton
        size="xs"
        color="neutral"
        variant="ghost"
        @click="signOut"
      >
        {{ t('app.signOut') }}
      </UButton>
    </div>
  </div>
</template>
