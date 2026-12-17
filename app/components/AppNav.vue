<script setup lang="ts">
const { t } = useI18n()
const localePath = useLocalePath()
const { user } = useUserSession()
</script>

<template>
  <div class="mb-8 flex flex-wrap items-center gap-x-6 gap-y-3 border-b border-(--ui-border) pb-4">
    <TeamSwitcher />
    <nav
      :aria-label="t('app.nav')"
      class="flex flex-wrap gap-4 text-sm"
    >
      <NuxtLink
        :to="localePath('/app')"
        exact-active-class="font-semibold underline underline-offset-4"
      >{{ t('app.watches') }}</NuxtLink>
      <NuxtLink
        :to="localePath('/app/inventory')"
        active-class="font-semibold underline underline-offset-4"
      >{{ t('inventory.nav') }}</NuxtLink>
      <NuxtLink
        :to="localePath('/app/channels')"
        active-class="font-semibold underline underline-offset-4"
      >{{ t('app.channels') }}</NuxtLink>
      <NuxtLink
        :to="localePath('/app/stats')"
        active-class="font-semibold underline underline-offset-4"
      >{{ t('teamStats.nav') }}</NuxtLink>
      <NuxtLink
        :to="localePath('/app/tokens')"
        active-class="font-semibold underline underline-offset-4"
      >{{ t('app.tokens') }}</NuxtLink>
      <NuxtLink
        :to="localePath('/app/team')"
        active-class="font-semibold underline underline-offset-4"
      >{{ t('app.team') }}</NuxtLink>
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
  </div>
</template>
