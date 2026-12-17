<script setup lang="ts">
import type { DropdownMenuItem } from '@nuxt/ui'

const { t } = useI18n()
const localePath = useLocalePath()
const { user, clear } = useUserSession()

async function signOut() {
  await clear()
  await navigateTo(localePath('/'))
}

const items = computed<DropdownMenuItem[][]>(() => [
  [{ label: user.value?.name, avatar: { src: user.value?.avatarUrl ?? undefined, alt: user.value?.name }, type: 'label' }],
  [
    { label: t('app.watches'), icon: 'i-lucide-eye', to: localePath('/app') },
    { label: t('app.channels'), icon: 'i-lucide-send', to: localePath('/app/channels') },
    { label: t('app.team'), icon: 'i-lucide-users', to: localePath('/app/team') },
    { label: t('app.account'), icon: 'i-lucide-user', to: localePath('/app/account') },
    ...(user.value?.admin ? [{ label: t('app.admin'), icon: 'i-lucide-shield', to: localePath('/app/admin') }] : []),
  ],
  [{ label: t('app.signOut'), icon: 'i-lucide-log-out', onSelect: signOut }],
])
</script>

<template>
  <UDropdownMenu
    v-if="user"
    :items="items"
    :content="{ align: 'end' }"
  >
    <UButton
      color="neutral"
      variant="ghost"
      class="rounded-full p-0.5"
      :aria-label="t('app.userMenu', { name: user.name })"
    >
      <UAvatar
        :src="user.avatarUrl ?? undefined"
        :alt="user.name"
        size="md"
        class="ring-1 ring-(--ui-border-accented)"
      />
    </UButton>
  </UDropdownMenu>
</template>
