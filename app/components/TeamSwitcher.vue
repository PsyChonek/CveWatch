<script setup lang="ts">
import type { DropdownMenuItem } from '@nuxt/ui'

const { t } = useI18n()
const localePath = useLocalePath()
const { teams, current, switchTo } = useTeam()

const items = computed<DropdownMenuItem[][]>(() => [
  (teams.value?.items ?? []).map(team => ({
    label: team.name,
    type: 'checkbox' as const,
    checked: team.id === current.value?.id,
    onSelect: () => {
      if (team.id !== current.value?.id) switchTo(team.id)
    },
  })),
  [
    { label: t('team.settings'), icon: 'i-lucide-users', to: localePath('/app/team') },
    { label: t('team.create'), icon: 'i-lucide-plus', to: localePath('/app/teams/new') },
  ],
])
</script>

<template>
  <UDropdownMenu
    v-if="current"
    :items="items"
    :content="{ align: 'start' }"
  >
    <UButton
      color="neutral"
      variant="outline"
      trailing-icon="i-lucide-chevrons-up-down"
      :aria-label="t('team.switcherLabel', { name: current.name })"
      class="max-w-64"
    >
      <span class="truncate">{{ current.name }}</span>
      <span class="text-xs text-(--ui-text-muted)">{{ t(`team.roles.${current.role}`) }}</span>
    </UButton>
  </UDropdownMenu>
</template>
