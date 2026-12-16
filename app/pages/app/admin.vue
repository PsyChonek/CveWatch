<script setup lang="ts">
// Shell for the admin section: one nav, one page per area underneath.
definePageMeta({ middleware: 'admin' })
const { t } = useI18n()
const localePath = useLocalePath()

const sections = computed(() => [
  { to: '/app/admin', label: t('admin.nav.overview'), exact: true },
  { to: '/app/admin/users', label: t('admin.nav.users') },
  { to: '/app/admin/watches', label: t('admin.nav.watches') },
  { to: '/app/admin/channels', label: t('admin.nav.channels') },
  { to: '/app/admin/traffic', label: t('admin.nav.traffic') },
  { to: '/app/admin/tasks', label: t('admin.nav.tasks') },
  { to: '/app/admin/database', label: t('admin.nav.database') },
])
</script>

<template>
  <div>
    <AppNav />
    <h1 class="text-2xl font-semibold tracking-tight">
      {{ t('admin.title') }}
    </h1>
    <nav
      :aria-label="t('admin.nav.label')"
      class="mt-4 mb-6 flex gap-1 overflow-x-auto border-b border-(--ui-border)"
    >
      <NuxtLink
        v-for="s in sections"
        :key="s.to"
        :to="localePath(s.to)"
        class="-mb-px border-b-2 border-transparent px-3 py-2 text-sm whitespace-nowrap text-(--ui-text-muted) hover:text-(--ui-text-highlighted)"
        :exact-active-class="s.exact ? 'admin-tab-active' : undefined"
        :active-class="s.exact ? undefined : 'admin-tab-active'"
      >
        {{ s.label }}
      </NuxtLink>
    </nav>
    <NuxtPage />
  </div>
</template>

<style scoped>
.admin-tab-active {
  border-color: var(--ui-primary);
  color: var(--ui-text-highlighted);
  font-weight: 600;
}
</style>
