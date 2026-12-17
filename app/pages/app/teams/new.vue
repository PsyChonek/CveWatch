<script setup lang="ts">
import { teamNameMax } from '~~/shared/teams'

definePageMeta({ middleware: 'auth' })
const { t } = useI18n()
const toast = useToast()
const { teams, switchTo } = useTeam()
useSeoMeta({ title: () => t('team.newTitle'), robots: 'noindex' })

const name = ref('')
const creating = ref(false)
const first = computed(() => !teams.value?.items.length)
const atLimit = computed(() => teams.value ? teams.value.owned >= teams.value.ownedLimit : false)

async function create() {
  creating.value = true
  try {
    const team = await $fetch<{ id: string }>('/api/teams', { method: 'POST', body: { name: name.value.trim() } })
    await switchTo(team.id, '/app/team')
  }
  catch (err) {
    toast.add({ title: t('team.createFailed'), description: (err as { data?: { statusMessage?: string } }).data?.statusMessage, color: 'error' })
  }
  finally {
    creating.value = false
  }
}
</script>

<template>
  <div>
    <AppNav />
    <h1 class="text-2xl font-semibold tracking-tight">
      {{ t('team.newTitle') }}
    </h1>
    <p class="mt-1 max-w-2xl text-(--ui-text-muted)">
      {{ first ? t('team.newLeadFirst') : t('team.newLead') }}
    </p>

    <section
      aria-labelledby="team-new"
      class="form-panel mt-6"
    >
      <h2
        id="team-new"
        class="sr-only"
      >
        {{ t('team.newTitle') }}
      </h2>
      <ContentPanel
        v-if="atLimit"
        tone="info"
        class="mb-4 text-sm"
        role="status"
      >
        {{ t('team.ownedLimit', { count: teams?.ownedLimit ?? 1 }) }}
      </ContentPanel>
      <form
        class="grid items-start gap-4 sm:grid-cols-[minmax(0,24rem)_auto]"
        @submit.prevent="create"
      >
        <UFormField
          :label="t('team.name')"
          name="name"
          :help="t('team.nameHelp')"
          required
        >
          <UInput
            v-model="name"
            class="w-full"
            :maxlength="teamNameMax"
            autocomplete="off"
            required
          />
        </UFormField>
        <div class="sm:pt-6">
          <UButton
            type="submit"
            :loading="creating"
            :disabled="!name.trim() || atLimit"
          >
            {{ t('team.create') }}
          </UButton>
        </div>
      </form>
    </section>
  </div>
</template>
