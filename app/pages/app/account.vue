<script setup lang="ts">
import { userNameMax } from '~~/shared/validation'

definePageMeta({ middleware: 'auth' })
const { t } = useI18n()
const localePath = useLocalePath()
const { clear, fetch: fetchSession } = useUserSession()
const toast = useToast()
useSeoMeta({ title: () => t('account.title'), robots: 'noindex' })
const confirmText = ref('')
const deleting = ref(false)
const confirmWord = computed(() => t('account.confirmWord'))

const { data: account, refresh: refreshAccount } = await useFetch('/api/account')
const { data: providers } = await useFetch('/api/auth/providers')
const methods = ['github', 'passphrase', 'dev']
const method = computed(() => {
  const provider = account.value?.provider ?? ''
  return methods.includes(provider) ? t(`account.methods.${provider}`) : provider
})

function errorText(err: unknown): string | undefined {
  return (err as { data?: { statusMessage?: string } }).data?.statusMessage
}

const name = ref(account.value?.name ?? '')
const savingName = ref(false)
async function saveName() {
  savingName.value = true
  try {
    await $fetch('/api/account', { method: 'PATCH', body: { name: name.value } })
    await Promise.all([refreshAccount(), fetchSession()])
    toast.add({ title: t('account.nameSaved'), color: 'success' })
  }
  catch (err) {
    toast.add({ title: t('account.nameFailed'), description: errorText(err), color: 'error' })
  }
  finally {
    savingName.value = false
  }
}

// A passphrase account can add GitHub as a second way in. The server marks the next
// GitHub callback as a link, then the browser goes through GitHub and comes back here.
const canLinkGithub = computed(() => Boolean(providers.value?.github) && account.value?.provider !== 'github')
const githubBusy = ref(false)
async function linkGithub() {
  githubBusy.value = true
  try {
    const { redirect } = await $fetch('/api/account/github', { method: 'POST' })
    await navigateTo(redirect, { external: true })
  }
  catch (err) {
    toast.add({ title: t('account.github.failed'), description: errorText(err), color: 'error' })
    githubBusy.value = false
  }
}
async function unlinkGithub() {
  githubBusy.value = true
  try {
    await $fetch('/api/account/github', { method: 'DELETE' })
    await Promise.all([refreshAccount(), fetchSession()])
    toast.add({ title: t('account.github.unlinked'), color: 'success' })
  }
  catch (err) {
    toast.add({ title: t('account.github.unlinkFailed'), description: errorText(err), color: 'error' })
  }
  finally {
    githubBusy.value = false
  }
}

// The result of a link, from the GitHub callback's redirect.
const route = useRoute()
const router = useRouter()
onMounted(async () => {
  const result = route.query.github
  if (typeof result !== 'string') return
  if (result === 'linked') toast.add({ title: t('account.github.linked'), color: 'success' })
  else toast.add({ title: t(result === 'taken' ? 'account.github.taken' : 'account.github.failed'), color: 'error' })
  await router.replace({ query: {} })
  if (result === 'linked') await fetchSession()
})

// The teams the user is in. Owned teams that others are in block deleting the account.
const { teams, switchTo } = useTeam()
const blocking = computed(() => (teams.value?.items ?? []).filter(team => team.role === 'owner' && team.members > 1))

async function deleteAccount() {
  deleting.value = true
  try {
    await $fetch('/api/account', { method: 'DELETE' })
    await clear()
    await navigateTo(localePath('/'))
  }
  catch (err) {
    toast.add({ title: t('account.deleteFailed'), description: (err as { data?: { statusMessage?: string } }).data?.statusMessage, color: 'error' })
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
      aria-labelledby="profile-title"
      class="form-panel mt-6"
    >
      <h2
        id="profile-title"
        class="text-lg font-semibold"
      >
        {{ t('account.profileTitle') }}
      </h2>
      <form
        class="mt-4"
        @submit.prevent="saveName"
      >
        <UFormField
          :label="t('account.name')"
          :help="t('account.nameHelp')"
          name="name"
          class="max-w-md"
        >
          <UInput
            v-model="name"
            class="w-full"
            autocomplete="nickname"
            :maxlength="userNameMax"
            required
          />
        </UFormField>
        <UButton
          type="submit"
          class="mt-4"
          :loading="savingName"
          :disabled="!name.trim() || name.trim() === account.name"
        >
          {{ t('account.saveName') }}
        </UButton>
      </form>
    </section>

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
      <div
        v-if="account.provider !== 'github' && (account.githubLinked || canLinkGithub)"
        class="mt-4 flex flex-wrap items-center gap-x-6 gap-y-2 border-t border-(--ui-border) pt-4"
      >
        <div class="min-w-0 flex-1">
          <p class="flex items-center gap-2 font-medium">
            <UIcon
              name="i-simple-icons-github"
              class="size-4"
              aria-hidden="true"
            />
            {{ account.githubLinked ? t('account.github.linkedTitle') : t('account.github.title') }}
          </p>
          <p class="text-xs text-(--ui-text-dimmed)">
            {{ account.githubLinked ? t('account.github.linkedBody') : t('account.github.body') }}
          </p>
        </div>
        <UButton
          v-if="account.githubLinked"
          size="sm"
          color="neutral"
          variant="outline"
          :loading="githubBusy"
          @click="unlinkGithub"
        >
          {{ t('account.github.unlink') }}
        </UButton>
        <UButton
          v-else
          size="sm"
          color="neutral"
          variant="outline"
          icon="i-simple-icons-github"
          :loading="githubBusy"
          @click="linkGithub"
        >
          {{ t('account.github.link') }}
        </UButton>
      </div>
      <p class="mt-3 text-sm font-medium">
        {{ t('account.adminId') }}
      </p>
      <code class="mt-1 block break-all rounded-md border border-(--ui-border) bg-(--ui-bg) px-2 py-1.5 font-mono text-xs">{{ account.adminId }}</code>
      <p class="mt-1 text-xs text-(--ui-text-muted)">
        {{ t('account.adminIdHelp') }}
      </p>
    </section>

    <section
      v-if="teams"
      aria-labelledby="teams-title"
      class="form-panel mt-6"
    >
      <div class="flex flex-wrap items-baseline justify-between gap-x-4">
        <h2
          id="teams-title"
          class="text-lg font-semibold"
        >
          {{ t('account.teamsTitle') }}
        </h2>
        <p class="text-sm text-(--ui-text-muted)">
          {{ t('account.teamsOwned', { owned: teams.owned, limit: teams.ownedLimit }) }}
        </p>
      </div>
      <ul class="mt-3 divide-y divide-(--ui-border) border-t border-(--ui-border)">
        <li
          v-for="team in teams.items"
          :key="team.id"
          class="flex flex-wrap items-center gap-x-6 gap-y-2 py-3 last:pb-0"
        >
          <div class="min-w-0 flex-1">
            <p class="font-medium">
              {{ team.name }}
            </p>
            <p class="text-xs text-(--ui-text-dimmed)">
              {{ t('account.teamLine', { role: t(`team.roles.${team.role}`), count: team.members }) }}
            </p>
          </div>
          <UButton
            size="sm"
            color="neutral"
            variant="outline"
            @click="switchTo(team.id, '/app/team')"
          >
            {{ t('account.openTeam') }}
          </UButton>
        </li>
      </ul>
      <UButton
        v-if="teams.owned < teams.ownedLimit"
        :to="localePath('/app/teams/new')"
        class="mt-4"
        color="neutral"
        variant="outline"
        icon="i-lucide-plus"
      >
        {{ t('team.create') }}
      </UButton>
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
      <ContentPanel
        v-if="blocking.length"
        tone="warning"
        class="mt-3 text-sm"
      >
        {{ t('account.deleteBlocked', { teams: blocking.map(b => b.name).join(', ') }) }}
      </ContentPanel>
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
            :disabled="blocking.length > 0 || confirmText.trim().toLowerCase() !== confirmWord.toLowerCase()"
            :loading="deleting"
          >
            {{ t('account.delete') }}
          </UButton>
        </div>
      </form>
    </section>
  </div>
</template>
