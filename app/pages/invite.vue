<script setup lang="ts">
import type { TeamRole } from '~~/shared/teams'

// The link a team admin sends is /invite#<secret>. The secret sits in the fragment, so it
// never reaches the server log or a Referer header. It moves into a short-lived cookie
// right away (and out of the address bar), which also carries it through signing in.
const { t } = useI18n()
const localePath = useLocalePath()
const { loggedIn } = useUserSession()
const { switchTo, teams, load } = useTeam()
useSeoMeta({ title: () => t('invite.title'), robots: 'noindex' })

const inviteCookie = useCookie<string | null>(inviteCookieName, { sameSite: 'lax', path: '/', maxAge: 3600 })

interface Preview { teamName: string, role: TeamRole, invitedBy: string | null, expiresAt: string, alreadyMember: boolean }
const preview = ref<Preview | null>(null)
const state = ref<'loading' | 'signin' | 'ready' | 'invalid'>('loading')
const busy = ref(false)
const failure = ref<string | null>(null)

function secret(): string | null {
  return inviteCookie.value && /^[\w-]{43}$/.test(inviteCookie.value) ? inviteCookie.value : null
}

onMounted(async () => {
  const fromHash = window.location.hash.slice(1)
  if (fromHash) {
    inviteCookie.value = fromHash
    history.replaceState(history.state, '', window.location.pathname)
  }
  if (!secret()) {
    state.value = 'invalid'
    return
  }
  if (!loggedIn.value) {
    state.value = 'signin'
    return
  }
  try {
    preview.value = await $fetch<Preview>(`/api/invites/${secret()}`)
    // Nothing left to decide, so the cookie must not send them back here later.
    if (preview.value.alreadyMember) inviteCookie.value = null
    state.value = 'ready'
  }
  catch {
    inviteCookie.value = null
    state.value = 'invalid'
  }
})

async function accept() {
  busy.value = true
  failure.value = null
  try {
    const { teamId } = await $fetch<{ teamId: string }>(`/api/invites/${secret()}/accept`, { method: 'POST' })
    inviteCookie.value = null
    await switchTo(teamId)
  }
  catch (err) {
    failure.value = (err as { data?: { statusMessage?: string } }).data?.statusMessage ?? t('invite.failed')
  }
  finally {
    busy.value = false
  }
}

async function decline() {
  inviteCookie.value = null
  await load(true)
  await navigateTo(localePath(teams.value?.items.length ? '/app' : '/app/teams/new'))
}
</script>

<template>
  <div class="mx-auto max-w-lg">
    <h1 class="text-2xl font-semibold tracking-tight">
      {{ t('invite.title') }}
    </h1>

    <p
      v-if="state === 'loading'"
      class="mt-4 text-(--ui-text-muted)"
      role="status"
    >
      {{ t('invite.loading') }}
    </p>

    <div
      v-else-if="state === 'signin'"
      class="form-panel mt-6"
    >
      <p>{{ t('invite.signInBody') }}</p>
      <UButton
        :to="localePath('/login')"
        class="mt-4"
      >
        {{ t('invite.signIn') }}
      </UButton>
    </div>

    <div
      v-else-if="state === 'invalid'"
      class="form-panel mt-6"
      role="alert"
    >
      <p>{{ t('invite.invalid') }}</p>
      <UButton
        :to="localePath(loggedIn ? '/app' : '/')"
        class="mt-4"
        color="neutral"
        variant="outline"
      >
        {{ t('invite.back') }}
      </UButton>
    </div>

    <div
      v-else-if="preview"
      class="form-panel mt-6"
    >
      <p class="text-lg">
        {{ preview.invitedBy
          ? t('invite.offerBy', { who: preview.invitedBy, team: preview.teamName })
          : t('invite.offer', { team: preview.teamName }) }}
      </p>
      <p class="mt-2 text-sm text-(--ui-text-muted)">
        {{ t('invite.role', { role: t(`team.roles.${preview.role}`) }) }}
        {{ t(`invite.roleHelp.${preview.role}`) }}
      </p>
      <p
        v-if="preview.alreadyMember"
        class="mt-3 text-sm"
      >
        {{ t('invite.alreadyMember') }}
      </p>
      <p
        v-if="failure"
        class="mt-3 text-sm text-red-700 dark:text-red-400"
        role="alert"
      >
        {{ failure }}
      </p>
      <div class="mt-5 flex flex-wrap gap-2">
        <UButton
          v-if="!preview.alreadyMember"
          :loading="busy"
          @click="accept"
        >
          {{ t('invite.accept') }}
        </UButton>
        <UButton
          color="neutral"
          variant="outline"
          @click="decline"
        >
          {{ preview.alreadyMember ? t('invite.back') : t('invite.decline') }}
        </UButton>
      </div>
    </div>
  </div>
</template>
