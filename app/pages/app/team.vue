<script setup lang="ts">
import { assignableRoles, canAssign, canRemove } from '~~/shared/teams'
import type { AssignableRole, TeamRole } from '~~/shared/teams'

definePageMeta({ middleware: 'auth' })
const { t } = useI18n()
const localePath = useLocalePath()
const toast = useToast()
const { count, dateTime } = useFormat()
const { user } = useUserSession()
const { current, currentId, load, switchTo, allows } = useTeam()
useSeoMeta({ title: () => t('team.title'), robots: 'noindex' })

// Switching team reloads the page, so the id is fixed for the life of this page.
const teamId = currentId.value ?? ''
const teamPath = computed(() => `/api/teams/${teamId}`)
const { data: team, refresh: refreshTeam } = await useFetch(`/api/teams/${teamId}`)
const { data: members, refresh: refreshMembers } = await useFetch(`/api/teams/${teamId}/members`)
const canManage = computed(() => allows('members'))
const { data: invites, refresh: refreshInvites } = await useFetch(`/api/teams/${teamId}/invites`, { immediate: canManage.value })
const { data: usage } = await useFetch('/api/account/usage')

const myRole = computed<TeamRole>(() => current.value?.role ?? 'viewer')
const isOwner = computed(() => myRole.value === 'owner')

function errorText(err: unknown): string | undefined {
  return (err as { data?: { statusMessage?: string } }).data?.statusMessage
}

async function attempt(action: () => Promise<unknown>, failedKey: string, doneKey?: string) {
  try {
    await action()
    if (doneKey) toast.add({ title: t(doneKey), color: 'success' })
    return true
  }
  catch (err) {
    toast.add({ title: t(failedKey), description: errorText(err), color: 'error' })
    return false
  }
}

// General
const name = ref(team.value?.name ?? '')
watch(() => team.value?.name, (value) => {
  if (value) name.value = value
})
const savingName = ref(false)
async function saveName() {
  savingName.value = true
  const ok = await attempt(() => $fetch(teamPath.value, { method: 'PATCH', body: { name: name.value.trim() } }), 'team.saveFailed', 'team.saved')
  savingName.value = false
  if (ok) await Promise.all([refreshTeam(), load(true)])
}

// Members
const roleOptions = computed(() => assignableRoles.map(value => ({ value, label: t(`team.roles.${value}`) })))

function canEdit(target: { userId: string, role: TeamRole }) {
  return target.userId !== user.value?.id && canAssign(myRole.value, target.role, 'member')
}

// The actions the caller may take on one member row, as menu items.
function memberActions(member: { userId: string, role: TeamRole, name: string }) {
  const self = member.userId === user.value?.id
  const target = { userId: member.userId, name: member.name }
  const ask = (action: MemberAction) => () => {
    pending.value = action
  }
  const items = []
  if (isOwner.value && !self) {
    items.push({ label: t('team.makeOwner'), icon: 'i-lucide-crown', onSelect: ask({ kind: 'transfer', ...target }) })
  }
  if (!self && canRemove(myRole.value, member.role)) {
    items.push({ label: t('team.remove'), icon: 'i-lucide-user-minus', color: 'error' as const, onSelect: ask({ kind: 'remove', ...target }) })
  }
  if (self && !isOwner.value) {
    items.push({ label: t('team.leave'), icon: 'i-lucide-log-out', color: 'error' as const, onSelect: ask({ kind: 'leave' }) })
  }
  return items
}

async function changeRole(userId: string, role: AssignableRole) {
  await attempt(() => $fetch(`${teamPath.value}/members/${userId}`, { method: 'PATCH', body: { role } }), 'team.roleFailed', 'team.roleChanged')
  await refreshMembers()
}

type MemberAction = { kind: 'remove' | 'transfer', userId: string, name: string } | { kind: 'leave' | 'delete' }
const pending = ref<MemberAction | null>(null)
const confirmOpen = computed({
  get: () => pending.value !== null,
  set: (open: boolean) => {
    if (!open) pending.value = null
  },
})
const deleteConfirm = ref('')
const busy = ref(false)

const confirmTitle = computed(() => {
  const p = pending.value
  if (!p) return ''
  if (p.kind === 'remove') return t('team.removeTitle', { name: p.name })
  if (p.kind === 'transfer') return t('team.transferTitle', { name: p.name })
  if (p.kind === 'leave') return t('team.leaveTitle', { team: current.value?.name ?? '' })
  return t('team.deleteTitle', { team: current.value?.name ?? '' })
})
const confirmBody = computed(() => pending.value ? t(`team.${pending.value.kind}Body`) : '')

async function confirm() {
  const p = pending.value
  if (!p) return
  busy.value = true
  try {
    if (p.kind === 'remove') {
      if (await attempt(() => $fetch(`${teamPath.value}/members/${p.userId}`, { method: 'DELETE' }), 'team.removeFailed', 'team.removed')) await refreshMembers()
    }
    else if (p.kind === 'transfer') {
      if (await attempt(() => $fetch(`${teamPath.value}/transfer`, { method: 'POST', body: { userId: p.userId } }), 'team.transferFailed', 'team.transferred')) {
        await switchTo(currentId.value!, '/app/team')
      }
    }
    else if (p.kind === 'leave') {
      if (await attempt(() => $fetch(`${teamPath.value}/leave`, { method: 'POST' }), 'team.leaveFailed')) await afterGone()
    }
    else if (await attempt(() => $fetch(teamPath.value, { method: 'DELETE' }), 'team.deleteFailed')) {
      await afterGone()
    }
  }
  finally {
    busy.value = false
    pending.value = null
  }
}

// After leaving or deleting the current team, move to whichever team is left.
async function afterGone() {
  const teams = await load(true)
  const next = teams.items[0]
  if (next) await switchTo(next.id)
  else await navigateTo(localePath('/app/teams/new'))
}

// Invites
const inviteRole = ref<AssignableRole>('member')
const inviteRoleItems = computed(() => assignableRoles.map(value => ({
  value,
  label: t(`team.roles.${value}`),
  description: t(`team.roleHelp.${value}`),
})))
const creatingInvite = ref(false)
const createdLink = ref<string | null>(null)
async function createInvite() {
  creatingInvite.value = true
  createdLink.value = null
  try {
    const res = await $fetch<{ token: string }>(`${teamPath.value}/invites`, { method: 'POST', body: { role: inviteRole.value } })
    createdLink.value = `${window.location.origin}/invite#${res.token}`
    await refreshInvites()
  }
  catch (err) {
    toast.add({ title: t('team.inviteFailed'), description: errorText(err), color: 'error' })
  }
  finally {
    creatingInvite.value = false
  }
}

async function copyLink() {
  if (!createdLink.value) return
  try {
    await navigator.clipboard.writeText(createdLink.value)
    toast.add({ title: t('team.linkCopied'), color: 'success' })
  }
  catch {
    toast.add({ title: t('team.copyFailed'), color: 'error' })
  }
}

async function revokeInvite(id: string) {
  if (await attempt(() => $fetch(`${teamPath.value}/invites/${id}`, { method: 'DELETE' }), 'team.revokeFailed', 'team.inviteRevoked')) await refreshInvites()
}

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
</script>

<template>
  <div>
    <AppNav />
    <h1 class="text-2xl font-semibold tracking-tight">
      {{ t('team.title') }}
    </h1>
    <p class="mt-1 max-w-2xl text-(--ui-text-muted)">
      {{ t('team.lead') }}
    </p>

    <section
      v-if="team"
      aria-labelledby="team-general"
      class="form-panel mt-6"
    >
      <h2
        id="team-general"
        class="text-lg font-semibold"
      >
        {{ t('team.generalTitle') }}
      </h2>
      <p class="mt-1 text-sm text-(--ui-text-muted)">
        {{ t('team.yourRole', { role: t(`team.roles.${team.role}`) }) }}
        {{ t('team.planLine', { plan: t(`account.plans.${team.plan}`), watches: count(team.limits.watches), channels: count(team.limits.channels), members: count(team.limits.members) }) }}
      </p>
      <form
        v-if="isOwner"
        class="mt-4 grid max-w-md gap-3"
        @submit.prevent="saveName"
      >
        <UFormField
          :label="t('team.name')"
          name="name"
          required
        >
          <UInput
            v-model="name"
            class="w-full"
            maxlength="60"
            autocomplete="off"
            required
          />
        </UFormField>
        <div>
          <UButton
            type="submit"
            :loading="savingName"
            :disabled="!name.trim() || name.trim() === team.name"
          >
            {{ t('team.save') }}
          </UButton>
        </div>
      </form>
      <p
        v-else
        class="mt-3 font-medium"
      >
        {{ team.name }}
      </p>
    </section>

    <section
      aria-labelledby="team-members"
      class="form-panel mt-6"
    >
      <div class="flex flex-wrap items-baseline justify-between gap-x-4">
        <h2
          id="team-members"
          class="text-lg font-semibold"
        >
          {{ t('team.membersTitle') }}
        </h2>
        <p
          v-if="members && team"
          class="text-sm text-(--ui-text-muted)"
        >
          {{ t('team.memberSlots', { count: members.length, limit: team.limits.members }) }}
        </p>
      </div>
      <ul
        v-if="members"
        class="mt-3 divide-y divide-(--ui-border) border-t border-(--ui-border)"
      >
        <li
          v-for="member in members"
          :key="member.userId"
          class="grid grid-cols-[2rem_minmax(0,1fr)] items-center gap-x-4 gap-y-2 py-3 last:pb-0 sm:grid-cols-[2rem_minmax(0,1fr)_10rem_2rem]"
        >
          <UAvatar
            :src="member.avatarUrl ?? undefined"
            :alt="member.name"
            size="sm"
          />
          <div class="min-w-0">
            <p class="truncate font-medium">
              {{ member.name }}
              <span
                v-if="member.userId === user?.id"
                class="text-sm font-normal text-(--ui-text-muted)"
              >{{ t('team.you') }}</span>
            </p>
            <p class="text-xs text-(--ui-text-dimmed)">
              {{ t('team.joined', { when: dateTime(member.joinedAt) }) }}
            </p>
          </div>
          <!-- Below the name on narrow screens; its own two columns from sm up. -->
          <div class="col-start-2 flex items-center gap-2 sm:contents">
            <USelect
              v-if="canEdit(member)"
              :model-value="member.role as AssignableRole"
              :items="roleOptions"
              class="w-40 sm:w-full"
              :aria-label="t('team.roleOf', { name: member.name })"
              @update:model-value="(role: AssignableRole) => changeRole(member.userId, role)"
            />
            <span
              v-else
              class="flex h-8 w-40 items-center px-2.5 text-sm sm:w-full"
            >
              {{ t(`team.roles.${member.role}`) }}
            </span>
            <UDropdownMenu
              v-if="memberActions(member).length"
              :items="memberActions(member)"
              :content="{ align: 'end' }"
            >
              <UButton
                icon="i-lucide-ellipsis"
                color="neutral"
                variant="ghost"
                :aria-label="t('team.actionsFor', { name: member.name })"
              />
            </UDropdownMenu>
          </div>
        </li>
      </ul>
      <p class="mt-4 border-t border-(--ui-border) pt-3 text-xs text-(--ui-text-muted)">
        {{ t('team.rolesHelp') }}
      </p>
    </section>

    <section
      v-if="canManage"
      aria-labelledby="team-invites"
      class="form-panel mt-6"
    >
      <h2
        id="team-invites"
        class="text-lg font-semibold"
      >
        {{ t('team.invitesTitle') }}
      </h2>
      <p class="mt-1 text-sm text-(--ui-text-muted)">
        {{ t('team.invitesLead') }}
      </p>
      <form
        class="mt-4 grid gap-4"
        @submit.prevent="createInvite"
      >
        <URadioGroup
          v-model="inviteRole"
          :legend="t('team.inviteRole')"
          :items="inviteRoleItems"
          variant="card"
          orientation="horizontal"
          :ui="{ fieldset: 'grid gap-2 sm:grid-cols-3', item: 'w-full' }"
        />
        <div>
          <UButton
            type="submit"
            icon="i-lucide-link"
            :loading="creatingInvite"
          >
            {{ t('team.createInvite') }}
          </UButton>
        </div>
      </form>

      <ContentPanel
        v-if="createdLink"
        tone="info"
        class="mt-4 text-sm"
        role="status"
      >
        <p class="font-medium text-(--ui-text-highlighted)">
          {{ t('team.linkTitle') }}
        </p>
        <p class="mt-1 text-(--ui-text-muted)">
          {{ t('team.linkBody') }}
        </p>
        <code class="mt-2 block rounded-md border border-(--ui-border) bg-(--ui-bg) px-2 py-1.5 font-mono text-xs break-all">{{ createdLink }}</code>
        <div class="mt-3 flex flex-wrap gap-2">
          <UButton
            size="sm"
            color="neutral"
            variant="outline"
            icon="i-lucide-copy"
            @click="copyLink"
          >
            {{ t('team.copyLink') }}
          </UButton>
          <UButton
            size="sm"
            color="neutral"
            variant="ghost"
            @click="createdLink = null"
          >
            {{ t('team.done') }}
          </UButton>
        </div>
      </ContentPanel>

      <ul
        v-if="invites?.length"
        class="mt-4 divide-y divide-(--ui-border) border-t border-(--ui-border)"
      >
        <li
          v-for="invite in invites"
          :key="invite.id"
          class="flex flex-wrap items-center gap-x-6 gap-y-2 py-3 last:pb-0"
        >
          <div class="min-w-0 flex-1">
            <p class="font-medium">
              {{ t('team.inviteFor', { role: t(`team.roles.${invite.role}`) }) }}
            </p>
            <p class="text-xs text-(--ui-text-dimmed)">
              {{ t('team.inviteMeta', { who: invite.createdByName ?? '-', when: dateTime(invite.expiresAt) }) }}
            </p>
          </div>
          <UButton
            size="sm"
            color="neutral"
            variant="outline"
            @click="revokeInvite(invite.id)"
          >
            {{ t('team.revoke') }}
          </UButton>
        </li>
      </ul>
      <p
        v-else
        class="mt-4 text-sm text-(--ui-text-muted)"
      >
        {{ t('team.noInvites') }}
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
        {{ t('team.usageBody', { plan: t(`account.plans.${usage.plan}`) }) }}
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
          {{ t('team.usageSupporter') }}
        </template>
      </p>
    </section>

    <section
      v-if="isOwner"
      aria-labelledby="team-delete"
      class="form-panel mt-6 border-red-300 dark:border-red-900"
    >
      <h2
        id="team-delete"
        class="text-lg font-semibold"
      >
        {{ t('team.deleteSection') }}
      </h2>
      <p class="mt-1 text-sm text-(--ui-text-muted)">
        {{ t('team.deleteLead') }}
      </p>
      <form
        class="mt-4 grid max-w-md gap-3"
        @submit.prevent="pending = { kind: 'delete' }"
      >
        <UFormField
          :label="t('team.deleteConfirmLabel', { team: current?.name ?? '' })"
          name="confirm"
        >
          <UInput
            v-model="deleteConfirm"
            class="w-full"
            autocomplete="off"
          />
        </UFormField>
        <div>
          <UButton
            type="submit"
            color="error"
            :disabled="deleteConfirm.trim() !== current?.name"
          >
            {{ t('team.delete') }}
          </UButton>
        </div>
      </form>
    </section>

    <UModal
      v-model:open="confirmOpen"
      :title="confirmTitle"
      :description="confirmBody"
    >
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton
            color="neutral"
            variant="ghost"
            @click="pending = null"
          >
            {{ t('team.cancel') }}
          </UButton>
          <UButton
            :color="pending?.kind === 'transfer' ? 'primary' : 'error'"
            :loading="busy"
            @click="confirm"
          >
            {{ t('team.confirm') }}
          </UButton>
        </div>
      </template>
    </UModal>
  </div>
</template>
