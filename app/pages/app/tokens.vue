<script setup lang="ts">
definePageMeta({ middleware: 'auth' })
const { t } = useI18n()
const localePath = useLocalePath()
const toast = useToast()
const { dateTime, relative } = useFormat()
useSeoMeta({ title: () => t('tokens.title'), robots: 'noindex' })

// Lazy: the page and its create form show at once, the list fills in.
const { data: tokens, refresh, status } = await useFetch('/api/tokens', { lazy: true })
const loading = computed(() => !tokens.value && status.value === 'pending')
const now = useState('tokens-now', () => Date.now())

type Access = 'read' | 'write'
// The select works with strings; "never" is sent as null.
const expiryChoices = ['never', '30', '90', '365'] as const
const form = reactive({ name: '', access: 'read' as Access, expiry: 'never' as typeof expiryChoices[number] })
// A viewer's tokens can only read, whatever the form says, so the form offers read only.
const accessOptions = computed(() => (tokens.value?.readOnly ? ['read'] as const : ['read', 'write'] as const).map(value => ({ value, label: t(`tokens.access.${value}`) })))
const { current } = useTeam()
const expiryOptions = computed(() => expiryChoices.map(value => ({ value, label: t(`tokens.expiry.${value}`) })))
const siteUrl = useRuntimeConfig().public.siteUrl

const creating = ref(false)
const created = ref<{ name: string, token: string } | null>(null)

function errorText(err: unknown): string | undefined {
  return (err as { data?: { statusMessage?: string } }).data?.statusMessage
}

async function create() {
  creating.value = true
  created.value = null
  try {
    const res = await $fetch<{ token: string }>('/api/tokens', {
      method: 'POST',
      body: {
        name: form.name.trim(),
        scopes: form.access === 'write' ? ['read', 'write'] : ['read'],
        expiresInDays: form.expiry === 'never' ? null : Number(form.expiry),
      },
    })
    created.value = { name: form.name.trim(), token: res.token }
    form.name = ''
    await refresh()
  }
  catch (err) {
    toast.add({ title: t('tokens.createFailed'), description: errorText(err), color: 'error' })
  }
  finally {
    creating.value = false
  }
}

async function copyText(text: string, doneKey: string) {
  try {
    await navigator.clipboard.writeText(text)
    toast.add({ title: t(doneKey), color: 'success' })
  }
  catch {
    toast.add({ title: t('tokens.copyFailed'), color: 'error' })
  }
}

// Once a token was just created its value is in the command, so it works on paste.
const mcpUrl = `${siteUrl}/mcp`
const claudeCommand = computed(() => `claude mcp add --transport http cvewatch ${mcpUrl} --header "Authorization: Bearer ${created.value?.token ?? 'YOUR_TOKEN'}"`)

const revoking = ref<{ id: string, name: string } | null>(null)
const revokeOpen = computed({
  get: () => revoking.value !== null,
  set: (open: boolean) => {
    if (!open) revoking.value = null
  },
})
const busy = ref(false)

async function revoke() {
  if (!revoking.value) return
  busy.value = true
  try {
    await $fetch(`/api/tokens/${revoking.value.id}`, { method: 'DELETE' })
    toast.add({ title: t('tokens.revoked') })
    revoking.value = null
    await refresh()
  }
  catch {
    toast.add({ title: t('tokens.revokeFailed'), color: 'error' })
  }
  finally {
    busy.value = false
  }
}

function expired(expiresAt: string | null) {
  return expiresAt !== null && new Date(expiresAt).getTime() <= now.value
}
</script>

<template>
  <div>
    <AppNav />
    <h1 class="text-2xl font-semibold tracking-tight">
      {{ t('tokens.title') }}
    </h1>
    <p class="mt-1 max-w-2xl text-(--ui-text-muted)">
      {{ t('tokens.lead') }}
    </p>
    <p
      v-if="current"
      class="mt-2 max-w-2xl text-sm text-(--ui-text-muted)"
    >
      {{ t('tokens.teamScope', { team: current.name }) }}
    </p>
    <p class="mt-2 text-sm">
      <a
        href="/api/v1/openapi.json"
        class="link"
      >{{ t('tokens.docs') }}</a>
    </p>

    <section
      aria-labelledby="tokens-list"
      class="form-panel mt-6"
    >
      <div class="flex flex-wrap items-baseline justify-between gap-x-4">
        <h2
          id="tokens-list"
          class="text-lg font-semibold"
        >
          {{ t('tokens.listTitle') }}
        </h2>
        <p
          v-if="tokens"
          class="text-sm text-(--ui-text-muted)"
        >
          {{ t('tokens.slots', { active: tokens.items.filter(i => !expired(i.expiresAt)).length, limit: tokens.limit }) }}
        </p>
      </div>

      <SkeletonList
        v-if="loading"
        :rows="2"
        plain
        class="mt-3 border-t border-(--ui-border)"
      />
      <EmptyState
        v-else-if="tokens && !tokens.items.length"
        class="mt-3"
        :text="t('tokens.empty')"
        icon="i-lucide-key-round"
      />
      <ul
        v-else-if="tokens"
        class="mt-3 divide-y divide-(--ui-border) border-t border-(--ui-border)"
      >
        <li
          v-for="item in tokens.items"
          :key="item.id"
          class="flex flex-wrap items-center gap-x-6 gap-y-2 py-3 last:pb-0"
        >
          <div class="min-w-0 flex-1">
            <p class="font-medium">
              {{ item.name }}
              <UBadge
                :color="item.scopes.includes('write') ? 'warning' : 'neutral'"
                variant="subtle"
                size="sm"
                class="ml-2 align-middle"
              >
                {{ t(`tokens.access.${item.scopes.includes('write') ? 'write' : 'read'}`) }}
              </UBadge>
              <UBadge
                v-if="expired(item.expiresAt)"
                color="error"
                variant="subtle"
                size="sm"
                class="ml-1 align-middle"
              >
                {{ t('tokens.expired') }}
              </UBadge>
            </p>
            <p class="font-mono text-xs text-(--ui-text-muted)">
              {{ item.prefix }}...
            </p>
            <p class="text-xs text-(--ui-text-dimmed)">
              {{ item.lastUsedAt ? t('tokens.lastUsed', { when: relative(item.lastUsedAt, now) }) : t('tokens.neverUsed') }}
              ·
              {{ item.expiresAt ? t('tokens.expiresOn', { when: dateTime(item.expiresAt) }) : t('tokens.noExpiry') }}
            </p>
          </div>
          <UButton
            size="sm"
            color="neutral"
            variant="outline"
            :aria-label="t('tokens.revokeLabel', { name: item.name })"
            @click="revoking = { id: item.id, name: item.name }"
          >
            {{ t('tokens.revoke') }}
          </UButton>
        </li>
      </ul>
    </section>

    <section
      aria-labelledby="tokens-create"
      class="form-panel mt-6"
    >
      <h2
        id="tokens-create"
        class="text-lg font-semibold"
      >
        {{ t('tokens.createTitle') }}
      </h2>
      <form
        class="mt-4 grid items-start gap-4 sm:grid-cols-[1fr_12rem_12rem]"
        @submit.prevent="create"
      >
        <UFormField
          :label="t('tokens.name')"
          name="name"
          :help="t('tokens.nameHelp')"
          required
        >
          <UInput
            v-model="form.name"
            class="w-full"
            maxlength="60"
            autocomplete="off"
            required
          />
        </UFormField>
        <UFormField
          :label="t('tokens.accessLabel')"
          name="access"
        >
          <USelect
            v-model="form.access"
            :items="accessOptions"
            class="w-full"
          />
        </UFormField>
        <UFormField
          :label="t('tokens.expiresLabel')"
          name="expires"
        >
          <USelect
            v-model="form.expiry"
            :items="expiryOptions"
            class="w-full"
          />
        </UFormField>
        <div class="sm:col-span-3">
          <UButton
            type="submit"
            :loading="creating"
            :disabled="!form.name.trim()"
          >
            {{ t('tokens.create') }}
          </UButton>
        </div>
      </form>

      <ContentPanel
        v-if="created"
        tone="info"
        class="mt-4 text-sm"
        role="status"
      >
        <p class="font-medium text-(--ui-text-highlighted)">
          {{ t('tokens.createdTitle', { name: created.name }) }}
        </p>
        <p class="mt-1 text-(--ui-text-muted)">
          {{ t('tokens.createdBody') }}
        </p>
        <code class="mt-2 block rounded-md border border-(--ui-border) bg-(--ui-bg) px-2 py-1.5 font-mono text-xs break-all">{{ created.token }}</code>
        <div class="mt-3 flex flex-wrap gap-2">
          <UButton
            size="sm"
            color="neutral"
            variant="outline"
            icon="i-lucide-copy"
            @click="copyText(created.token, 'tokens.copied')"
          >
            {{ t('tokens.copy') }}
          </UButton>
          <UButton
            size="sm"
            color="neutral"
            variant="ghost"
            @click="created = null"
          >
            {{ t('tokens.done') }}
          </UButton>
        </div>
        <p class="mt-3 text-xs text-(--ui-text-muted)">
          {{ t('tokens.example') }}
        </p>
        <code class="mt-1 block font-mono text-xs break-all">curl -H "Authorization: Bearer {{ created.token.slice(0, 10) }}..." {{ siteUrl }}/api/v1/kev</code>
      </ContentPanel>
    </section>

    <section
      aria-labelledby="tokens-agent"
      class="form-panel mt-6"
    >
      <h2
        id="tokens-agent"
        class="text-lg font-semibold"
      >
        {{ t('tokens.agentTitle') }}
      </h2>
      <p class="mt-1 text-sm text-(--ui-text-muted)">
        {{ t('tokens.agentLead') }}
      </p>
      <div class="mt-4 grid items-start gap-4">
        <div>
          <p class="text-sm font-medium">
            {{ t('tokens.agentUrl') }}
          </p>
          <div class="mt-1 flex flex-wrap items-center gap-2">
            <code class="min-w-0 grow basis-full rounded-md sm:basis-0 border border-(--ui-border) bg-(--ui-bg) px-2 py-1.5 font-mono text-xs break-all">{{ mcpUrl }}</code>
            <UButton
              size="sm"
              color="neutral"
              variant="outline"
              icon="i-lucide-copy"
              @click="copyText(mcpUrl, 'tokens.urlCopied')"
            >
              {{ t('tokens.copyUrl') }}
            </UButton>
          </div>
        </div>
        <div>
          <p class="text-sm font-medium">
            {{ t('tokens.agentCommand') }}
          </p>
          <div class="mt-1 flex flex-wrap items-start gap-2">
            <code class="min-w-0 grow basis-full rounded-md sm:basis-0 border border-(--ui-border) bg-(--ui-bg) px-2 py-1.5 font-mono text-xs break-words">{{ claudeCommand }}</code>
            <UButton
              size="sm"
              color="neutral"
              variant="outline"
              icon="i-lucide-copy"
              @click="copyText(claudeCommand, 'tokens.commandCopied')"
            >
              {{ t('tokens.copyCommand') }}
            </UButton>
          </div>
          <p class="mt-1 text-xs text-(--ui-text-muted)">
            {{ created ? t('tokens.agentWithToken') : t('tokens.agentPlaceholder') }}
          </p>
        </div>
        <div>
          <p class="text-sm font-medium">
            {{ t('tokens.agentSkill') }}
          </p>
          <SkillInstall class="mt-1" />
          <p class="mt-1 text-xs text-(--ui-text-muted)">
            {{ t('tokens.agentSkillHelp') }}
            <NuxtLink
              :to="localePath('/guide') + '#agent'"
              class="link"
            >{{ t('tokens.agentSkillMore') }}</NuxtLink>
          </p>
        </div>
      </div>
      <p class="mt-3 text-xs text-(--ui-text-muted)">
        {{ t('tokens.agentAccess') }}
      </p>
    </section>

    <UModal
      v-model:open="revokeOpen"
      :title="t('tokens.revokeTitle', { name: revoking?.name ?? '' })"
      :description="t('tokens.revokeBody')"
    >
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton
            color="neutral"
            variant="ghost"
            @click="revoking = null"
          >
            {{ t('tokens.cancel') }}
          </UButton>
          <UButton
            color="error"
            :loading="busy"
            @click="revoke"
          >
            {{ t('tokens.revoke') }}
          </UButton>
        </div>
      </template>
    </UModal>
  </div>
</template>
