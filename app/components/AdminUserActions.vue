<script setup lang="ts">
import type { DropdownMenuItem } from '@nuxt/ui'

// Plan, suspend, restore, export and delete for one user, as a row menu in the users table
// or as buttons on the user page. Admins (yourself included) cannot be suspended or
// deleted; the server refuses it too.
const props = defineProps<{
  user: { id: string, name: string, suspendedAt: string | Date | null, admin: boolean, plan: 'free' | 'supporter' }
  layout?: 'menu' | 'buttons'
}>()
const emit = defineEmits<{ changed: [], deleted: [] }>()

const { t } = useI18n()
const toast = useToast()
const localePath = useLocalePath()

const locked = computed(() => props.user.admin)
const suspended = computed(() => Boolean(props.user.suspendedAt))
const exportUrl = computed(() => `/api/admin/users/${props.user.id}/export`)

const suspendOpen = ref(false)
const deleteOpen = ref(false)
const confirmName = ref('')
const busy = ref(false)

async function setSuspended(value: boolean) {
  busy.value = true
  try {
    await $fetch(`/api/admin/users/${props.user.id}/suspend`, { method: 'POST', body: { suspended: value } })
    toast.add({ title: t(value ? 'admin.userActions.suspendedToast' : 'admin.userActions.restoredToast', { name: props.user.name }), color: 'success' })
    suspendOpen.value = false
    emit('changed')
  }
  catch {
    toast.add({ title: t('admin.userActions.failed'), color: 'error' })
  }
  finally {
    busy.value = false
  }
}

// There is no billing yet: the plan is set by hand and applies to the user's next call.
async function setPlan() {
  const plan = props.user.plan === 'supporter' ? 'free' : 'supporter'
  busy.value = true
  try {
    await $fetch(`/api/admin/users/${props.user.id}/plan`, { method: 'POST', body: { plan } })
    toast.add({ title: t('admin.userActions.planToast', { name: props.user.name, plan: t(`admin.plans.${plan}`) }), color: 'success' })
    emit('changed')
  }
  catch {
    toast.add({ title: t('admin.userActions.failed'), color: 'error' })
  }
  finally {
    busy.value = false
  }
}

async function remove() {
  busy.value = true
  try {
    await $fetch(`/api/admin/users/${props.user.id}`, { method: 'DELETE' })
    toast.add({ title: t('admin.userActions.deletedToast', { name: props.user.name }), color: 'success' })
    deleteOpen.value = false
    emit('deleted')
  }
  catch {
    toast.add({ title: t('admin.userActions.failed'), color: 'error' })
  }
  finally {
    busy.value = false
  }
}

function openDelete() {
  confirmName.value = ''
  deleteOpen.value = true
}

function download() {
  // The export answers with Content-Disposition: attachment, so the page stays put.
  window.location.assign(exportUrl.value)
}

const menuItems = computed<DropdownMenuItem[][]>(() => [
  [
    { label: t('admin.userActions.view'), icon: 'i-lucide-user', to: localePath(`/app/admin/users/${props.user.id}`) },
    { label: t('admin.userActions.export'), icon: 'i-lucide-download', onSelect: download },
    { label: t(props.user.plan === 'supporter' ? 'admin.userActions.makeFree' : 'admin.userActions.makeSupporter'), icon: 'i-lucide-badge-check', onSelect: setPlan },
  ],
  [
    suspended.value
      ? { label: t('admin.userActions.restore'), icon: 'i-lucide-user-check', disabled: locked.value, onSelect: () => setSuspended(false) }
      : { label: t('admin.userActions.suspend'), icon: 'i-lucide-user-x', disabled: locked.value, onSelect: () => { suspendOpen.value = true } },
    { label: t('admin.userActions.delete'), icon: 'i-lucide-trash-2', color: 'error', disabled: locked.value, onSelect: openDelete },
  ],
])
</script>

<template>
  <div class="inline-flex">
    <UDropdownMenu
      v-if="layout !== 'buttons'"
      :items="menuItems"
      :content="{ align: 'end' }"
    >
      <UButton
        size="xs"
        color="neutral"
        variant="ghost"
        icon="i-lucide-ellipsis"
        :aria-label="t('admin.userActions.menu', { name: user.name })"
      />
    </UDropdownMenu>

    <div
      v-else
      class="flex flex-wrap items-center gap-2"
    >
      <UButton
        color="neutral"
        variant="outline"
        icon="i-lucide-download"
        @click="download"
      >
        {{ t('admin.userActions.export') }}
      </UButton>
      <UButton
        color="neutral"
        variant="outline"
        icon="i-lucide-badge-check"
        :loading="busy"
        @click="setPlan"
      >
        {{ t(user.plan === 'supporter' ? 'admin.userActions.makeFree' : 'admin.userActions.makeSupporter') }}
      </UButton>
      <UButton
        v-if="suspended"
        color="neutral"
        variant="outline"
        icon="i-lucide-user-check"
        :disabled="locked"
        :loading="busy"
        @click="setSuspended(false)"
      >
        {{ t('admin.userActions.restore') }}
      </UButton>
      <UButton
        v-else
        color="warning"
        variant="outline"
        icon="i-lucide-user-x"
        :disabled="locked"
        @click="suspendOpen = true"
      >
        {{ t('admin.userActions.suspend') }}
      </UButton>
      <UButton
        color="error"
        variant="outline"
        icon="i-lucide-trash-2"
        :disabled="locked"
        @click="openDelete"
      >
        {{ t('admin.userActions.delete') }}
      </UButton>
    </div>

    <UModal
      v-model:open="suspendOpen"
      :title="t('admin.userActions.suspendTitle', { name: user.name })"
      :description="t('admin.userActions.suspendBody')"
    >
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton
            color="neutral"
            variant="ghost"
            @click="suspendOpen = false"
          >
            {{ t('admin.userActions.cancel') }}
          </UButton>
          <UButton
            color="warning"
            :loading="busy"
            @click="setSuspended(true)"
          >
            {{ t('admin.userActions.suspend') }}
          </UButton>
        </div>
      </template>
    </UModal>

    <UModal
      v-model:open="deleteOpen"
      :title="t('admin.userActions.deleteTitle', { name: user.name })"
      :description="t('admin.userActions.deleteBody')"
    >
      <template #body>
        <UFormField
          :label="t('admin.userActions.confirmLabel', { name: user.name })"
          name="confirm-name"
        >
          <UInput
            v-model="confirmName"
            class="w-full"
            autocomplete="off"
          />
        </UFormField>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton
            color="neutral"
            variant="ghost"
            @click="deleteOpen = false"
          >
            {{ t('admin.userActions.cancel') }}
          </UButton>
          <UButton
            color="error"
            :disabled="confirmName.trim() !== user.name"
            :loading="busy"
            @click="remove"
          >
            {{ t('admin.userActions.deleteConfirm') }}
          </UButton>
        </div>
      </template>
    </UModal>
  </div>
</template>
