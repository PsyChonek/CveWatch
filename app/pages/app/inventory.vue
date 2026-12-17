<script setup lang="ts">
import type { CatalogProduct, InventoryItem, InventoryKind } from '~~/shared/catalog'
import { ecosystems } from '~~/shared/types'
import type { Ecosystem } from '~~/shared/types'

interface InventoryView extends InventoryItem {
  catalog: CatalogProduct | null
  watches: { id: string, name: string, enabled: boolean }[]
}

definePageMeta({ middleware: 'auth' })
const { t } = useI18n()
const toast = useToast()
const localePath = useLocalePath()
const { count } = useFormat()
const team = useTeam()
const canWrite = computed(() => team.allows('write'))
useSeoMeta({ title: () => t('inventory.title'), robots: 'noindex' })

// Lazy: the add form shows at once, the list fills in.
const { data: items, refresh, status } = await useFetch<InventoryView[]>('/api/inventory', { key: 'inventory', lazy: true })
const loading = computed(() => !items.value && status.value === 'pending')

const form = reactive({ kind: 'product' as InventoryKind, vendor: '', product: '', ecosystem: 'npm' as Ecosystem, name: '', versions: '', note: '' })
const editing = ref<InventoryView | null>(null)
const saving = ref(false)
const kindOptions = computed(() => [
  { label: t('inventory.kindProduct'), value: 'product' },
  { label: t('inventory.kindPackage'), value: 'package' },
])
const ecosystemOptions = ecosystems.map(e => ({ label: e, value: e }))

function errorText(err: unknown): string | undefined {
  return (err as { data?: { statusMessage?: string } }).data?.statusMessage
}

// "4.17.20, 4.17.21" to a list, like the watch form.
function parseVersions(text: string): string[] {
  return [...new Set(text.split(/[\s,]+/).map(v => v.trim().slice(0, 64)).filter(Boolean))].slice(0, 20)
}

// Catalog search for the product fields: picking a result fills in the names exactly as
// the CVE records spell them, which is what makes the suggested rules match.
const catalogQuery = ref('')
const catalogHits = ref<CatalogProduct[]>([])
let searchTimer: ReturnType<typeof setTimeout> | undefined
watch(catalogQuery, (text) => {
  clearTimeout(searchTimer)
  const q = text.trim()
  if (q.length < 2) {
    catalogHits.value = []
    return
  }
  searchTimer = setTimeout(async () => {
    try {
      const res = await $fetch<{ items: CatalogProduct[] }>('/api/catalog/products', { query: { q } })
      if (catalogQuery.value.trim() === q) catalogHits.value = res.items.slice(0, 8)
    }
    catch {
      catalogHits.value = []
    }
  }, 250)
})
onScopeDispose(() => clearTimeout(searchTimer))

function pick(p: CatalogProduct) {
  form.vendor = p.vendor
  form.product = p.product
  catalogQuery.value = ''
  catalogHits.value = []
}

function resetForm() {
  editing.value = null
  Object.assign(form, { vendor: '', product: '', name: '', versions: '', note: '' })
}

function startEdit(item: InventoryView) {
  editing.value = item
  Object.assign(form, {
    kind: item.kind,
    vendor: item.kind === 'product' ? item.vendor : '',
    product: item.kind === 'product' ? item.product : '',
    ecosystem: item.ecosystem ?? 'npm',
    name: item.kind === 'package' ? item.product : '',
    versions: item.versions.join(', '),
    note: item.note ?? '',
  })
  void nextTick(() => document.getElementById('inventory-form')?.scrollIntoView({ block: 'start' }))
}

async function save() {
  saving.value = true
  const versions = parseVersions(form.versions)
  const note = form.note.trim() || null
  try {
    if (editing.value) {
      await $fetch(`/api/inventory/${editing.value.id}`, { method: 'PATCH', body: { versions, note } })
      toast.add({ title: t('inventory.saved'), color: 'success' })
    }
    else {
      const item = form.kind === 'product'
        ? { kind: 'product', vendor: form.vendor.trim(), product: form.product.trim(), versions, note }
        : { kind: 'package', ecosystem: form.ecosystem, name: form.name.trim(), versions, note }
      const res = await $fetch<{ added: number }>('/api/inventory', { method: 'POST', body: { items: [item] } })
      toast.add({ title: res.added ? t('inventory.added') : t('inventory.alreadyThere'), color: res.added ? 'success' : 'neutral' })
    }
    resetForm()
    await refresh()
  }
  catch (err) {
    toast.add({ title: t('inventory.saveFailed'), description: errorText(err), color: 'error' })
  }
  finally {
    saving.value = false
  }
}

async function remove(item: InventoryView) {
  try {
    await $fetch(`/api/inventory/${item.id}`, { method: 'DELETE' })
    selected.value = selected.value.filter(id => id !== item.id)
    if (editing.value?.id === item.id) resetForm()
    await refresh()
  }
  catch (err) {
    toast.add({ title: t('inventory.saveFailed'), description: errorText(err), color: 'error' })
  }
}

const canSave = computed(() => editing.value
  || (form.kind === 'product' ? form.product.trim().length >= 2 : form.name.trim().length > 0))

// Items picked for a new watch. "Select unwatched" picks what no watch covers yet.
const selected = ref<string[]>([])
const unwatched = computed(() => (items.value ?? []).filter(i => !i.watches.length))
function toggle(id: string, on: boolean) {
  selected.value = on ? [...new Set([...selected.value, id])] : selected.value.filter(x => x !== id)
}
const watchLink = (ids: string[]) => localePath({ path: '/app/watches/new', query: { inventory: ids.join(',') } })
const itemName = (i: InventoryItem) => i.kind === 'package' ? `${i.ecosystem}:${i.product}` : i.product
</script>

<template>
  <div>
    <AppNav />
    <PageHeader
      :title="t('inventory.title')"
      :lead="t('inventory.lead')"
    />
    <ViewerNotice
      v-if="!canWrite"
      class="mb-6"
    />

    <form
      v-if="canWrite"
      id="inventory-form"
      class="form-panel mb-8 scroll-mt-24"
      @submit.prevent="save"
    >
      <h2 class="text-lg font-semibold">
        {{ editing ? t('inventory.editTitle', { name: itemName(editing) }) : t('inventory.addTitle') }}
      </h2>

      <div
        v-if="!editing"
        class="mt-4 grid items-start gap-4 sm:grid-cols-[12rem_1fr]"
      >
        <UFormField
          :label="t('inventory.kind')"
          name="kind"
        >
          <USelect
            v-model="form.kind"
            :items="kindOptions"
            class="w-full"
          />
        </UFormField>
        <UFormField
          v-if="form.kind === 'product'"
          :label="t('inventory.findInCatalog')"
          name="catalog"
          :help="t('inventory.findHelp')"
        >
          <UInput
            v-model="catalogQuery"
            class="w-full"
            icon="i-lucide-search"
            autocomplete="off"
            :placeholder="t('catalog.searchPlaceholder')"
          />
        </UFormField>
      </div>

      <ul
        v-if="!editing && catalogHits.length"
        class="mt-3 flex flex-wrap gap-2"
        :aria-label="t('inventory.catalogHits')"
      >
        <li
          v-for="p in catalogHits"
          :key="p.slug"
        >
          <UButton
            size="xs"
            color="neutral"
            variant="outline"
            @click="pick(p)"
          >
            {{ p.product }}<span
              v-if="p.vendor"
              class="text-(--ui-text-muted)"
            >, {{ p.vendor }}</span>
            <span class="text-(--ui-text-muted)">({{ t('inventory.cveCount', { count: count(p.cveCount) }) }})</span>
          </UButton>
        </li>
      </ul>

      <div class="mt-4 grid items-start gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <template v-if="form.kind === 'product'">
          <UFormField
            :label="t('rule.vendor')"
            name="vendor"
          >
            <UInput
              v-model="form.vendor"
              class="w-full"
              maxlength="100"
              :disabled="Boolean(editing)"
              :placeholder="t('rule.vendorPlaceholder')"
            />
          </UFormField>
          <UFormField
            :label="t('rule.product')"
            name="product"
            required
          >
            <UInput
              v-model="form.product"
              class="w-full"
              maxlength="100"
              :disabled="Boolean(editing)"
              :placeholder="t('rule.productPlaceholder')"
            />
          </UFormField>
        </template>
        <template v-else>
          <UFormField
            :label="t('inventory.ecosystem')"
            name="ecosystem"
          >
            <USelect
              v-model="form.ecosystem"
              :items="ecosystemOptions"
              class="w-full"
              :disabled="Boolean(editing)"
            />
          </UFormField>
          <UFormField
            :label="t('inventory.packageName')"
            name="name"
            required
          >
            <UInput
              v-model="form.name"
              class="w-full"
              maxlength="214"
              :disabled="Boolean(editing)"
              placeholder="lodash"
            />
          </UFormField>
        </template>
        <UFormField
          :label="t('inventory.versions')"
          name="versions"
          :help="t('inventory.versionsHelp')"
        >
          <UInput
            v-model="form.versions"
            class="w-full font-mono"
            autocomplete="off"
            placeholder="4.17.21"
          />
        </UFormField>
        <UFormField
          :label="t('inventory.note')"
          name="note"
          :help="t('inventory.noteHelp')"
        >
          <UInput
            v-model="form.note"
            class="w-full"
            maxlength="200"
            autocomplete="off"
          />
        </UFormField>
      </div>

      <div class="mt-4 flex flex-wrap gap-2">
        <UButton
          type="submit"
          :loading="saving"
          :disabled="!canSave"
        >
          {{ editing ? t('inventory.save') : t('inventory.add') }}
        </UButton>
        <UButton
          v-if="editing"
          color="neutral"
          variant="ghost"
          @click="resetForm"
        >
          {{ t('inventory.cancel') }}
        </UButton>
      </div>
    </form>

    <section aria-labelledby="inventory-list">
      <div class="mb-3 flex flex-wrap items-center justify-between gap-3">
        <h2
          id="inventory-list"
          class="text-lg font-semibold tracking-tight text-(--ui-text-highlighted)"
        >
          {{ t('inventory.listTitle') }}
        </h2>
        <div
          v-if="canWrite && items?.length"
          class="flex flex-wrap gap-2"
        >
          <UButton
            v-if="unwatched.length"
            color="neutral"
            variant="outline"
            size="sm"
            @click="selected = unwatched.map(i => i.id)"
          >
            {{ t('inventory.selectUnwatched', { count: unwatched.length }) }}
          </UButton>
          <UButton
            size="sm"
            icon="i-lucide-bell-plus"
            :to="selected.length ? watchLink(selected) : undefined"
            :disabled="!selected.length"
          >
            {{ t('inventory.watchSelected', { count: selected.length }) }}
          </UButton>
        </div>
      </div>

      <SkeletonTable v-if="loading" />
      <EmptyState
        v-else-if="!items?.length"
        icon="i-lucide-package-search"
        :text="t('inventory.empty')"
      />
      <DataTable
        v-else
        :caption="t('inventory.listTitle')"
      >
        <thead>
          <tr>
            <th
              v-if="canWrite"
              scope="col"
              class="w-10"
            >
              <span class="sr-only">{{ t('inventory.select') }}</span>
            </th>
            <th scope="col">
              {{ t('inventory.colItem') }}
            </th>
            <th scope="col">
              {{ t('inventory.versions') }}
            </th>
            <th
              scope="col"
              class="text-right"
            >
              {{ t('catalog.colCves') }}
            </th>
            <th
              scope="col"
              class="text-right"
            >
              {{ t('catalog.colKev') }}
            </th>
            <th scope="col">
              {{ t('inventory.colWatched') }}
            </th>
            <th
              v-if="canWrite"
              scope="col"
            >
              <span class="sr-only">{{ t('inventory.actions') }}</span>
            </th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="item in items"
            :key="item.id"
          >
            <td v-if="canWrite">
              <UCheckbox
                :model-value="selected.includes(item.id)"
                :aria-label="t('inventory.selectItem', { name: itemName(item) })"
                @update:model-value="(v: boolean | 'indeterminate') => toggle(item.id, v === true)"
              />
            </td>
            <th
              scope="row"
              class="font-medium"
            >
              <NuxtLink
                v-if="item.catalog"
                :to="localePath(`/products/${item.catalog.slug}`)"
                class="link"
              >{{ itemName(item) }}</NuxtLink>
              <span
                v-else
                :class="item.kind === 'package' ? 'font-mono' : ''"
              >{{ itemName(item) }}</span>
              <span class="block text-xs font-normal text-(--ui-text-muted)">
                {{ item.kind === 'package' ? t('inventory.kindPackage') : (item.vendor || t('catalog.noVendor')) }}<template v-if="item.note">, {{ item.note }}</template>
              </span>
            </th>
            <td class="font-mono text-xs">
              {{ item.versions.length ? item.versions.join(', ') : '-' }}
            </td>
            <td class="text-right">
              {{ item.catalog ? count(item.catalog.cveCount) : '-' }}
            </td>
            <td class="text-right">
              {{ item.catalog ? count(item.catalog.kevCount) : '-' }}
            </td>
            <td>
              <ul
                v-if="item.watches.length"
                class="space-y-0.5"
              >
                <li
                  v-for="w in item.watches"
                  :key="w.id"
                >
                  <NuxtLink
                    :to="localePath(`/app/watches/${w.id}`)"
                    class="link"
                  >{{ w.name }}</NuxtLink>
                  <span
                    v-if="!w.enabled"
                    class="text-xs text-(--ui-text-muted)"
                  > ({{ t('watch.paused') }})</span>
                </li>
              </ul>
              <StatusTag
                v-else
                state="warning"
                :label="t('inventory.notWatched')"
              />
            </td>
            <td
              v-if="canWrite"
              class="whitespace-nowrap text-right"
            >
              <UButton
                v-if="!item.watches.length"
                size="xs"
                variant="ghost"
                :to="watchLink([item.id])"
              >
                {{ t('inventory.watch') }}
              </UButton>
              <UButton
                size="xs"
                color="neutral"
                variant="ghost"
                @click="startEdit(item)"
              >
                {{ t('inventory.edit') }}
              </UButton>
              <UButton
                size="xs"
                color="error"
                variant="ghost"
                :aria-label="t('inventory.removeItem', { name: itemName(item) })"
                @click="remove(item)"
              >
                {{ t('inventory.remove') }}
              </UButton>
            </td>
          </tr>
        </tbody>
      </DataTable>
    </section>
  </div>
</template>
