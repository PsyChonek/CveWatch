<script setup lang="ts">
// Vendor or product names for the CVE filters: several at once as chips, picked from
// the names the records use or typed as free text that matches any part of a name.
// The typed text stays in the field until it is picked, so the filter form can add
// it on Apply (`search` is bound for that).
const props = defineProps<{ field: 'vendor' | 'product', vendors?: string[], placeholder?: string }>()
const model = defineModel<string[]>({ required: true })
const search = defineModel<string>('search', { default: '' })
const { t } = useI18n()
const { count } = useFormat()

interface Suggestion { value: string, vendor: string, count: number }
interface Item { label: string, description?: string }

const suggestions = ref<Item[]>([])
const loading = ref(false)
let timer: ReturnType<typeof setTimeout> | undefined

watch(search, (text) => {
  clearTimeout(timer)
  const q = text.trim()
  if (q.length < 2) {
    suggestions.value = []
    return
  }
  timer = setTimeout(async () => {
    loading.value = true
    try {
      const rows = await $fetch<Suggestion[]>('/api/products', {
        query: { field: props.field, q, vendor: props.field === 'product' ? props.vendors : undefined },
      })
      if (search.value.trim() !== q) return
      suggestions.value = rows.map(r => ({
        label: r.value,
        description: props.field === 'product'
          ? t('feed.suggestProduct', { vendor: r.vendor, count: count(r.count) })
          : t('feed.suggestCount', { count: count(r.count) }),
      }))
    }
    catch {
      suggestions.value = []
    }
    finally {
      loading.value = false
    }
  }, 200)
})
onScopeDispose(() => clearTimeout(timer))

const selected = computed<Item[]>({
  get: () => model.value.map(label => ({ label })),
  set: items => (model.value = [...new Set(items.map(i => i.label))]),
})

function create(text: string) {
  const value = text.trim()
  if (value && !model.value.includes(value)) model.value = [...model.value, value]
  search.value = ''
}
</script>

<template>
  <UInputMenu
    v-model="selected"
    v-model:search-term="search"
    :items="suggestions"
    multiple
    by="label"
    ignore-filter
    :create-item="{ position: 'top', when: 'always' }"
    :reset-search-term-on-blur="false"
    :loading="loading"
    :placeholder="model.length ? undefined : placeholder"
    class="w-full"
    :ui="{ content: 'min-w-(--reka-combobox-trigger-width) w-auto max-w-[min(32rem,90vw)]', tagsInput: 'w-16 min-w-0' }"
    @create="create"
  >
    <template #empty="{ searchTerm }">
      {{ searchTerm.trim().length < 2 ? t('feed.typeToSearch') : loading ? t('common.loading') : t('feed.noNames') }}
    </template>
    <template #create-item-label="{ item }">
      {{ t('feed.containsText', { text: item }) }}
    </template>
  </UInputMenu>
</template>
