<script setup lang="ts">
// A value an admin should not show by accident (on a screen share, in a screenshot):
// covered until Show is pressed, and covered again after a minute. With `load` the
// value is fetched only on Show and dropped again on Hide, so it is never in the
// page payload or the DOM while covered.
const props = defineProps<{
  // Names what is covered, for the button's accessible label: "Rules of Prod stack".
  label: string
  value?: string
  load?: () => Promise<string>
}>()
const { t } = useI18n()
const toast = useToast()

const coverAfterMs = 60_000
const id = useId()
const shown = ref(false)
const loading = ref(false)
const loaded = ref<string | null>(null)
let timer: ReturnType<typeof setTimeout> | undefined

const text = computed(() => props.load ? loaded.value : props.value)

function cover() {
  clearTimeout(timer)
  shown.value = false
  loaded.value = null
}

async function toggle() {
  if (shown.value) return cover()
  if (props.load) {
    loading.value = true
    try {
      loaded.value = await props.load()
    }
    catch {
      toast.add({ title: t('admin.covered.failed'), color: 'error' })
      return
    }
    finally {
      loading.value = false
    }
  }
  shown.value = true
  timer = setTimeout(cover, coverAfterMs)
}

onBeforeUnmount(() => clearTimeout(timer))
</script>

<template>
  <div class="flex flex-col items-start gap-2">
    <UButton
      size="xs"
      color="neutral"
      variant="outline"
      :icon="shown ? 'i-lucide-eye-off' : 'i-lucide-eye'"
      :loading="loading"
      :aria-expanded="shown"
      :aria-controls="id"
      :aria-label="shown ? t('admin.covered.hideLabel', { what: label }) : t('admin.covered.showLabel', { what: label })"
      @click="toggle"
    >
      {{ shown ? t('admin.covered.hide') : t('admin.covered.show') }}
    </UButton>
    <div :id="id">
      <pre
        v-if="shown && text !== null"
        class="max-h-64 w-56 overflow-auto text-xs break-all whitespace-pre-wrap"
      >{{ text }}</pre>
      <span
        v-else
        class="block h-3 w-32 rounded-sm bg-(--ui-bg-accented)"
        aria-hidden="true"
      />
    </div>
  </div>
</template>
