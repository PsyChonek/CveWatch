<script setup lang="ts">
// Horizontal bars, one per named row, on one baseline. `inline` puts name, bar and value
// on one line for short names; `stacked` puts the name and value above a full-width bar
// for long ones. The share sits in the accessible text and the title, the bar end shows
// only the count. A row links to `to` (in-app) or `href` (external) when given.
export interface BarListItem {
  key: string
  label: string
  value: number
  color: string
  hint?: string
  hintCode?: boolean // set for identifiers like CWE-79, shown in the code font
  to?: string | { path: string, query?: Record<string, string> }
  href?: string
}

const props = withDefaults(defineProps<{
  items: BarListItem[]
  title: string
  subtitle?: string
  layout?: 'inline' | 'stacked'
  shareOfTotal?: boolean
}>(), { layout: 'inline', subtitle: undefined, shareOfTotal: true })

const { count, percent } = useFormat()

const max = computed(() => Math.max(1, ...props.items.map(i => i.value)))
const total = computed(() => props.items.reduce((s, i) => s + i.value, 0))

function share(item: BarListItem) {
  return props.shareOfTotal ? ` (${percent(total.value ? item.value / total.value : 0, 0)})` : ''
}
</script>

<template>
  <figure class="min-w-0 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4">
    <figcaption>
      <p class="font-semibold text-(--ui-text-highlighted)">
        {{ title }}
      </p>
      <p
        v-if="subtitle"
        class="text-sm text-(--ui-text-muted)"
      >
        {{ subtitle }}
      </p>
    </figcaption>

    <dl
      v-if="layout === 'inline'"
      class="mt-4 space-y-3"
    >
      <div
        v-for="item in items"
        :key="item.key"
        class="grid grid-cols-[6.5rem_1fr] items-center gap-3 text-sm"
        :title="`${item.label}: ${count(item.value)}${share(item)}`"
      >
        <dt class="truncate text-(--ui-text-muted)">
          {{ item.label }}
        </dt>
        <dd class="flex min-w-0 items-center gap-2">
          <span
            class="h-4 rounded-r-[4px]"
            :style="{ width: `${(item.value / max) * 85}%`, background: item.color, minWidth: item.value ? '2px' : '0' }"
            aria-hidden="true"
          />
          <span class="font-medium whitespace-nowrap text-(--ui-text-highlighted)">{{ count(item.value) }}</span>
          <span
            v-if="shareOfTotal"
            class="sr-only"
          >{{ share(item) }}</span>
        </dd>
      </div>
    </dl>

    <ol
      v-else
      class="mt-4 space-y-3"
    >
      <li
        v-for="item in items"
        :key="item.key"
        class="text-sm"
        :title="`${item.label}: ${count(item.value)}${share(item)}`"
      >
        <div class="flex items-baseline justify-between gap-3">
          <span class="min-w-0 truncate">
            <NuxtLinkLocale
              v-if="item.to"
              :to="item.to"
              class="link"
            >
              {{ item.label }}
            </NuxtLinkLocale>
            <a
              v-else-if="item.href"
              :href="item.href"
              class="link"
              rel="noopener noreferrer"
            >{{ item.label }}</a>
            <span
              v-else
              class="text-(--ui-text-highlighted)"
            >{{ item.label }}</span>
            <span
              v-if="item.hint"
              class="ml-2 text-xs text-(--ui-text-muted)"
              :class="{ 'font-mono': item.hintCode }"
            >{{ item.hint }}</span>
          </span>
          <span class="font-medium whitespace-nowrap text-(--ui-text-highlighted)">
            {{ count(item.value) }}<span
              v-if="shareOfTotal"
              class="sr-only"
            >{{ share(item) }}</span>
          </span>
        </div>
        <div
          class="mt-1 h-2 rounded-r-[4px]"
          :style="{ width: `${(item.value / max) * 100}%`, background: item.color, minWidth: item.value ? '2px' : '0' }"
          aria-hidden="true"
        />
      </li>
    </ol>
  </figure>
</template>
