<script setup lang="ts">
// Column chart in plain HTML: stacked when there are several series, one color when
// there is one. Server rendered, resizes with its container, no chart library.
// Specs from the dataviz rules: columns at most 24px wide, 4px rounded top, square at
// the baseline, a 2px surface gap between segments, hairline solid grid, one tooltip
// per column on hover and keyboard focus, and a table view that holds every value.
export interface ChartSeries {
  key: string
  label: string
  color: string
}

export interface ChartItem {
  key: string
  label: string // full label for tooltip and table, e.g. "Dec 15, 2026"
  tick: string // short axis label, e.g. "Dec 15"
  values: Record<string, number>
}

const props = withDefaults(defineProps<{
  items: ChartItem[]
  series: ChartSeries[]
  title: string
  subtitle?: string
  firstColumn: string
  tickEvery?: number
  height?: number
}>(), { tickEvery: 1, height: 200 })

const { t } = useI18n()
const { count, compact } = useFormat()

const totals = computed(() => props.items.map(i => props.series.reduce((s, ser) => s + (i.values[ser.key] ?? 0), 0)))
const seriesTotals = computed(() => props.series.map(s => props.items.reduce((sum, i) => sum + (i.values[s.key] ?? 0), 0)))

// Round the axis up to 1, 2 or 5 times a power of ten, split into four steps.
const scale = computed(() => {
  const max = Math.max(1, ...totals.value)
  const raw = max / 4
  const pow = 10 ** Math.floor(Math.log10(raw))
  const step = [1, 2, 5, 10].map(m => m * pow).find(s => s >= raw) ?? raw
  const top = Math.max(step * 4, 4)
  return { top, ticks: [0, 1, 2, 3, 4].map(i => (top / 4) * i) }
})

const peak = computed(() => totals.value.indexOf(Math.max(...totals.value)))
const active = ref<number | null>(null)
const focused = ref(false)
const tableOpen = ref(false)

function pct(v: number) {
  return `${(v / scale.value.top) * 100}%`
}

// Segment geometry in pixels, bottom up. A 2px surface gap separates segments only
// where both sides are tall enough to show it; slivers under a pixel are folded into
// the segment below so a small day reads as one thin column, not as stripes.
function segments(item: ChartItem) {
  const px = (v: number) => (v / scale.value.top) * props.height
  const parts: { key: string, color: string, bottom: number, height: number }[] = []
  let bottom = 0
  for (const s of props.series) {
    const h = px(item.values[s.key] ?? 0)
    if (h <= 0) continue
    const prev = parts[parts.length - 1]
    if (h < 1 && prev) {
      prev.height += h
    }
    else {
      parts.push({ key: s.key, color: s.color, bottom, height: h })
    }
    bottom += h
  }
  return parts.map((p, i) => {
    const gap = i < parts.length - 1 && p.height >= 4 && parts[i + 1]!.height >= 2 ? 2 : 0
    return { ...p, height: Math.max(1, p.height - gap), top: i === parts.length - 1 }
  })
}

// The tooltip sits beside the active column, centred on the top of its bar and kept
// inside the plot, so it stays next to what the pointer is on.
const tip = ref<HTMLElement | null>(null)
const tipHeight = ref(0)
function setTip(el: unknown) {
  tip.value = el instanceof HTMLElement ? el : null
}
watch(active, async () => {
  await nextTick()
  tipHeight.value = tip.value?.offsetHeight ?? 0
})
function tipTop(i: number) {
  const barTop = props.height - (totals.value[i]! / scale.value.top) * props.height
  const want = barTop - tipHeight.value / 2
  return Math.min(Math.max(0, want), Math.max(0, props.height - tipHeight.value))
}

function onKey(e: KeyboardEvent) {
  const last = props.items.length - 1
  const at = active.value ?? last
  const next = { ArrowLeft: at - 1, ArrowRight: at + 1, Home: 0, End: last }[e.key]
  if (next === undefined) return
  e.preventDefault()
  active.value = Math.min(last, Math.max(0, next))
}

// Announced only while the chart has keyboard focus, never on mouse hover.
const activeText = computed(() => {
  if (!focused.value || active.value === null) return ''
  const item = props.items[active.value]!
  const parts = props.series.length > 1
    ? props.series.map(s => `${s.label} ${count(item.values[s.key] ?? 0)}`).join(', ')
    : ''
  return `${item.label}: ${t('chart.total')} ${count(totals.value[active.value]!)}${parts ? `. ${parts}` : ''}`
})
</script>

<template>
  <figure class="min-w-0 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4">
    <figcaption class="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
      <div>
        <p class="font-semibold text-(--ui-text-highlighted)">
          {{ title }}
        </p>
        <p
          v-if="subtitle"
          class="text-sm text-(--ui-text-muted)"
        >
          {{ subtitle }}
        </p>
      </div>
      <ul
        v-if="series.length > 1"
        class="flex flex-wrap gap-x-4 gap-y-1 text-sm"
        :aria-label="t('chart.legend')"
      >
        <li
          v-for="(s, i) in series"
          :key="s.key"
          class="flex items-center gap-1.5"
        >
          <span
            class="size-2.5 rounded-[2px]"
            :style="{ background: s.color }"
            aria-hidden="true"
          />
          <span class="text-(--ui-text-muted)">{{ s.label }}</span>
          <span class="font-medium text-(--ui-text-highlighted)">{{ count(seriesTotals[i]) }}</span>
        </li>
      </ul>
    </figcaption>

    <div
      class="mt-4 grid grid-cols-[auto_1fr] gap-x-2"
      aria-hidden="true"
    >
      <!-- y axis -->
      <div
        class="relative w-8 text-right text-xs text-(--ui-text-dimmed) tabular-nums"
        :style="{ height: `${height}px` }"
      >
        <span
          v-for="tick in scale.ticks"
          :key="tick"
          class="absolute right-0 translate-y-1/2 leading-none"
          :style="{ bottom: pct(tick) }"
        >{{ compact(tick) }}</span>
      </div>

      <!-- plot -->
      <div
        class="relative"
        :style="{ height: `${height}px` }"
      >
        <div
          v-for="tick in scale.ticks"
          :key="tick"
          class="absolute inset-x-0 border-t border-(--ui-border-muted)"
          :class="{ 'border-(--ui-border-accented)': tick === 0 }"
          :style="{ bottom: pct(tick) }"
        />
        <div class="absolute inset-0 flex items-end">
          <div
            v-for="(item, i) in items"
            :key="item.key"
            class="relative flex h-full flex-1 items-end justify-center"
            @pointerenter="active = i"
            @pointerleave="active = null"
          >
            <div
              class="relative h-full w-full max-w-6 px-[1px] transition-opacity"
              :class="{ 'opacity-45': active !== null && active !== i }"
            >
              <div
                v-for="seg in segments(item)"
                :key="seg.key"
                class="absolute inset-x-[1px]"
                :class="seg.top && seg.height >= 4 ? 'rounded-t-[4px]' : ''"
                :style="{ bottom: `${seg.bottom}px`, height: `${seg.height}px`, background: seg.color }"
              />
            </div>
            <span
              v-if="i === peak && totals[i]! > 0 && active === null"
              class="absolute left-1/2 -translate-x-1/2 text-xs font-medium whitespace-nowrap text-(--ui-text-highlighted)"
              :style="{ bottom: `calc(${pct(totals[i]!)} + 4px)` }"
            >{{ count(totals[i]) }}</span>

            <!-- tooltip -->
            <div
              v-if="active === i"
              :ref="setTip"
              class="pointer-events-none absolute z-10 w-max min-w-36 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) px-3 py-2 text-sm shadow-md"
              :class="i < items.length / 2 ? 'left-full ml-2' : 'right-full mr-2'"
              :style="{ top: `${tipTop(i)}px` }"
            >
              <p class="text-xs text-(--ui-text-muted)">
                {{ item.label }}
              </p>
              <p class="font-semibold text-(--ui-text-highlighted)">
                {{ count(totals[i]) }} <span class="font-normal text-(--ui-text-muted)">{{ t('chart.total').toLowerCase() }}</span>
              </p>
              <ul
                v-if="series.length > 1"
                class="mt-1 space-y-0.5"
              >
                <li
                  v-for="s in [...series].reverse()"
                  :key="s.key"
                  class="flex items-center gap-2"
                >
                  <span
                    class="h-0.5 w-3 rounded-full"
                    :style="{ background: s.color }"
                  />
                  <span class="font-medium text-(--ui-text-highlighted) tabular-nums">{{ count(item.values[s.key] ?? 0) }}</span>
                  <span class="text-(--ui-text-muted)">{{ s.label }}</span>
                </li>
              </ul>
            </div>
          </div>
        </div>
      </div>

      <!-- x axis -->
      <div />
      <div class="mt-1.5 flex text-xs text-(--ui-text-dimmed)">
        <span
          v-for="(item, i) in items"
          :key="item.key"
          class="flex-1 text-center whitespace-nowrap"
        >
          <template v-if="(items.length - 1 - i) % tickEvery === 0">{{ item.tick }}</template>
        </span>
      </div>
    </div>

    <!-- Keyboard: focus the chart, then arrows move between columns. -->
    <div
      tabindex="0"
      role="group"
      :aria-label="`${title}. ${t('chart.keyboardHint')}`"
      class="sr-only focus:not-sr-only focus:mt-2 focus:block focus:rounded-(--ui-radius) focus:text-xs focus:text-(--ui-text-muted) focus:outline-2 focus:outline-(--ui-primary)"
      @keydown="onKey"
      @focus="focused = true; active = active ?? items.length - 1"
      @blur="focused = false; active = null"
    >
      <span aria-live="polite">{{ activeText }}</span>
    </div>

    <div class="mt-3">
      <button
        type="button"
        class="link inline-flex items-center gap-1 text-sm"
        :aria-expanded="tableOpen"
        @click="tableOpen = !tableOpen"
      >
        <UIcon
          :name="tableOpen ? 'i-lucide-chevron-up' : 'i-lucide-table'"
          class="size-4"
          aria-hidden="true"
        />
        {{ tableOpen ? t('chart.hideTable') : t('chart.showTable') }}
      </button>
      <div
        v-if="tableOpen"
        class="mt-3 max-h-80 overflow-y-auto"
      >
        <DataTable :caption="title">
          <thead>
            <tr>
              <th scope="col">
                {{ firstColumn }}
              </th>
              <th
                v-for="s in series.length > 1 ? series : []"
                :key="s.key"
                scope="col"
                class="text-right"
              >
                {{ s.label }}
              </th>
              <th
                scope="col"
                class="text-right"
              >
                {{ t('chart.total') }}
              </th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="(item, i) in [...items].reverse()"
              :key="item.key"
            >
              <th
                scope="row"
                class="font-normal whitespace-nowrap"
              >
                {{ item.label }}
              </th>
              <td
                v-for="s in series.length > 1 ? series : []"
                :key="s.key"
                class="text-right tabular-nums"
              >
                {{ count(item.values[s.key] ?? 0) }}
              </td>
              <td class="text-right font-medium tabular-nums">
                {{ count(totals[items.length - 1 - i]) }}
              </td>
            </tr>
          </tbody>
        </DataTable>
      </div>
    </div>
  </figure>
</template>
