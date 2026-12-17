<script setup lang="ts">
import type { CveChange } from '~~/shared/cve-changes'
import { namedVulnsRepo } from '~~/shared/vuln-names'
import type { AffectedEntry, CveCredit, CveReference, PackageRef } from '~~/shared/types'

interface CveDetail {
  id: string
  state: string
  title: string | null
  description: string
  assigner: string | null
  publishedAt: string | null
  updatedAt: string | null
  cvssScore: number | null
  cvssSeverity: string | null
  cvssVector: string | null
  cwes: string[]
  affected: AffectedEntry[]
  cpes: string[]
  packages: PackageRef[]
  ghsaPackages: PackageRef[]
  references: CveReference[]
  kevAddedAt: string | null
  kevDueDate: string | null
  kevRansomware: boolean | null
  epss: number | null
  epssPercentile: number | null
  ghsaIds: string[]
  names: string[]
  credits: CveCredit[]
  insight: {
    summary: string
    model: string
    conflict: boolean
  } | null
  changes: CveChange[]
  // The catalog page of each affected entry, by position; null until the catalog has it.
  productSlugs?: (string | null)[]
}

const route = useRoute()
const { t, te } = useI18n()
const localePath = useLocalePath()
const config = useRuntimeConfig()
const { date, percent, score } = useFormat()
const id = computed(() => String(route.params.id).toUpperCase())

// Lazy: the server renders the full record (and its 404), a click from the feed shows
// the page skeleton at once and the error page if the id turns out unknown.
const { data: cve, error, status } = await useFetch<CveDetail>(() => `/api/cves/${id.value}`, { lazy: true })
const notFound = () => createError({ statusCode: 404, statusMessage: t('cve.notFound'), fatal: true })
if (error.value?.statusCode === 404) throw notFound()
watch(error, (e) => {
  if (e?.statusCode === 404) showError(notFound())
})
const loading = computed(() => !cve.value && status.value === 'pending')

const packages = computed(() => [...(cve.value?.packages ?? []), ...(cve.value?.ghsaPackages ?? [])])
const isCve = computed(() => id.value.startsWith('CVE-'))
const nicknames = computed(() => cve.value?.names ?? [])
const pageTitle = computed(() => {
  const head = nicknames.value.length ? `${id.value} (${nicknames.value.join(', ')})` : id.value
  return cve.value?.title ? `${head}: ${cve.value.title}` : head
})
const metaDescription = computed(() => (cve.value?.description ?? '').slice(0, 155))

useSeoMeta({
  title: pageTitle,
  description: metaDescription,
  ogTitle: pageTitle,
  ogDescription: metaDescription,
  ogType: 'article',
})
useHead({
  link: [{ rel: 'canonical', href: `${config.public.siteUrl.replace(/\/$/, '')}/cve/${id.value}` }],
  script: [{
    type: 'application/ld+json',
    innerHTML: JSON.stringify({
      '@context': 'https://schema.org',
      '@type': 'BreadcrumbList',
      'itemListElement': [
        { '@type': 'ListItem', 'position': 1, 'name': 'CVE', 'item': `${config.public.siteUrl}/cve` },
        { '@type': 'ListItem', 'position': 2, 'name': id.value },
      ],
    }),
  }],
})

const cvssVersion = computed(() => cve.value?.cvssVector?.match(/^CVSS:(\d\.\d)/)?.[1] ?? null)
const cvssValue = computed(() => {
  const c = cve.value
  if (!c || c.cvssScore === null) return t('cve.notScored')
  const key = `severity.${(c.cvssSeverity ?? '').toLowerCase()}`
  return te(key) ? `${score(c.cvssScore)} ${t(key)}` : score(c.cvssScore)
})

// Score moves and the KEV listing, oldest first.
const history = computed(() => {
  const c = cve.value
  if (!c?.changes?.length) return []
  const entries = c.changes.map((ch) => {
    const fmt = (v: number | null) => (ch.field === 'epss' ? percent(v) : score(v))
    const values = { from: fmt(ch.from), to: fmt(ch.to) }
    let key: string
    if (ch.field === 'epss') key = (ch.to ?? 0) >= (ch.from ?? 0) ? 'epssUp' : 'epssDown'
    else key = ch.from === null ? 'cvssAdded' : ch.to === null ? 'cvssRemoved' : 'cvssChanged'
    return { at: ch.changedAt, text: t(`cve.history.${key}`, values) }
  })
  if (c.kevAddedAt) entries.push({ at: c.kevAddedAt, text: t('cve.history.kev') })
  return entries.sort((a, b) => a.at.localeCompare(b.at))
})

const cweName = (id: string) => {
  const key = `cwe.${id.replace(/^CWE-/, '')}`
  return te(key) ? t(key) : null
}

// "github.com" plus the reference type tags CVE records use (patch, exploit, ...).
function referenceHost(url: string): string {
  try {
    return new URL(url).hostname.replace(/^www\./, '')
  }
  catch {
    return ''
  }
}
function referenceTags(tags?: string[]): string[] {
  return [...new Set((tags ?? []).map(tag => tag.replace(/^x_refsource_/i, '').toLowerCase()))]
    .filter(tag => te(`cve.refTag.${tag}`))
    .map(tag => t(`cve.refTag.${tag}`))
}

function versionText(versions: string[]): string {
  return versions.map(v => (v === '*' || v === '< *' || v === '<= *') ? t('cve.allVersions') : v).join(', ')
}

// Affected entries grouped by vendor: one advisory can list a hundred products of one
// vendor (Siemens re-publishing a PHP bug), which would bury the original product.
const known = (v?: string | null) => (v && v.toLowerCase() !== 'n/a' ? v.trim() : '')
const vendorGroups = computed(() => {
  const groups = new Map<string, { vendor: string, items: AffectedEntry[] }>()
  for (const a of cve.value?.affected ?? []) {
    const vendor = known(a.vendor)
    const group = groups.get(vendor.toLowerCase()) ?? { vendor, items: [] }
    group.items.push(a)
    groups.set(vendor.toLowerCase(), group)
  }
  return [...groups.values()]
})
const shownPerVendor = 6
const productName = (a: AffectedEntry) => known(a.product) || a.packageName || productLine(a)
// The product's catalog page, or the feed filtered by its names while the catalog has
// not picked it up yet (it rebuilds every few hours).
const slugByEntry = computed(() => new Map((cve.value?.affected ?? []).map((a, i) => [a, cve.value?.productSlugs?.[i] ?? null])))
const productLink = (a: AffectedEntry) => {
  const slug = slugByEntry.value.get(a)
  return slug
    ? localePath(`/products/${slug}`)
    : localePath({ path: '/cve', query: { vendor: known(a.vendor) || undefined, product: known(a.product) || undefined } })
}
// One line under the title, so the product is visible without scrolling.
const productSummary = computed(() => {
  const parts = vendorGroups.value.map(g => (g.items.length === 1
    ? productLine(g.items[0]!)
    : t('cve.vendorProducts', { vendor: g.vendor || t('cve.unknownVendor'), count: g.items.length })))
  const shown = parts.slice(0, 3).join(', ')
  return parts.length > 3 ? t('cve.andMore', { list: shown, count: parts.length - 3 }) : shown
})

const watchLink = computed(() => {
  const first = cve.value?.affected[0]
  const term = first ? (first.product && first.product.toLowerCase() !== 'n/a' ? first.product : first.vendor) : ''
  return localePath({ path: '/app/watches/new', query: term ? { term } : {} })
})
</script>

<template>
  <article v-if="cve">
    <nav
      :aria-label="t('cve.breadcrumb')"
      class="mb-4 text-sm text-(--ui-text-muted)"
    >
      <NuxtLink
        :to="localePath('/cve')"
        class="underline underline-offset-4"
      >{{ t('nav.feed') }}</NuxtLink>
      <span aria-hidden="true"> / </span>
      <span class="font-mono">{{ cve.id }}</span>
    </nav>

    <h1 class="text-2xl font-semibold tracking-tight text-balance">
      <span class="font-mono">{{ cve.id }}</span>
      <span
        v-if="cve.title"
        class="block text-xl font-medium"
      >{{ cve.title }}</span>
    </h1>
    <p
      v-if="nicknames.length"
      class="mt-1 text-(--ui-text-muted)"
    >
      {{ t('cve.knownAs', { names: nicknames.join(', ') }) }}
      <a
        :href="namedVulnsRepo"
        class="link ml-1 text-sm"
        rel="noopener"
        target="_blank"
      >{{ t('cve.namesSource') }}</a>
    </p>

    <p
      v-if="productSummary"
      class="mt-1 text-(--ui-text-muted)"
    >
      {{ t('cve.affects') }}
      <a
        href="#affected-title"
        class="link text-(--ui-text)"
      >{{ productSummary }}</a>
    </p>

    <div class="mt-3 flex flex-wrap items-center gap-2">
      <SeverityMark
        :score="cve.cvssScore"
        :severity="cve.cvssSeverity"
      />
      <KevMark :added-at="cve.kevAddedAt" />
      <span
        v-if="cve.state === 'REJECTED'"
        class="rounded-sm border border-(--ui-border) px-1.5 py-0.5 font-mono text-xs"
      >{{ t('cve.rejected') }}</span>
    </div>

    <dl class="mt-5 grid grid-cols-2 gap-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4 sm:grid-cols-4">
      <StatTile
        :label="cvssVersion ? t('cve.scoreCvss', { version: cvssVersion }) : 'CVSS'"
        :value="cvssValue"
      />
      <StatTile
        :label="t('cve.scoreEpss')"
        :value="cve.epss !== null ? percent(cve.epss) : t('cve.epssPending')"
      />
      <StatTile
        :label="t('cve.scorePercentile')"
        :value="cve.epssPercentile !== null ? percent(cve.epssPercentile, 0) : t('cve.epssPending')"
      />
      <StatTile
        :label="t('cve.scoreKev')"
        :value="cve.kevAddedAt ? t('cve.kevSince', { date: date(cve.kevAddedAt) }) : t('cve.kevNo')"
      />
    </dl>
    <p class="mt-2 text-sm">
      <NuxtLink
        :to="localePath({ path: '/guide', hash: '#cvss' })"
        class="link"
      >
        {{ t('cve.scoresHelp') }}
      </NuxtLink>
    </p>

    <div class="mt-6 grid gap-8 lg:grid-cols-[1fr_18rem]">
      <div class="min-w-0 space-y-8">
        <section>
          <h2 class="sr-only">
            {{ t('cve.description') }}
          </h2>
          <p class="leading-relaxed whitespace-pre-line">
            {{ cve.description }}
          </p>
        </section>

        <section
          v-if="cve.insight"
          aria-labelledby="cve-insight"
          class="border border-default p-4"
        >
          <h2
            id="cve-insight"
            class="flex items-center gap-2 font-semibold"
          >
            <UIcon
              name="i-lucide-sparkles"
              class="size-4"
              aria-hidden="true"
            />
            {{ t('cve.insightTitle') }}
          </h2>
          <p
            lang="en"
            class="mt-2 leading-relaxed"
          >
            {{ cve.insight.summary }}
          </p>
          <p class="mt-2 text-sm text-muted">
            {{ t('cve.insightLabel', { model: cve.insight.model }) }}
          </p>
          <p
            v-if="cve.insight.conflict"
            class="mt-1 text-sm text-muted"
          >
            {{ t('cve.insightConflict') }}
          </p>
        </section>

        <section
          v-if="cve.kevAddedAt"
          class="sev-critical border p-4"
          style="border-color: var(--sev)"
        >
          <h2 class="font-semibold">
            {{ t('cve.kevTitle') }}
          </h2>
          <p class="mt-1 text-sm">
            {{ t('cve.kevBody', { added: date(cve.kevAddedAt), due: cve.kevDueDate ? date(cve.kevDueDate) : '-' }) }}
            <template v-if="cve.kevRansomware">
              {{ t('cve.kevRansomware') }}
            </template>
          </p>
        </section>

        <section
          v-if="vendorGroups.length"
          aria-labelledby="affected-title"
        >
          <h2
            id="affected-title"
            class="mb-2 scroll-mt-28 text-lg font-semibold"
          >
            {{ t('cve.affected') }}
          </h2>
          <div class="space-y-4">
            <div
              v-for="g in vendorGroups"
              :key="g.vendor"
            >
              <h3 class="text-sm font-medium text-(--ui-text-muted)">
                {{ g.vendor || t('cve.unknownVendor') }}
              </h3>
              <ul class="mt-1 divide-y divide-(--ui-border) border-y border-(--ui-border) text-sm">
                <li
                  v-for="(a, i) in g.items.slice(0, shownPerVendor)"
                  :key="i"
                  class="py-2"
                >
                  <NuxtLink
                    :to="productLink(a)"
                    class="link font-medium"
                  >{{ productName(a) }}</NuxtLink>
                  <span
                    v-if="a.packageName && a.packageName !== productName(a)"
                    class="ml-2 font-mono text-xs text-(--ui-text-muted)"
                  >{{ a.packageName }}</span>
                  <span
                    v-if="a.versions?.length"
                    class="block font-mono text-xs text-(--ui-text-muted)"
                  >{{ versionText(a.versions) }}</span>
                </li>
              </ul>
              <details
                v-if="g.items.length > shownPerVendor"
              >
                <summary class="mt-2 cursor-pointer text-sm text-(--ui-text-muted) hover:text-(--ui-text-highlighted)">
                  {{ t('cve.showAllProducts', { count: g.items.length }) }}
                </summary>
                <ul class="divide-y divide-(--ui-border) border-b border-(--ui-border) text-sm">
                  <li
                    v-for="(a, i) in g.items.slice(shownPerVendor)"
                    :key="i"
                    class="py-2"
                  >
                    <NuxtLink
                      :to="productLink(a)"
                      class="link font-medium"
                    >{{ productName(a) }}</NuxtLink>
                    <span
                      v-if="a.versions?.length"
                      class="block font-mono text-xs text-(--ui-text-muted)"
                    >{{ versionText(a.versions) }}</span>
                  </li>
                </ul>
              </details>
            </div>
          </div>
        </section>

        <CvssBreakdown
          v-if="cve.cvssVector"
          :vector="cve.cvssVector"
        />

        <section v-if="history.length">
          <h2 class="mb-2 text-lg font-semibold">
            {{ t('cve.historyTitle') }}
          </h2>
          <ul class="divide-y divide-(--ui-border) border-y border-(--ui-border) text-sm">
            <li
              v-for="(h, i) in history"
              :key="i"
              class="flex gap-4 py-2"
            >
              <span class="w-28 shrink-0 text-(--ui-text-muted)">{{ date(h.at) }}</span>
              <span>{{ h.text }}</span>
            </li>
          </ul>
        </section>

        <section v-if="packages.length">
          <h2 class="mb-2 text-lg font-semibold">
            {{ t('cve.packages') }}
          </h2>
          <ul class="divide-y divide-(--ui-border) border-y border-(--ui-border) text-sm">
            <li
              v-for="(p, i) in packages"
              :key="i"
              class="py-2 font-mono text-xs"
            >
              {{ p.ecosystem }}:{{ p.name }}
              <span v-if="p.vulnerableRange"> {{ p.vulnerableRange }}</span>
              <span
                v-if="p.patched"
                class="text-(--ui-text-muted)"
              > ({{ t('cve.fixedIn') }} {{ p.patched }})</span>
            </li>
          </ul>
        </section>

        <section v-if="cve.references.length">
          <h2 class="mb-2 text-lg font-semibold">
            {{ t('cve.references') }}
          </h2>
          <ul class="divide-y divide-(--ui-border) border-y border-(--ui-border) text-sm">
            <li
              v-for="r in cve.references"
              :key="r.url"
              class="py-2"
            >
              <span class="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span class="font-medium">{{ referenceHost(r.url) }}</span>
                <span
                  v-for="tag in referenceTags(r.tags)"
                  :key="tag"
                  class="rounded-sm border border-(--ui-border) px-1.5 text-xs text-(--ui-text-muted)"
                >{{ tag }}</span>
              </span>
              <a
                :href="r.url"
                rel="nofollow noopener"
                class="block text-xs break-all text-(--ui-text-muted) underline underline-offset-4 hover:text-(--ui-text-highlighted)"
              >{{ r.url }}</a>
            </li>
          </ul>
        </section>

        <section v-if="cve.credits?.length">
          <h2 class="mb-2 text-lg font-semibold">
            {{ t('cve.credits') }}
          </h2>
          <ul class="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-2">
            <li
              v-for="c in cve.credits"
              :key="`${c.type}-${c.name}`"
            >
              <span class="font-medium">{{ c.name }}</span>
              <span class="text-(--ui-text-muted)"> ({{ t(`cve.creditType.${c.type}`) }})</span>
            </li>
          </ul>
        </section>
      </div>

      <aside class="space-y-6 text-sm">
        <dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2">
          <template v-if="cve.publishedAt">
            <dt class="text-(--ui-text-muted)">
              {{ t('cve.published') }}
            </dt>
            <dd>{{ date(cve.publishedAt) }}</dd>
          </template>
          <template v-if="cve.updatedAt">
            <dt class="text-(--ui-text-muted)">
              {{ t('cve.updated') }}
            </dt>
            <dd>{{ date(cve.updatedAt) }}</dd>
          </template>
          <template v-if="cve.assigner">
            <dt class="text-(--ui-text-muted)">
              {{ t('cve.assigner') }}
            </dt>
            <dd>{{ cve.assigner }}</dd>
          </template>
          <template v-if="cve.cwes.length">
            <dt class="text-(--ui-text-muted)">
              CWE
            </dt>
            <dd>
              <ul class="space-y-1">
                <li
                  v-for="w in cve.cwes"
                  :key="w"
                >
                  <a
                    v-if="/^CWE-\d+$/.test(w)"
                    :href="`https://cwe.mitre.org/data/definitions/${w.slice(4)}.html`"
                    rel="noopener"
                    class="font-mono underline underline-offset-4"
                  >{{ w }}</a>
                  <span
                    v-else
                    class="font-mono"
                  >{{ w }}</span>
                  <span
                    v-if="cweName(w)"
                    class="block text-(--ui-text-muted)"
                  >{{ cweName(w) }}</span>
                </li>
              </ul>
            </dd>
          </template>
        </dl>
        <div class="border border-(--ui-border) bg-(--ui-bg-elevated) p-4">
          <p class="font-medium">
            {{ t('cve.watchTitle') }}
          </p>
          <p class="mt-1 text-(--ui-text-muted)">
            {{ t('cve.watchBody') }}
          </p>
          <UButton
            :to="watchLink"
            class="mt-3"
          >
            {{ t('cve.watchButton') }}
          </UButton>
        </div>
        <ul class="space-y-1">
          <li v-if="isCve">
            <a
              :href="`https://www.cve.org/CVERecord?id=${cve.id}`"
              rel="noopener"
              class="underline underline-offset-4"
            >CVE.org</a>
          </li>
          <li v-if="isCve">
            <a
              :href="`https://nvd.nist.gov/vuln/detail/${cve.id}`"
              rel="noopener"
              class="underline underline-offset-4"
            >NVD</a>
          </li>
          <li v-if="isCve && cve.epss !== null">
            <a
              :href="`https://api.first.org/data/v1/epss?cve=${cve.id}`"
              rel="noopener"
              class="underline underline-offset-4"
            >{{ t('cve.epssData') }}</a>
          </li>
          <li
            v-for="g in cve.ghsaIds"
            :key="g"
          >
            <a
              :href="`https://github.com/advisories/${g}`"
              rel="noopener"
              class="underline underline-offset-4"
            >{{ g }}</a>
          </li>
        </ul>
      </aside>
    </div>
  </article>

  <div v-else-if="loading">
    <nav
      :aria-label="t('cve.breadcrumb')"
      class="mb-4 text-sm text-(--ui-text-muted)"
    >
      <NuxtLink
        :to="localePath('/cve')"
        class="underline underline-offset-4"
      >{{ t('nav.feed') }}</NuxtLink>
      <span aria-hidden="true"> / </span>
      <span class="font-mono">{{ id }}</span>
    </nav>
    <h1 class="text-2xl font-semibold tracking-tight">
      <span class="font-mono">{{ id }}</span>
    </h1>
    <div
      role="status"
      class="mt-2"
    >
      <span class="sr-only">{{ t('common.loading') }}</span>
      <div aria-hidden="true">
        <span class="skeleton h-6 w-3/4" />
        <span class="skeleton mt-3 h-4 w-1/2" />
        <div class="mt-3 flex gap-2">
          <span class="skeleton h-7 w-28" />
          <span class="skeleton h-7 w-20" />
        </div>
        <div class="mt-5 grid grid-cols-2 gap-4 rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4 sm:grid-cols-4">
          <div
            v-for="n in 4"
            :key="n"
          >
            <span class="skeleton h-3.5 w-20" />
            <span class="skeleton mt-2.5 h-6 w-24" />
          </div>
        </div>
        <div class="mt-12 grid gap-8 lg:grid-cols-[1fr_18rem]">
          <div class="space-y-2.5">
            <span class="skeleton h-4 w-full" />
            <span class="skeleton h-4 w-full" />
            <span class="skeleton h-4 w-11/12" />
            <span class="skeleton h-4 w-2/3" />
          </div>
          <div class="space-y-2.5">
            <span class="skeleton h-4 w-40" />
            <span class="skeleton h-4 w-32" />
            <span class="skeleton h-4 w-36" />
          </div>
        </div>
      </div>
    </div>
  </div>

  <p
    v-else-if="status === 'error'"
    role="alert"
    class="text-sm text-(--ui-error)"
  >
    {{ t('common.error') }}
  </p>
</template>
