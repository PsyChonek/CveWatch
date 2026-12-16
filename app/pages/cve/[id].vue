<script setup lang="ts">
import { namedVulnsRepo } from '~~/shared/vuln-names'
import type { AffectedEntry, CveReference, PackageRef } from '~~/shared/types'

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
}

const route = useRoute()
const { t } = useI18n()
const localePath = useLocalePath()
const config = useRuntimeConfig()
const { date, percent } = useFormat()
const id = computed(() => String(route.params.id).toUpperCase())

const { data: cve, error } = await useFetch<CveDetail>(() => `/api/cves/${id.value}`)
if (error.value?.statusCode === 404) {
  throw createError({ statusCode: 404, statusMessage: t('cve.notFound'), fatal: true })
}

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

function versionText(versions: string[]): string {
  return versions.map(v => (v === '*' || v === '< *' || v === '<= *') ? t('cve.allVersions') : v).join(', ')
}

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

        <section v-if="cve.affected.length">
          <h2 class="mb-2 text-lg font-semibold">
            {{ t('cve.affected') }}
          </h2>
          <ul class="divide-y divide-(--ui-border) border-y border-(--ui-border) text-sm">
            <li
              v-for="(a, i) in cve.affected"
              :key="i"
              class="py-2"
            >
              <span class="font-medium">{{ productLine(a) }}</span>
              <span
                v-if="a.packageName"
                class="ml-2 font-mono text-xs text-(--ui-text-muted)"
              >{{ a.packageName }}</span>
              <span
                v-if="a.versions?.length"
                class="block font-mono text-xs text-(--ui-text-muted)"
              >{{ versionText(a.versions) }}</span>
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
          <ul class="space-y-1 text-sm break-all">
            <li
              v-for="r in cve.references"
              :key="r.url"
            >
              <a
                :href="r.url"
                rel="nofollow noopener"
                class="underline underline-offset-4"
              >{{ r.url }}</a>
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
          <template v-if="cve.epss !== null">
            <dt class="text-(--ui-text-muted)">
              EPSS
            </dt>
            <dd>{{ percent(cve.epss) }} <span class="text-(--ui-text-muted)">({{ t('cve.percentile', { value: percent(cve.epssPercentile, 0) }) }})</span></dd>
          </template>
          <template v-if="cve.cwes.length">
            <dt class="text-(--ui-text-muted)">
              CWE
            </dt>
            <dd class="font-mono">
              {{ cve.cwes.join(', ') }}
            </dd>
          </template>
        </dl>
        <p
          v-if="cve.cvssVector"
          class="font-mono text-xs break-all text-(--ui-text-muted)"
        >
          {{ cve.cvssVector }}
        </p>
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
</template>
