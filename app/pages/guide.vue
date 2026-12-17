<script setup lang="ts">
// Help page: getting started, glossary, what to do with an alert, example watches and
// search tips. All copy lives under `guide.*` in the locale files; product names,
// search queries and rule values below are data and stay the same in every locale.
const { t, te } = useI18n()
const localePath = useLocalePath()
const { score, percent } = useFormat()

useSeoMeta({
  title: () => t('guide.metaTitle'),
  description: () => t('guide.metaDescription'),
  ogTitle: () => t('guide.metaTitle'),
  ogDescription: () => t('guide.metaDescription'),
})

const sections = ['start', 'terms', 'act', 'examples', 'agent', 'search', 'faq'] as const

const agentSteps = ['install', 'connect', 'ask'] as const

const steps = [
  { id: 'channel', to: '/app/channels' },
  { id: 'watch', to: '/app/watches/new' },
  { id: 'act', to: '/guide#act' },
] as const

// Order matters: the glossary reads top to bottom. Each id is also a link anchor (/guide#epss).
const terms = ['cve', 'ghsa', 'cvss', 'severity', 'unscored', 'epss', 'kev', 'ransomware', 'cwe', 'vendor', 'package', 'rejected', 'watch', 'rule', 'filter', 'channel', 'delivery', 'heartbeat', 'release'] as const

const severityExamples = [
  { score: 9.8, severity: 'critical' },
  { score: 7.5, severity: 'high' },
  { score: 5.3, severity: 'medium' },
  { score: 2.1, severity: 'low' },
  { score: null, severity: null },
]

const priorities = [
  { id: 'kev', tone: 'hazard' },
  { id: 'likely', tone: 'danger' },
  { id: 'severe', tone: 'warning' },
  { id: 'rest', tone: 'neutral' },
] as const

const checklist = ['versions', 'fix', 'mitigate', 'notAffected', 'followKev'] as const

type Rule = { type: 'keyword' | 'product' | 'package' | 'repo', value: string }
interface Example {
  id: string
  rules: Rule[]
  filters: { key: string, cvss?: number, epss?: number }[] // epss as a fraction
  delivery: 'modeInstant' | 'modeDaily'
  q: string // feed search that shows what the watch would match
  term?: string // prefill for the new-watch form
}

const examples: Example[] = [
  {
    id: 'web',
    rules: [{ type: 'product', value: 'nginx' }, { type: 'keyword', value: 'keycloak' }],
    filters: [{ key: 'filter.minCvss', cvss: 7 }, { key: 'filter.includeUnscored' }],
    delivery: 'modeInstant',
    q: 'nginx',
    term: 'nginx',
  },
  {
    id: 'windows',
    rules: [{ type: 'product', value: 'microsoft / iis' }, { type: 'product', value: 'microsoft / .net framework' }],
    filters: [{ key: 'filter.minCvss', cvss: 7 }, { key: 'filter.notifyKev' }],
    delivery: 'modeInstant',
    q: 'iis',
    term: 'iis',
  },
  {
    id: 'node',
    rules: [{ type: 'package', value: 'npm / express' }, { type: 'package', value: 'npm / jsonwebtoken' }],
    filters: [{ key: 'filter.minEpss', epss: 0.01 }],
    delivery: 'modeDaily',
    q: 'express',
  },
  {
    id: 'repo',
    rules: [{ type: 'repo', value: 'keycloak/keycloak' }],
    filters: [{ key: 'filter.notifyReleases' }, { key: 'filter.notifyKev' }],
    delivery: 'modeInstant',
    q: 'keycloak',
  },
  {
    id: 'exploited',
    rules: [{ type: 'keyword', value: 'fortinet' }, { type: 'keyword', value: 'ivanti' }, { type: 'keyword', value: 'citrix' }],
    filters: [{ key: 'filter.kevOnly' }],
    delivery: 'modeInstant',
    q: 'fortinet',
  },
]

const searches = [
  { id: 'words', q: 'php rce' },
  { id: 'phrase', q: '"remote code execution" exchange' },
  { id: 'id', q: 'CVE-2021-44228' },
  { id: 'name', q: 'log4shell' },
] as const

const faq = ['missed', 'noScore', 'noEpss', 'versions', 'free'] as const

function feedLink(query: Record<string, string>) {
  return { path: localePath('/cve'), query }
}
</script>

<template>
  <div>
    <PageHeader
      :title="t('guide.title')"
      :lead="t('guide.lead')"
    />

    <div class="grid gap-8 lg:grid-cols-[13rem_minmax(0,1fr)]">
      <nav
        :aria-label="t('guide.toc')"
        class="text-sm lg:sticky lg:top-20 lg:self-start"
      >
        <p class="mb-2 font-semibold text-(--ui-text-highlighted)">
          {{ t('guide.toc') }}
        </p>
        <ul class="flex flex-wrap gap-x-4 gap-y-1.5 lg:flex-col">
          <li
            v-for="s in sections"
            :key="s"
          >
            <a
              :href="`#${s}`"
              class="link"
            >{{ t(`guide.sections.${s}`) }}</a>
          </li>
        </ul>
      </nav>

      <div class="max-w-3xl min-w-0 space-y-12">
        <section
          id="start"
          aria-labelledby="start-h"
          class="scroll-mt-20"
        >
          <SectionHeader
            id="start-h"
            :title="t('guide.sections.start')"
          />
          <ol class="grid gap-3 sm:grid-cols-3">
            <li
              v-for="(step, i) in steps"
              :key="step.id"
              class="flex flex-col rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4"
            >
              <span
                class="mb-2 inline-flex size-7 items-center justify-center rounded-full bg-(--ui-bg-accented) text-sm font-semibold"
                aria-hidden="true"
              >{{ i + 1 }}</span>
              <h3 class="font-semibold text-(--ui-text-highlighted)">
                {{ t(`guide.steps.${step.id}.title`) }}
              </h3>
              <p class="mt-1 flex-1 text-sm text-(--ui-text-muted)">
                {{ t(`guide.steps.${step.id}.body`) }}
              </p>
              <NuxtLink
                :to="localePath(step.to)"
                class="link mt-3 text-sm"
              >
                {{ t(`guide.steps.${step.id}.link`) }}
              </NuxtLink>
            </li>
          </ol>
        </section>

        <section
          id="terms"
          aria-labelledby="terms-h"
          class="scroll-mt-20"
        >
          <SectionHeader
            id="terms-h"
            :title="t('guide.sections.terms')"
          />
          <p class="mb-4 text-(--ui-text-muted)">
            {{ t('guide.termsLead') }}
          </p>
          <dl class="divide-y divide-(--ui-border) rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated)">
            <div
              v-for="id in terms"
              :id="id"
              :key="id"
              class="scroll-mt-20 p-4 sm:grid sm:grid-cols-[11rem_minmax(0,1fr)] sm:gap-4"
            >
              <dt class="font-semibold text-(--ui-text-highlighted)">
                {{ t(`guide.terms.${id}.term`) }}
              </dt>
              <dd class="mt-1 sm:mt-0">
                <p class="leading-relaxed">
                  {{ t(`guide.terms.${id}.body`) }}
                </p>
                <p
                  v-if="te(`guide.terms.${id}.example`)"
                  class="mt-2 text-sm text-(--ui-text-muted)"
                >
                  {{ t(`guide.terms.${id}.example`) }}
                </p>
                <ul
                  v-if="id === 'severity'"
                  class="mt-3 flex flex-wrap gap-x-5 gap-y-2 text-sm"
                >
                  <li
                    v-for="s in severityExamples"
                    :key="s.severity ?? 'none'"
                  >
                    <SeverityMark
                      :score="s.score"
                      :severity="s.severity"
                    />
                  </li>
                </ul>
              </dd>
            </div>
          </dl>
        </section>

        <section
          id="act"
          aria-labelledby="act-h"
          class="scroll-mt-20"
        >
          <SectionHeader
            id="act-h"
            :title="t('guide.sections.act')"
          />
          <p class="mb-4 text-(--ui-text-muted)">
            {{ t('guide.actLead') }}
          </p>
          <ol class="space-y-3">
            <li
              v-for="p in priorities"
              :key="p.id"
            >
              <ContentPanel :tone="p.tone">
                <h3 class="font-semibold text-(--ui-text-highlighted)">
                  {{ t(`guide.priorities.${p.id}.title`) }}
                </h3>
                <p class="mt-1 text-sm">
                  <span class="font-medium">{{ t('guide.when') }}</span>
                  {{ t(`guide.priorities.${p.id}.when`) }}
                </p>
                <p class="mt-1 text-sm">
                  <span class="font-medium">{{ t('guide.do') }}</span>
                  {{ t(`guide.priorities.${p.id}.do`) }}
                </p>
              </ContentPanel>
            </li>
          </ol>

          <h3 class="mt-8 mb-2 font-semibold text-(--ui-text-highlighted)">
            {{ t('guide.checklistTitle') }}
          </h3>
          <ul class="list-disc space-y-2 pl-5 leading-relaxed">
            <li
              v-for="c in checklist"
              :key="c"
            >
              {{ t(`guide.checklist.${c}`) }}
            </li>
          </ul>

          <ContentPanel
            class="mt-6"
            tone="info"
          >
            <h3 class="font-semibold text-(--ui-text-highlighted)">
              {{ t('guide.readTitle') }}
            </h3>
            <p class="mt-1 text-sm leading-relaxed">
              {{ t('guide.readBody') }}
            </p>
            <p class="mt-2 text-sm">
              <NuxtLink
                :to="localePath('/cve/CVE-2021-44228')"
                class="link"
              >
                {{ t('guide.readLink') }}
              </NuxtLink>
            </p>
          </ContentPanel>
        </section>

        <section
          id="examples"
          aria-labelledby="examples-h"
          class="scroll-mt-20"
        >
          <SectionHeader
            id="examples-h"
            :title="t('guide.sections.examples')"
          />
          <p class="mb-4 text-(--ui-text-muted)">
            {{ t('guide.examplesLead') }}
          </p>
          <div class="space-y-4">
            <article
              v-for="ex in examples"
              :key="ex.id"
              class="rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4"
            >
              <h3 class="font-semibold text-(--ui-text-highlighted)">
                {{ t(`guide.examples.${ex.id}.title`) }}
              </h3>
              <p class="mt-1 text-sm text-(--ui-text-muted)">
                {{ t(`guide.examples.${ex.id}.who`) }}
              </p>
              <dl class="mt-3 grid gap-3 text-sm sm:grid-cols-[minmax(0,1.4fr)_minmax(0,1.2fr)_minmax(0,0.7fr)]">
                <div>
                  <dt class="font-medium">
                    {{ t('watch.rulesTitle') }}
                  </dt>
                  <dd>
                    <ul class="mt-1 space-y-1">
                      <li
                        v-for="r in ex.rules"
                        :key="r.value"
                      >
                        <span class="text-(--ui-text-muted)">{{ t(`rule.${r.type}`) }}:</span>
                        <code class="ml-1 font-mono">{{ r.value }}</code>
                      </li>
                    </ul>
                  </dd>
                </div>
                <div>
                  <dt class="font-medium">
                    {{ t('watch.filtersTitle') }}
                  </dt>
                  <dd>
                    <ul class="mt-1 space-y-1">
                      <li
                        v-for="f in ex.filters"
                        :key="f.key"
                      >
                        {{ t(f.key) }}<template v-if="f.cvss !== undefined">
                          : {{ score(f.cvss) }}
                        </template><template v-else-if="f.epss !== undefined">
                          : {{ percent(f.epss, 0) }}
                        </template>
                      </li>
                    </ul>
                  </dd>
                </div>
                <div>
                  <dt class="font-medium">
                    {{ t('watch.deliveryTitle') }}
                  </dt>
                  <dd class="mt-1">
                    {{ t(`watch.${ex.delivery}`) }}
                  </dd>
                </div>
              </dl>
              <p class="mt-3 text-sm leading-relaxed">
                <span class="font-medium">{{ t('guide.why') }}</span>
                {{ t(`guide.examples.${ex.id}.why`) }}
              </p>
              <div class="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-sm">
                <NuxtLink
                  :to="feedLink({ q: ex.q })"
                  class="link"
                >
                  {{ t('guide.seeInFeed', { q: ex.q }) }}
                </NuxtLink>
                <NuxtLink
                  v-if="ex.term"
                  :to="{ path: localePath('/app/watches/new'), query: { term: ex.term } }"
                  class="link"
                >
                  {{ t('guide.startWatch') }}
                </NuxtLink>
              </div>
            </article>
          </div>
        </section>

        <section
          id="agent"
          aria-labelledby="agent-h"
          class="scroll-mt-20"
        >
          <SectionHeader
            id="agent-h"
            :title="t('guide.sections.agent')"
          />
          <p class="mb-4 text-(--ui-text-muted)">
            {{ t('guide.agentLead') }}
          </p>
          <ol class="space-y-3">
            <li
              v-for="(step, i) in agentSteps"
              :key="step"
              class="rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated) p-4"
            >
              <h3 class="flex items-center gap-2 font-semibold text-(--ui-text-highlighted)">
                <span
                  class="inline-flex size-7 shrink-0 items-center justify-center rounded-full bg-(--ui-bg-accented) text-sm"
                  aria-hidden="true"
                >{{ i + 1 }}</span>
                {{ t(`guide.agentSteps.${step}.title`) }}
              </h3>
              <p class="mt-2 text-sm leading-relaxed">
                {{ t(`guide.agentSteps.${step}.body`) }}
              </p>
              <SkillInstall
                v-if="step === 'install'"
                class="mt-3"
              />
              <NuxtLink
                v-else-if="step === 'connect'"
                :to="localePath('/app/tokens')"
                class="link mt-3 inline-block text-sm"
              >
                {{ t('guide.agentSteps.connect.link') }}
              </NuxtLink>
              <code
                v-else
                class="mt-3 block rounded-md border border-(--ui-border) bg-(--ui-bg) px-2 py-1.5 font-mono text-xs"
              >{{ t('guide.agentSteps.ask.prompt') }}</code>
            </li>
          </ol>
          <p class="mt-4 text-sm leading-relaxed">
            {{ t('guide.agentSends') }}
          </p>
          <i18n-t
            keypath="guide.agentOther"
            tag="p"
            scope="global"
            class="mt-2 text-sm text-(--ui-text-muted)"
          >
            <template #folder>
              <code class="font-mono">skills/cvewatch-stack</code>
            </template>
            <template #docs>
              <a
                href="https://github.com/PsyChonek/CveWatch/blob/main/docs/skill.md"
                class="link"
              >{{ t('guide.agentDocs') }}</a>
            </template>
          </i18n-t>
        </section>

        <section
          id="search"
          aria-labelledby="search-h"
          class="scroll-mt-20"
        >
          <SectionHeader
            id="search-h"
            :title="t('guide.sections.search')"
          />
          <p class="mb-4 text-(--ui-text-muted)">
            {{ t('guide.searchLead') }}
          </p>
          <ul class="divide-y divide-(--ui-border) rounded-(--ui-radius) border border-(--ui-border) bg-(--ui-bg-elevated)">
            <li
              v-for="s in searches"
              :key="s.id"
              class="p-4 sm:grid sm:grid-cols-[16rem_minmax(0,1fr)] sm:gap-4"
            >
              <NuxtLink
                :to="feedLink({ q: s.q })"
                class="link font-mono text-sm break-words"
              >
                {{ s.q }}
              </NuxtLink>
              <p class="mt-1 text-sm sm:mt-0">
                {{ t(`guide.searches.${s.id}`) }}
              </p>
            </li>
            <li class="p-4 sm:grid sm:grid-cols-[16rem_minmax(0,1fr)] sm:gap-4">
              <NuxtLink
                :to="feedLink({ kev: '1', sort: 'kev', within: '30d' })"
                class="link text-sm"
              >
                {{ t('guide.searchFiltersLink') }}
              </NuxtLink>
              <p class="mt-1 text-sm sm:mt-0">
                {{ t('guide.searches.filters') }}
              </p>
            </li>
          </ul>
        </section>

        <section
          id="faq"
          aria-labelledby="faq-h"
          class="scroll-mt-20"
        >
          <SectionHeader
            id="faq-h"
            :title="t('guide.sections.faq')"
          />
          <div class="space-y-5">
            <div
              v-for="q in faq"
              :key="q"
            >
              <h3 class="font-semibold text-(--ui-text-highlighted)">
                {{ t(`guide.faq.${q}.q`) }}
              </h3>
              <p class="mt-1 leading-relaxed whitespace-pre-line">
                {{ t(`guide.faq.${q}.a`) }}
              </p>
            </div>
          </div>
          <i18n-t
            keypath="guide.moreHelp"
            tag="p"
            scope="global"
            class="mt-6 text-sm text-(--ui-text-muted)"
          >
            <template #status>
              <NuxtLink
                :to="localePath('/status')"
                class="link"
              >{{ t('nav.status') }}</NuxtLink>
            </template>
            <template #github>
              <a
                href="https://github.com/PsyChonek/CveWatch/issues"
                class="link"
              >GitHub</a>
            </template>
          </i18n-t>
        </section>
      </div>
    </div>
  </div>
</template>
