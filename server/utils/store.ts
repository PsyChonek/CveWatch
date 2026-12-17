import { eq, inArray, sql } from 'drizzle-orm'
import { completeFrom } from '../../shared/coverage'
import { cvssChanged } from '../../shared/cve-changes'
import type { MatchableCve } from '../../shared/types'
import type { NormalizedCve } from './cve-record'
import { useDb, schema } from './db'
import { backfillDays } from './jobs'
import { errorMessage, logger } from './logger'
import { buildHaystack } from './matcher'

export type CveRow = typeof schema.cves.$inferSelect

export function toMatchable(row: CveRow): MatchableCve {
  return {
    id: row.id,
    title: row.title,
    description: row.description,
    haystack: row.haystack,
    affected: row.affected,
    cpes: row.cpes,
    packages: [...row.packages, ...row.ghsaPackages],
    references: row.references,
    cvssScore: row.cvssScore,
    severity: row.cvssSeverity,
    vector: { av: row.cvssAv, ac: row.cvssAc, at: row.cvssAt, pr: row.cvssPr, ui: row.cvssUi, scope: row.cvssScope },
    epss: row.epss,
    kevAddedAt: row.kevAddedAt,
  }
}

export interface UpsertResult {
  changed: string[]
  inserted: string[]
}

// Insert or update CVE rows. Returns ids that are new or whose record changed,
// so the dispatcher only evaluates what actually moved.
export async function upsertCves(records: NormalizedCve[]): Promise<UpsertResult> {
  const db = useDb()
  const result: UpsertResult = { changed: [], inserted: [] }
  for (let i = 0; i < records.length; i += 200) {
    const batch = records.slice(i, i + 200)
    const existing = await db
      .select({
        id: schema.cves.id,
        updatedAt: schema.cves.updatedAt,
        cvssScore: schema.cves.cvssScore,
        ghsaPackages: schema.cves.ghsaPackages,
        ghsaIds: schema.cves.ghsaIds,
      })
      .from(schema.cves)
      .where(inArray(schema.cves.id, batch.map(r => r.id)))
    const byId = new Map(existing.map(e => [e.id, e]))
    const scoreChanges: (typeof schema.cveChanges.$inferInsert)[] = []

    const rows = batch.map((r) => {
      const prev = byId.get(r.id)
      const haystack = prev
        ? buildHaystack({ title: r.title, description: r.description, affected: r.affected, cpes: r.cpes, packages: [...r.packages, ...prev.ghsaPackages], ghsaIds: prev.ghsaIds })
        : r.haystack
      if (!prev) result.inserted.push(r.id)
      if (!prev || prev.updatedAt?.getTime() !== r.updatedAt?.getTime()) result.changed.push(r.id)
      if (prev && cvssChanged(prev.cvssScore, r.cvssScore)) scoreChanges.push({ cveId: r.id, field: 'cvss', fromValue: prev.cvssScore, toValue: r.cvssScore })
      return { ...r, haystack, ingestedAt: new Date() }
    })

    await db.insert(schema.cves).values(rows).onConflictDoUpdate({
      target: schema.cves.id,
      set: {
        state: sql`excluded.state`,
        title: sql`excluded.title`,
        description: sql`excluded.description`,
        assigner: sql`excluded.assigner`,
        publishedAt: sql`excluded.published_at`,
        updatedAt: sql`excluded.updated_at`,
        cvssScore: sql`excluded.cvss_score`,
        cvssSeverity: sql`excluded.cvss_severity`,
        cvssVector: sql`excluded.cvss_vector`,
        cvssAv: sql`excluded.cvss_av`,
        cvssAc: sql`excluded.cvss_ac`,
        cvssAt: sql`excluded.cvss_at`,
        cvssPr: sql`excluded.cvss_pr`,
        cvssUi: sql`excluded.cvss_ui`,
        cvssScope: sql`excluded.cvss_scope`,
        cwes: sql`excluded.cwes`,
        affected: sql`excluded.affected`,
        cpes: sql`excluded.cpes`,
        packages: sql`excluded.packages`,
        references: sql`excluded.references`,
        credits: sql`excluded.credits`,
        haystack: sql`excluded.haystack`,
        ingestedAt: sql`excluded.ingested_at`,
      },
    })
    if (scoreChanges.length) await db.insert(schema.cveChanges).values(scoreChanges)
  }
  return result
}

export type SourceName = 'cvelist' | 'kev' | 'ghsa' | 'releases' | 'epss' | 'names'

// Expected maximum age of a successful run before the source counts as stale.
export const sourceStaleAfterMinutes: Record<SourceName, number> = {
  cvelist: 30,
  kev: 180,
  ghsa: 60,
  releases: 60,
  epss: 60 * 30,
  names: 60 * 6,
}

export async function getSource(name: SourceName) {
  const db = useDb()
  const [row] = await db.select().from(schema.sources).where(eq(schema.sources.name, name))
  if (row) return row
  const [created] = await db.insert(schema.sources).values({ name }).onConflictDoNothing().returning()
  return created ?? (await db.select().from(schema.sources).where(eq(schema.sources.name, name)))[0]!
}

// Run history is a nice-to-have: a failed insert must not fail the ingest itself.
async function recordRun(source: SourceName, startedAt: Date, ok: boolean, items: number) {
  try {
    await useDb().insert(schema.sourceRuns).values({ source, startedAt, ok, items, durationMs: Date.now() - startedAt.getTime() })
  }
  catch (err) {
    logger.warn('could not record source run', { source, error: errorMessage(err) })
  }
}

// Row in `sources` that holds the day from which every published CVE is stored.
export const coverageMarker = 'coverage:cvelist'

// Set once, after the first successful CVE List run, and never moved: ingested_at
// changes on every update, so it cannot tell later when ingest began. The oldest
// ingested_at at that moment is the best estimate of the first run on databases
// that were filled before this marker existed.
export async function freezeCoverageStart() {
  try {
    const db = useDb()
    const [row] = await db.select({ first: sql<string | null>`min(${schema.cves.ingestedAt})` }).from(schema.cves)
    const firstIngest = row?.first ? new Date(Math.min(Date.now(), new Date(row.first).getTime())) : new Date()
    await db.insert(schema.sources).values({ name: coverageMarker, cursor: completeFrom(firstIngest, backfillDays()) }).onConflictDoNothing()
  }
  catch (err) {
    logger.warn('could not record coverage start', { error: errorMessage(err) })
  }
}

// Runs one ingest pass and records its outcome for the status page and the
// stale-feed check.
export async function runSource(name: SourceName, fn: (cursor: string | null) => Promise<{ items: number, cursor?: string | null }>) {
  const db = useDb()
  const source = await getSource(name)
  const startedAt = new Date()
  await db.update(schema.sources).set({ lastRunAt: startedAt }).where(eq(schema.sources.name, name))
  try {
    const out = await fn(source.cursor)
    await db.update(schema.sources).set({
      lastSuccessAt: new Date(),
      itemsLastRun: out.items,
      cursor: out.cursor === undefined ? source.cursor : out.cursor,
      lastError: null,
      staleAlertedAt: null,
    }).where(eq(schema.sources.name, name))
    await recordRun(name, startedAt, true, out.items)
    if (name === 'cvelist') await freezeCoverageStart()
    logger.info('source run finished', { source: name, items: out.items, ms: Date.now() - startedAt.getTime() })
    return out
  }
  catch (err) {
    await db.update(schema.sources).set({ lastError: errorMessage(err).slice(0, 500), lastErrorAt: new Date() }).where(eq(schema.sources.name, name))
    await recordRun(name, startedAt, false, 0)
    logger.error('source run failed', { source: name, error: errorMessage(err) })
    throw err
  }
}
