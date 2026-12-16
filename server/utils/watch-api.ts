import { and, desc, eq, gte, inArray, or, sql } from 'drizzle-orm'
import type { z } from 'zod'
import type { previewInputSchema, WatchInput } from '../../shared/validation'
import { ownedWatch } from './auth'
import { namesByCve } from './cve-query'
import { useDb, schema } from './db'
import { matchCve, prefilterTerms } from './matcher'
import { toMatchable } from './store'
import { assertWatchLimit, ownChannelIds, routesOf, setWatchChannels, watchValues } from './watch-write'

// The watch, channel and preview operations behind both the UI's /api routes and the
// stable /api/v1 routes (and, later, the MCP tools). Callers have authenticated and
// validated; every function here still scopes by `userId`, and a watch or channel that
// is not the caller's is a 404.

export async function listWatches(userId: string) {
  const db = useDb()
  const watches = await db.select().from(schema.watches).where(eq(schema.watches.userId, userId)).orderBy(schema.watches.createdAt)
  if (!watches.length) return []
  const ids = watches.map(w => w.id)
  const links = await db.select().from(schema.watchChannels).where(inArray(schema.watchChannels.watchId, ids))
  const monthAgo = new Date(Date.now() - 30 * 24 * 3600 * 1000)
  const counts = await db.select({ watchId: schema.alerts.watchId, n: sql<number>`count(*)::int` })
    .from(schema.alerts)
    .where(and(inArray(schema.alerts.watchId, ids), gte(schema.alerts.createdAt, monthAgo)))
    .groupBy(schema.alerts.watchId)
  return watches.map(w => ({
    ...w,
    channelIds: links.filter(l => l.watchId === w.id).map(l => l.channelId),
    routes: routesOf(links.filter(l => l.watchId === w.id)),
    alertsLast30Days: counts.find(c => c.watchId === w.id)?.n ?? 0,
  }))
}

export async function getWatch(userId: string, id: string) {
  const watch = await ownedWatch(userId, id)
  const links = await useDb().select().from(schema.watchChannels).where(eq(schema.watchChannels.watchId, watch.id))
  return { ...watch, channelIds: links.map(l => l.channelId), routes: routesOf(links) }
}

export async function createWatch(userId: string, input: WatchInput) {
  await assertWatchLimit(userId)
  const channelIds = await ownChannelIds(userId, input.channelIds)
  const [watch] = await useDb().insert(schema.watches).values({ userId, ...watchValues(input) }).returning()
  const routes = await setWatchChannels(watch!.id, channelIds, input.routes)
  return { ...watch!, channelIds, routes }
}

// The body is read after the ownership check so a stranger gets a 404 whatever they send.
export async function updateWatch(userId: string, id: string, readInput: () => Promise<WatchInput>) {
  const watch = await ownedWatch(userId, id)
  const input = await readInput()
  const channelIds = await ownChannelIds(userId, input.channelIds)
  const [updated] = await useDb().update(schema.watches)
    .set({ ...watchValues(input), updatedAt: new Date() })
    .where(eq(schema.watches.id, watch.id))
    .returning()
  const routes = await setWatchChannels(watch.id, channelIds, input.routes)
  return { ...updated!, channelIds, routes }
}

export async function deleteWatch(userId: string, id: string) {
  const watch = await ownedWatch(userId, id)
  await useDb().delete(schema.watches).where(eq(schema.watches.id, watch.id))
}

export async function watchAlerts(userId: string, id: string) {
  const watch = await ownedWatch(userId, id)
  return await useDb()
    .select({
      id: schema.alerts.id,
      kind: schema.alerts.kind,
      subjectKey: schema.alerts.subjectKey,
      matchedBy: schema.alerts.matchedBy,
      createdAt: schema.alerts.createdAt,
      cveTitle: schema.cves.title,
      cvssScore: schema.cves.cvssScore,
      cvssSeverity: schema.cves.cvssSeverity,
      releaseUrl: schema.releases.url,
    })
    .from(schema.alerts)
    .leftJoin(schema.cves, eq(schema.cves.id, schema.alerts.cveId))
    .leftJoin(schema.releases, eq(schema.releases.id, schema.alerts.releaseId))
    .where(eq(schema.alerts.watchId, watch.id))
    .orderBy(desc(schema.alerts.createdAt))
    .limit(100)
}

// Never the secret: the hint is enough to tell channels apart.
export async function listChannels(userId: string) {
  return await useDb().select({
    id: schema.channels.id,
    type: schema.channels.type,
    name: schema.channels.name,
    hint: schema.channels.hint,
    heartbeat: schema.channels.heartbeat,
    lastSuccessAt: schema.channels.lastSuccessAt,
    lastErrorAt: schema.channels.lastErrorAt,
    lastError: schema.channels.lastError,
    disabledAt: schema.channels.disabledAt,
    createdAt: schema.channels.createdAt,
  }).from(schema.channels).where(eq(schema.channels.userId, userId)).orderBy(schema.channels.createdAt)
}

function likePattern(term: string): string {
  return `%${term.replace(/[\\%_]/g, m => `\\${m}`)}%`
}

// What a watch would have caught over the last N days. The heaviest query of the app
// (it scans up to 3,000 rows), so it has its own per-IP bucket on the public route and
// the "heavy" class on /api/v1.
export async function previewWatch(input: z.infer<typeof previewInputSchema>) {
  const since = new Date(Date.now() - input.days * 24 * 3600 * 1000)
  const terms = prefilterTerms(input.rules).map(likePattern)
  const repos = input.rules.filter(r => r.type === 'repo').map(r => likePattern(`github.com/${r.value}`))
  const textConditions = [
    ...terms.map(t => sql`${schema.cves.haystack} ilike ${t}`),
    ...repos.map(r => sql`${schema.cves.references}::text ilike ${r}`),
  ]
  if (!textConditions.length) return { total: 0, items: [] }

  const rows = await useDb().select().from(schema.cves).where(and(
    eq(schema.cves.state, 'PUBLISHED'),
    or(gte(schema.cves.publishedAt, since), gte(schema.cves.kevAddedAt, since.toISOString().slice(0, 10))),
    or(...textConditions),
  )).orderBy(desc(schema.cves.publishedAt)).limit(3000)

  const matched = []
  for (const row of rows) {
    const result = matchCve(input.rules, input.filters, toMatchable(row))
    if (result.matched) matched.push({ row, by: result.by })
  }
  const shown = matched.slice(0, 100)
  const names = await namesByCve(shown.map(m => m.row.id))
  return {
    total: matched.length,
    items: shown.map(({ row, by }) => ({
      id: row.id,
      title: row.title,
      description: row.description.slice(0, 280),
      publishedAt: row.publishedAt,
      cvssScore: row.cvssScore,
      cvssSeverity: row.cvssSeverity,
      kevAddedAt: row.kevAddedAt,
      epss: row.epss,
      matchedBy: by,
      names: names.get(row.id) ?? [],
    })),
  }
}
