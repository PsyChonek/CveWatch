import { eq, sql } from 'drizzle-orm'
import { useDb, schema } from '../db'
import { dispatchReleaseAlerts } from '../dispatch'
import { HttpError, fetchUpstream, mapLimit } from '../http'
import { errorMessage, logger } from '../logger'

export interface ParsedRelease {
  tag: string
  title: string
  url: string
  publishedAt: Date
  summary: string
  cveIds: string[]
}

function decodeEntities(text: string): string {
  return text
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, '\'')
    .replace(/&amp;/g, '&')
}

function tagValue(entry: string, tag: string): string {
  const match = entry.match(new RegExp(`<${tag}[^>]*>([\\s\\S]*?)</${tag}>`))
  return match ? decodeEntities(match[1]!.trim()) : ''
}

// GitHub's releases.atom feed: no API token and no rate limit.
export function parseReleasesAtom(xml: string): ParsedRelease[] {
  const out: ParsedRelease[] = []
  for (const [, entry] of xml.matchAll(/<entry>([\s\S]*?)<\/entry>/g)) {
    const url = entry!.match(/<link[^>]*href="([^"]+)"/)?.[1] ?? ''
    const tag = decodeURIComponent(url.split('/releases/tag/')[1] ?? tagValue(entry!, 'title'))
    const html = tagValue(entry!, 'content')
    const text = html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim()
    const cveIds = [...new Set([...text.matchAll(/CVE-\d{4}-\d{4,7}/gi)].map(m => m[0].toUpperCase()))]
    const updated = tagValue(entry!, 'updated')
    if (!tag || !url || !updated) continue
    out.push({
      tag,
      title: tagValue(entry!, 'title') || tag,
      url: decodeEntities(url),
      publishedAt: new Date(updated),
      summary: text.slice(0, 1000),
      cveIds,
    })
  }
  return out
}

export async function watchedRepos(): Promise<string[]> {
  const db = useDb()
  const rows = await db.execute<{ repo: string }>(sql`
    select distinct lower(r->>'value') as repo
    from ${schema.watches} w, jsonb_array_elements(w.rules) r
    where w.enabled and r->>'type' = 'repo'
  `)
  return rows.map(r => r.repo).filter(r => /^[\w.-]+\/[\w.-]+$/.test(r))
}

export async function ingestReleases() {
  const db = useDb()
  const repos = await watchedRepos()
  let items = 0
  await mapLimit(repos, 4, async (repo) => {
    try {
      const res = await fetchUpstream(`https://github.com/${repo}/releases.atom`, { timeoutMs: 30000, retries: 1 })
      const releases = parseReleasesAtom(await res.text())
      const [known] = await db.select({ n: sql<number>`count(*)::int` }).from(schema.releases).where(eq(schema.releases.repo, repo))
      const firstSight = (known?.n ?? 0) === 0
      const inserted = releases.length
        ? await db.insert(schema.releases)
            .values(releases.map(r => ({ ...r, repo })))
            .onConflictDoNothing()
            .returning({ id: schema.releases.id })
        : []
      items += inserted.length
      // The first fetch of a repo records its history without alerting.
      if (!firstSight && inserted.length) await dispatchReleaseAlerts(inserted.map(r => r.id))
    }
    catch (err) {
      if (err instanceof HttpError && err.status === 404) logger.warn('release feed not found', { repo })
      else logger.warn('release feed failed', { repo, error: errorMessage(err) })
    }
  })
  return { items }
}
