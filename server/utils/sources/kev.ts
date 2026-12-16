import { and, eq, inArray, isNull } from 'drizzle-orm'
import type { CveRecordJson, NormalizedCve } from '../cve-record'
import { normalizeCveRecord, rawCveUrl } from '../cve-record'
import { useDb, schema } from '../db'
import { dispatchCveAlerts } from '../dispatch'
import { fetchJson, mapLimit } from '../http'
import { logger } from '../logger'
import { upsertCves } from '../store'

const kevUrl = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'

interface KevCatalog {
  catalogVersion: string
  vulnerabilities: {
    cveID: string
    dateAdded: string
    dueDate?: string
    knownRansomwareCampaignUse?: string
  }[]
}

// KEV entries older than this do not alert on first sight: they are history,
// not news, when a fresh install imports the whole catalog.
const kevAlertWindowDays = 14

export async function ingestKev(cursor: string | null) {
  const db = useDb()
  const catalog = await fetchJson<KevCatalog>(kevUrl, { timeoutMs: 60000 })
  if (cursor === catalog.catalogVersion) return { items: 0, cursor }

  const ids = catalog.vulnerabilities.map(v => v.cveID.toUpperCase())
  const known = new Set<string>()
  for (let i = 0; i < ids.length; i += 1000) {
    const rows = await db.select({ id: schema.cves.id }).from(schema.cves).where(inArray(schema.cves.id, ids.slice(i, i + 1000)))
    for (const r of rows) known.add(r.id)
  }

  // Old CVEs that were never in our window get pulled in so KEV alerts and
  // CVE pages have full data. Only the first run fetches the whole catalog.
  const recentCutoff = Date.now() - kevAlertWindowDays * 24 * 3600 * 1000
  const missing = catalog.vulnerabilities
    .filter(v => !known.has(v.cveID.toUpperCase()))
    .map(v => v.cveID.toUpperCase())
  const fetched = await mapLimit(missing, 6, async (id) => {
    try {
      return normalizeCveRecord(await fetchJson<CveRecordJson>(rawCveUrl(id), { timeoutMs: 30000, retries: 1 }))
    }
    catch {
      return null
    }
  })
  await upsertCves(fetched.filter((r): r is NormalizedCve => r !== null))

  const newlyAdded: string[] = []
  for (const v of catalog.vulnerabilities) {
    const id = v.cveID.toUpperCase()
    const updated = await db.update(schema.cves).set({
      kevAddedAt: v.dateAdded,
      kevDueDate: v.dueDate ?? null,
      kevRansomware: v.knownRansomwareCampaignUse === 'Known',
    }).where(and(eq(schema.cves.id, id), isNull(schema.cves.kevAddedAt))).returning({ id: schema.cves.id })
    if (updated.length && Date.parse(v.dateAdded) >= recentCutoff) newlyAdded.push(id)
  }

  if (cursor !== null && newlyAdded.length) await dispatchCveAlerts(newlyAdded, 'kev')
  logger.info('kev catalog processed', { version: catalog.catalogVersion, newlyAdded: newlyAdded.length, fetched: missing.length })
  return { items: newlyAdded.length, cursor: catalog.catalogVersion }
}
