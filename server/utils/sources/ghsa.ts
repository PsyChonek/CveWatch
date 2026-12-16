import { inArray } from 'drizzle-orm'
import type { PackageRef } from '../../../shared/types'
import { useDb, schema } from '../db'
import { cvssRowColumns } from '../cve-record'
import { dispatchCveAlerts } from '../dispatch'
import { fetchUpstream } from '../http'
import { buildHaystack } from '../matcher'

interface Advisory {
  ghsa_id: string
  cve_id: string | null
  html_url: string
  summary: string
  description: string | null
  severity: string
  cvss?: { score: number | null, vector_string: string | null }
  published_at: string
  updated_at: string
  references?: string[]
  cwes?: { cwe_id: string }[]
  vulnerabilities?: {
    package?: { ecosystem: string, name: string }
    vulnerable_version_range?: string | null
    first_patched_version?: string | null
  }[]
}

function nextLink(header: string | null): string | null {
  if (!header) return null
  const match = header.split(',').find(p => p.includes('rel="next"'))
  return match ? (match.match(/<([^>]+)>/)?.[1] ?? null) : null
}

function packagesOf(a: Advisory): PackageRef[] {
  const out: PackageRef[] = []
  for (const v of a.vulnerabilities ?? []) {
    if (!v.package?.name) continue
    out.push({
      ecosystem: v.package.ecosystem.toLowerCase(),
      name: v.package.name,
      vulnerableRange: v.vulnerable_version_range ?? undefined,
      patched: v.first_patched_version ?? undefined,
    })
  }
  return out
}

// GitHub-reviewed advisories carry the package names and fixed versions that
// CVE records often lack, and cover npm/pip/NuGet issues that never get a CVE.
export async function ingestGhsa(cursor: string | null, backfillDays: number, token?: string) {
  const db = useDb()
  const since = cursor ?? new Date(Date.now() - backfillDays * 24 * 3600 * 1000).toISOString()
  const headers: Record<string, string> = {
    'accept': 'application/vnd.github+json',
    'x-github-api-version': '2022-11-28',
  }
  if (token) headers.authorization = `Bearer ${token}`

  const advisories: Advisory[] = []
  // The API rejects fractional seconds in date filters.
  const sinceParam = new Date(since).toISOString().replace(/\.\d{3}Z$/, 'Z')
  let url: string | null = `https://api.github.com/advisories?type=reviewed&sort=updated&direction=desc&per_page=100&updated=${encodeURIComponent(`>${sinceParam}`)}`
  for (let page = 0; url && page < 20; page++) {
    const res = await fetchUpstream(url, { headers, timeoutMs: 60000 })
    advisories.push(...await res.json() as Advisory[])
    url = nextLink(res.headers.get('link'))
  }
  if (!advisories.length) return { items: 0, cursor: since }

  const ids = advisories.map(a => (a.cve_id ?? a.ghsa_id).toUpperCase())
  const existing = await db.select().from(schema.cves).where(inArray(schema.cves.id, ids))
  const byId = new Map(existing.map(r => [r.id, r]))
  const changed: string[] = []

  for (const a of advisories) {
    const id = (a.cve_id ?? a.ghsa_id).toUpperCase()
    const packages = packagesOf(a)
    const prev = byId.get(id)
    if (prev) {
      const ghsaIds = [...new Set([...prev.ghsaIds, a.ghsa_id])]
      await db.update(schema.cves).set({
        ghsaPackages: packages,
        ghsaIds,
        haystack: buildHaystack({ title: prev.title, description: prev.description, affected: prev.affected, cpes: prev.cpes, packages: [...prev.packages, ...packages], ghsaIds }),
      }).where(inArray(schema.cves.id, [id]))
    }
    else {
      const description = (a.description ?? a.summary).slice(0, 8000)
      await db.insert(schema.cves).values({
        id,
        state: 'PUBLISHED',
        title: a.summary,
        description,
        assigner: 'GitHub',
        publishedAt: new Date(a.published_at),
        updatedAt: new Date(a.updated_at),
        cvssScore: a.cvss?.score ?? null,
        cvssSeverity: a.severity ? a.severity.toUpperCase().replace('MODERATE', 'MEDIUM') : null,
        cvssVector: a.cvss?.vector_string ?? null,
        ...cvssRowColumns(a.cvss?.vector_string),
        cwes: (a.cwes ?? []).map(c => c.cwe_id),
        references: [{ url: a.html_url }, ...(a.references ?? []).map(url => ({ url }))].slice(0, 100),
        ghsaPackages: packages,
        ghsaIds: [a.ghsa_id],
        haystack: buildHaystack({ title: a.summary, description, affected: [], cpes: [], packages, ghsaIds: [a.ghsa_id] }),
      }).onConflictDoNothing()
    }
    changed.push(id)
  }

  if (cursor !== null) await dispatchCveAlerts(changed, 'cve')
  const newest = advisories.reduce((max, a) => (a.updated_at > max ? a.updated_at : max), since)
  return { items: advisories.length, cursor: newest }
}
