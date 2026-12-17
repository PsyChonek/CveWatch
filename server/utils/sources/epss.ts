import { gunzipSync } from 'node:zlib'
import { sql } from 'drizzle-orm'
import { epssBandChanged } from '../../../shared/cve-changes'
import { useDb, schema } from '../db'
import { dispatchEpssAlerts } from '../dispatch'
import type { EpssMove } from '../dispatch'
import { fetchUpstream } from '../http'

const epssUrl = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz'

// Daily EPSS scores for every CVE, applied to the rows we store. Scores that moved
// across a band are logged in cve_changes, and watches whose minimum EPSS a CVE rose
// past get their alert (dispatchEpssAlerts).
export async function ingestEpss(cursor: string | null) {
  const res = await fetchUpstream(epssUrl, { timeoutMs: 120000 })
  const csv = gunzipSync(Buffer.from(await res.arrayBuffer())).toString('utf8')
  const lines = csv.split('\n')
  // First line: "#model_version:...,score_date:2026-12-15T00:00:00+0000"
  const scoreDate = lines[0]?.match(/score_date:(\S+)/)?.[1] ?? null
  if (scoreDate && scoreDate === cursor) return { items: 0, cursor }

  const scores: { id: string, epss: number, pct: number }[] = []
  for (const line of lines) {
    if (!line.startsWith('CVE-')) continue
    const [id, epss, percentile] = line.split(',')
    scores.push({ id: id!, epss: Number(epss), pct: Number(percentile) })
  }

  const db = useDb()
  let updated = 0
  const moves: EpssMove[] = []
  // One JSON parameter per batch: drizzle would expand a JS array into
  // thousands of separate bind parameters. The second scan of cves (`o`) still
  // sees the row as it was before this update, which gives the previous score.
  for (let i = 0; i < scores.length; i += 20000) {
    const rows = await db.execute<{ id: string, from: number | null, to: number }>(sql`
      update cves c set epss = v.epss, epss_percentile = v.pct
      from jsonb_to_recordset(${JSON.stringify(scores.slice(i, i + 20000))}::jsonb) as v(id text, epss real, pct real)
      join cves o on o.id = v.id
      where c.id = v.id and (c.epss is distinct from v.epss)
      returning c.id, o.epss as "from", c.epss as "to"
    `)
    updated += rows.length
    for (const r of rows) {
      // A first score (`from` null) is no change for the history, but it can alert a watch
      // that waits for EPSS (includeUnscoredEpss off).
      moves.push({ id: r.id, from: r.from === null ? null : Number(r.from), to: Number(r.to) })
    }
  }

  const changes = moves.flatMap(m => (m.from !== null && epssBandChanged(m.from, m.to) ? [{ ...m, from: m.from }] : []))
  for (let i = 0; i < changes.length; i += 1000) {
    await db.insert(schema.cveChanges).values(changes.slice(i, i + 1000).map(m => ({ cveId: m.id, field: 'epss' as const, fromValue: m.from, toValue: m.to })))
  }
  if (cursor !== null) await dispatchEpssAlerts(moves)
  return { items: updated, cursor: scoreDate }
}
