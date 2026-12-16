import { gunzipSync } from 'node:zlib'
import { sql } from 'drizzle-orm'
import { useDb } from '../db'
import { fetchUpstream } from '../http'

const epssUrl = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz'

// Daily EPSS scores for every CVE, applied to the rows we store.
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
  // One JSON parameter per batch: drizzle would expand a JS array into
  // thousands of separate bind parameters.
  for (let i = 0; i < scores.length; i += 20000) {
    const res = await db.execute(sql`
      update cves c set epss = v.epss, epss_percentile = v.pct
      from jsonb_to_recordset(${JSON.stringify(scores.slice(i, i + 20000))}::jsonb) as v(id text, epss real, pct real)
      where c.id = v.id and (c.epss is distinct from v.epss)
    `)
    updated += res.count ?? 0
  }
  return { items: updated, cursor: scoreDate }
}
