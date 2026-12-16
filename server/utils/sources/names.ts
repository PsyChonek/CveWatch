import { sql } from 'drizzle-orm'
import { namedVulnsUrl, parseNamedVulns } from '../../../shared/vuln-names'
import { useDb } from '../db'
import { fetchUpstream } from '../http'

// Hourly check of the Named Vulnerabilities Dataset. The cursor is the file's ETag,
// so an unchanged file costs one 304. A new file replaces the whole table in one
// transaction, so names the dataset drops disappear here too.
export async function ingestNames(cursor: string | null) {
  const res = await fetchUpstream(namedVulnsUrl, { headers: cursor ? { 'if-none-match': cursor } : {} })
  if (res.status === 304) return { items: 0, cursor }

  const rows = parseNamedVulns(await res.json())
  // An empty or tiny file means something broke upstream: keep the names we have.
  if (rows.length < 100) throw new Error(`named vulnerabilities dataset has only ${rows.length} names`)

  await useDb().transaction(async (tx) => {
    await tx.execute(sql`delete from vuln_names`)
    await tx.execute(sql`
      insert into vuln_names (cve_id, name, key)
      select v.cve_id, v.name, v.key
      from jsonb_to_recordset(${JSON.stringify(rows.map(r => ({ cve_id: r.cveId, name: r.name, key: r.key })))}::jsonb) as v(cve_id text, name text, key text)
      on conflict do nothing
    `)
  })
  return { items: rows.length, cursor: res.headers.get('etag') }
}
