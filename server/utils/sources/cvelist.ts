import { unzipSync, strFromU8 } from 'fflate'
import type { CveRecordJson, NormalizedCve } from '../cve-record'
import { normalizeCveRecord } from '../cve-record'
import { dispatchCveAlerts } from '../dispatch'
import { HttpError, fetchJson, fetchUpstream, mapLimit } from '../http'
import { errorMessage, logger } from '../logger'
import { upsertCves } from '../store'

// The official CVE List repository. deltaLog.json lists every change of the
// last 30 days, newest first, and is regenerated every ~7 minutes.
const deltaLogUrl = 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json'
const releaseBase = 'https://github.com/CVEProject/cvelistV5/releases/download'

interface DeltaEntry { cveId: string, githubLink: string, dateUpdated?: string }
export interface DeltaWindow { fetchTime: string, new: DeltaEntry[], updated: DeltaEntry[] }

// deltaLog.json is a pretty-printed array; a byte range cuts it mid-entry.
// Top-level entries close with "\n  }," so the parser keeps whole windows only.
export function parseDeltaLog(text: string, complete: boolean): DeltaWindow[] {
  if (complete) return JSON.parse(text) as DeltaWindow[]
  const cut = text.lastIndexOf('\n  },')
  if (cut < 0) return []
  return JSON.parse(`${text.slice(0, cut)}\n  }\n]`) as DeltaWindow[]
}

export async function fetchDeltaWindows(since: string): Promise<DeltaWindow[]> {
  const sinceMs = Date.parse(since)
  for (const bytes of [512 * 1024, 4 * 1024 * 1024, 0]) {
    const res = await fetchUpstream(deltaLogUrl, {
      headers: bytes ? { range: `bytes=0-${bytes - 1}` } : {},
      timeoutMs: 120000,
    })
    const complete = res.status === 200
    const windows = parseDeltaLog(await res.text(), complete)
    const oldest = windows.at(-1)
    if (complete || (oldest && Date.parse(oldest.fetchTime) <= sinceMs)) {
      return windows.filter(w => Date.parse(w.fetchTime) > sinceMs)
    }
  }
  return []
}

function utcDate(d: Date): string {
  return d.toISOString().slice(0, 10)
}

async function backfillDay(date: string): Promise<number> {
  const url = `${releaseBase}/cve_${date}_at_end_of_day/${date}_delta_CVEs_at_end_of_day.zip`
  let buf: Uint8Array
  try {
    const res = await fetchUpstream(url, { timeoutMs: 300000 })
    buf = new Uint8Array(await res.arrayBuffer())
  }
  catch (err) {
    if (err instanceof HttpError && err.status === 404) {
      logger.warn('cvelist backfill day missing', { date })
      return 0
    }
    throw err
  }
  const files = unzipSync(buf, { filter: f => f.name.endsWith('.json') })
  const records: NormalizedCve[] = []
  for (const data of Object.values(files)) {
    try {
      const normalized = normalizeCveRecord(JSON.parse(strFromU8(data)) as CveRecordJson)
      if (normalized) records.push(normalized)
    }
    catch {
      // A single malformed record must not stop the backfill.
    }
  }
  await upsertCves(records)
  logger.info('cvelist backfill day done', { date, records: records.length })
  return records.length
}

export async function ingestCveList(cursor: string | null, backfillDays: number) {
  let since = cursor
  let dispatch = true
  let items = 0

  // First run, or the service was down longer than deltaLog covers: rebuild
  // recent history from the daily archives without sending alerts.
  if (!since || Date.now() - Date.parse(since) > 29 * 24 * 3600 * 1000) {
    dispatch = false
    const today = new Date()
    for (let back = backfillDays; back >= 1; back--) {
      const day = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate() - back))
      items += await backfillDay(utcDate(day))
    }
    since = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate())).toISOString()
  }

  const windows = await fetchDeltaWindows(since)
  const latest = new Map<string, DeltaEntry>()
  // Oldest first so the newest link for each CVE wins.
  for (const w of [...windows].reverse()) {
    for (const e of [...w.new, ...w.updated]) latest.set(e.cveId, e)
  }

  let failures = 0
  const fetched = await mapLimit([...latest.values()], 8, async (entry) => {
    try {
      return normalizeCveRecord(await fetchJson<CveRecordJson>(entry.githubLink, { timeoutMs: 30000 }))
    }
    catch (err) {
      failures++
      logger.warn('cvelist record fetch failed', { cve: entry.cveId, error: errorMessage(err) })
      return null
    }
  })
  if (latest.size > 0 && failures / latest.size > 0.2) {
    throw new Error(`cvelist: ${failures} of ${latest.size} record fetches failed, cursor not advanced`)
  }

  const records = fetched.filter((r): r is NormalizedCve => r !== null)
  const result = await upsertCves(records)
  items += records.length
  if (dispatch && result.changed.length) await dispatchCveAlerts(result.changed, 'cve')

  const newest = windows[0]?.fetchTime ?? since
  return { items, cursor: newest }
}
