// Shared by the admin API and page. Pure, so the route normalization is unit tested.

// Every scheduled task in nuxt.config.ts, in the order the admin page lists them.
export const adminTasks = [
  'ingest:cvelist',
  'ingest:ghsa',
  'ingest:releases',
  'ingest:kev',
  'ingest:epss',
  'dispatch:retry',
  'dispatch:digest',
  'dispatch:heartbeat',
  'health:check',
  'maintenance:prune',
] as const

export type AdminTask = typeof adminTasks[number]

export function isAdminTask(value: string): value is AdminTask {
  return (adminTasks as readonly string[]).includes(value)
}

const uuidSegment = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const vulnSegment = /^(cve-\d{4}-\d+|ghsa(-[0-9a-z]{4}){3})$/i
const numberSegment = /^\d+$/
const safeSegment = /^[a-z0-9._:-]{1,40}$/i

// "/api/watches/8f3a.../alerts?x=1" -> "/api/watches/:id/alerts". Ids and anything
// that does not look like a fixed route segment become placeholders, so the usage
// table never stores what a user typed and its row count stays bounded.
export function normalizeRoute(path: string): string {
  const clean = path.split('?')[0]!.split('#')[0]!
  const parts = clean.split('/').filter(Boolean).slice(0, 6).map((seg) => {
    if (uuidSegment.test(seg) || vulnSegment.test(seg)) return ':id'
    if (numberSegment.test(seg)) return ':n'
    return safeSegment.test(seg) ? seg.toLowerCase() : ':x'
  })
  return `/${parts.join('/')}`
}

// Admins are listed by "provider:providerId" in NUXT_ADMIN_USERS, e.g. "github:123456".
export function parseAdminList(value: string | undefined): Set<string> {
  return new Set((value ?? '').split(',').map(s => s.trim()).filter(s => /^[a-z]+:.+$/.test(s)))
}
