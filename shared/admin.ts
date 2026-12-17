// Shared by the admin API and page. Pure, so the route normalization is unit tested.

// Every scheduled task in nuxt.config.ts, in the order the admin page lists them.
export const adminTasks = [
  'ingest:cvelist',
  'ingest:ghsa',
  'ingest:releases',
  'ingest:kev',
  'ingest:epss',
  'ingest:names',
  'dispatch:retry',
  'dispatch:digest',
  'dispatch:heartbeat',
  'triage:insight',
  'triage:alerts',
  'health:check',
  'maintenance:catalog',
  'maintenance:prune',
  'maintenance:inactive-users',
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
  const parts = clean.split('/').filter(Boolean).slice(0, 6).map((seg, i, all) => {
    if (uuidSegment.test(seg) || vulnSegment.test(seg)) return ':id'
    // Catalog slugs look like fixed segments but there are as many as products.
    if (i >= 3 && all[i - 2] === 'catalog' && (all[i - 1] === 'products' || all[i - 1] === 'vendors')) return ':slug'
    if (numberSegment.test(seg)) return ':n'
    return safeSegment.test(seg) ? seg.toLowerCase() : ':x'
  })
  return `/${parts.join('/')}`
}

// Admins are listed by "provider:providerId" in NUXT_ADMIN_USERS, e.g. "github:123456".
export function parseAdminList(value: string | undefined): Set<string> {
  return new Set((value ?? '').split(',').map(s => s.trim()).filter(s => /^[a-z]+:.+$/.test(s)))
}

// Admin tables page on the server with one page size and one response shape.
export const adminPageSize = 25

export interface AdminPage<T> {
  items: T[]
  total: number
  page: number
  pageSize: number
}

export type SortDir = 'asc' | 'desc'

export const userSorts = ['name', 'login', 'created', 'watches', 'channels', 'alerts', 'failed', 'api'] as const
export type UserSort = typeof userSorts[number]

export const userStatuses = ['all', 'active', 'suspended'] as const
export type UserStatus = typeof userStatuses[number]

export const watchSorts = ['created', 'name', 'owner', 'alerts'] as const
export type WatchSort = typeof watchSorts[number]

export const watchStates = ['all', 'enabled', 'paused'] as const
export type WatchState = typeof watchStates[number]

export const channelSorts = ['created', 'name', 'owner', 'failed'] as const
export type ChannelSort = typeof channelSorts[number]

export const channelStates = ['all', 'ok', 'failing', 'disabled'] as const
export type ChannelState = typeof channelStates[number]

// What an admin sees after revealing a channel. The webhook signing secret is only
// reported as present: nobody needs its value to debug a delivery.
export interface RevealedChannel {
  url: string | null
  chatId: string | null
  signingSecret: boolean
}

export const routeSorts = ['route', 'requests', 'clientErrors', 'serverErrors', 'avgMs', 'maxMs'] as const
export type RouteSort = typeof routeSorts[number]

export const trafficRanges = ['24h', '7d', '30d'] as const
export type TrafficRange = typeof trafficRanges[number]
