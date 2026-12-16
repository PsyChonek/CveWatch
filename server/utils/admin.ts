import { eq } from 'drizzle-orm'
import { z } from 'zod'
import { adminPageSize } from '../../shared/admin'
import type { TrafficRange } from '../../shared/admin'
import { isAdmin, isUuid, notFound, requireUserId } from './auth'
import { useDb, schema } from './db'
import { logger } from './logger'

// The h3 request event handlers receive; it is also a valid session event.
type H3Event = Parameters<typeof getRouterParam>[0]

// Every /api/admin handler starts here. Checked against the database and the env
// list on each request, never against the session flag, which only drives the nav.
// Anyone else gets a 404, so the admin API does not show that it exists.
export async function requireAdmin(event: H3Event): Promise<string> {
  const userId = await requireUserId(event)
  const [user] = await useDb()
    .select({ provider: schema.users.provider, providerId: schema.users.providerId })
    .from(schema.users)
    .where(eq(schema.users.id, userId))
  if (!user || !isAdmin(user.provider, user.providerId)) {
    logger.warn('admin access denied', { userId, path: event.path })
    notFound()
  }
  return userId
}

// Paging fields every admin list accepts.
export const pageQuery = {
  page: z.coerce.number().int().min(1).max(10000).default(1),
  dir: z.enum(['asc', 'desc']).default('desc'),
}

export function pageWindow(page: number) {
  return { limit: adminPageSize, offset: (page - 1) * adminPageSize }
}

// The user an admin action is about, by the `id` route param. 404 when unknown.
export async function adminTargetUser(id: string | undefined) {
  if (!id || !isUuid(id)) notFound()
  const [user] = await useDb().select().from(schema.users).where(eq(schema.users.id, id))
  if (!user) notFound()
  return { ...user, admin: isAdmin(user.provider, user.providerId) }
}

// Admins cannot suspend or delete themselves or another admin: admins come from
// NUXT_ADMIN_USERS, so that is where an admin is removed.
export function assertActionable(target: { id: string, admin: boolean }, adminId: string) {
  if (target.id === adminId || target.admin) {
    throw createError({ statusCode: 422, statusMessage: 'Admins cannot be suspended or deleted here' })
  }
}

const trafficSteps = {
  '24h': { buckets: 24, stepMs: 3600000, unit: 'hour' },
  '7d': { buckets: 7, stepMs: 86400000, unit: 'day' },
  '30d': { buckets: 30, stepMs: 86400000, unit: 'day' },
} as const

// The buckets a traffic range covers, ending with the current hour or day.
export function trafficWindow(range: TrafficRange) {
  const { buckets, stepMs, unit } = trafficSteps[range]
  const end = Math.floor(Date.now() / stepMs) * stepMs
  return { buckets, stepMs, unit, end, since: new Date(end - (buckets - 1) * stepMs) }
}
