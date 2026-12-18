import { and, eq, inArray, isNull } from 'drizzle-orm'
import type { AlertEvent } from '../../shared/alert-event'
import { routeAllows, storedConditions, storedMatch } from '../../shared/routes'
import type { ChannelRoute, RouteSubject } from '../../shared/routes'
import { useDb, schema } from './db'

// The two database steps that dispatch.ts (a new alert) and triage.ts (an alert whose check
// just finished) share: which channels a watch links, and the deliveries an alert gets.

// The enabled channels each watch links, with their routes, by watch id.
export async function loadRoutes(watchIds: string[]): Promise<Map<string, ChannelRoute[]>> {
  const out = new Map<string, ChannelRoute[]>(watchIds.map(id => [id, []]))
  if (!watchIds.length) return out
  const links = await useDb()
    .select({ watchId: schema.watchChannels.watchId, channelId: schema.watchChannels.channelId, conditions: schema.watchChannels.conditions, match: schema.watchChannels.match, template: schema.watchChannels.template })
    .from(schema.watchChannels)
    .innerJoin(schema.channels, eq(schema.channels.id, schema.watchChannels.channelId))
    .where(and(inArray(schema.watchChannels.watchId, watchIds), isNull(schema.channels.disabledAt)))
  for (const l of links) {
    out.get(l.watchId)?.push({ channelId: l.channelId, conditions: storedConditions(l.conditions), match: storedMatch(l.match), template: l.template })
  }
  return out
}

// A database handle or the one of a transaction.
type Executor = Pick<ReturnType<typeof useDb>, 'insert'>

// One delivery per channel whose route lets the alert through. Safe to repeat: a delivery
// that exists is left alone. An alert that no route accepts is still recorded, so the
// watch history shows it. `event` is set only when the delivery comes later than the alert
// for a reason of its own (an EPSS rise).
export async function insertDeliveries(db: Executor, alertId: string, routes: ChannelRoute[], subject: RouteSubject, event?: AlertEvent): Promise<number> {
  const channelIds = routes.filter(r => routeAllows(r.conditions, subject, r.match)).map(r => r.channelId)
  if (!channelIds.length) return 0
  await db.insert(schema.deliveries)
    .values(channelIds.map(channelId => ({ alertId, channelId, event: event ?? null })))
    .onConflictDoNothing()
  return channelIds.length
}
