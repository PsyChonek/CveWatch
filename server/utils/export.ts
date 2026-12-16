import { eq, inArray } from 'drizzle-orm'
import { useDb, schema } from './db'

// GDPR data export for one user, used by the account page and by admins answering
// an access request. Channel secrets stay out: they are credentials, not personal
// data, and the user already holds them.
export async function exportUserData(userId: string) {
  const db = useDb()
  const [user] = await db.select().from(schema.users).where(eq(schema.users.id, userId))
  const watches = await db.select().from(schema.watches).where(eq(schema.watches.userId, userId))
  const channels = await db.select({
    id: schema.channels.id, type: schema.channels.type, name: schema.channels.name, hint: schema.channels.hint,
    heartbeat: schema.channels.heartbeat, createdAt: schema.channels.createdAt,
  }).from(schema.channels).where(eq(schema.channels.userId, userId))
  const alerts = watches.length
    ? await db.select().from(schema.alerts).where(inArray(schema.alerts.watchId, watches.map(w => w.id)))
    : []
  const apiUsage = await db.select({ day: schema.userApiUsage.day, requests: schema.userApiUsage.requests, errors: schema.userApiUsage.errors })
    .from(schema.userApiUsage).where(eq(schema.userApiUsage.userId, userId))
  return { exportedAt: new Date().toISOString(), user, watches, channels, alerts, apiUsage }
}
