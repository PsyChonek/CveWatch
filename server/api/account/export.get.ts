import { eq, inArray } from 'drizzle-orm'
import { requireUserId } from '../../utils/auth'
import { useDb, schema } from '../../utils/db'

// GDPR data export. Channel secrets stay out: they are credentials, not
// personal data, and the user already holds them.
export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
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
  setHeader(event, 'content-disposition', 'attachment; filename="cvewatch-export.json"')
  return { exportedAt: new Date().toISOString(), user, watches, channels, alerts }
})
