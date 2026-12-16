import { desc, eq } from 'drizzle-orm'
import { ownedWatch, requireUserId } from '../../../utils/auth'
import { useDb, schema } from '../../../utils/db'

export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const watch = await ownedWatch(userId, getRouterParam(event, 'id')!)
  return await useDb()
    .select({
      id: schema.alerts.id,
      kind: schema.alerts.kind,
      subjectKey: schema.alerts.subjectKey,
      matchedBy: schema.alerts.matchedBy,
      createdAt: schema.alerts.createdAt,
      cveTitle: schema.cves.title,
      cvssScore: schema.cves.cvssScore,
      cvssSeverity: schema.cves.cvssSeverity,
      releaseUrl: schema.releases.url,
    })
    .from(schema.alerts)
    .leftJoin(schema.cves, eq(schema.cves.id, schema.alerts.cveId))
    .leftJoin(schema.releases, eq(schema.releases.id, schema.alerts.releaseId))
    .where(eq(schema.alerts.watchId, watch.id))
    .orderBy(desc(schema.alerts.createdAt))
    .limit(100)
})
