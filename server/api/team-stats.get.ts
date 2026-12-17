import { and, asc, eq, gte, isNotNull, max, ne, sql } from 'drizzle-orm'
import { verdicts } from '../../shared/conditions'
import { fillAlertBuckets, fillDeliveryBuckets, periodBuckets } from '../../shared/stats'
import { statsQuerySchema } from '../../shared/validation'
import { requireTeam } from '../utils/auth'
import { useDb, schema } from '../utils/db'

const querySchema = statsQuerySchema.pick({ within: true })

// Statistics of the request's team: its alerts in the period, per watch, and how its
// channels delivered them. Counts only. Every query starts from the team's watches, so
// another team's rows never enter a sum.
export default defineEventHandler(async (event) => {
  const { teamId } = await requireTeam(event)
  const { within } = await getValidatedQuery(event, querySchema.parse)
  const db = useDb()
  const period = periodBuckets(within, new Date())
  const a = schema.alerts
  const w = schema.watches
  const c = schema.cves
  const d = schema.deliveries
  const ch = schema.channels

  const inPeriod = and(eq(w.teamId, teamId), gte(a.createdAt, period.from))
  const unit = sql.raw(`'${period.unit}'`)
  const bucket = sql<string>`to_char(date_trunc(${unit}, ${a.createdAt} at time zone 'UTC'), 'YYYY-MM-DD')`
  const deliveryBucket = sql<string>`to_char(date_trunc(${unit}, ${d.createdAt} at time zone 'UTC'), 'YYYY-MM-DD')`
  const critical = sql<number>`count(*) filter (where ${a.kind} <> 'release' and ${c.cvssSeverity} = 'CRITICAL')::int`
  // An alert about a CVE that is on the KEV list now, whichever event raised it.
  const kev = sql<number>`count(*) filter (where ${a.kind} = 'kev' or ${c.kevAddedAt} is not null)::int`
  const n = sql<number>`count(*)::int`

  const [watches, channels, seriesRows, perWatch, verdictRows, deliverySeriesRows, perChannel] = await Promise.all([
    db.select({ id: w.id, name: w.name, enabled: w.enabled, mode: w.mode })
      .from(w).where(eq(w.teamId, teamId)).orderBy(asc(w.name)),

    db.select({ id: ch.id, name: ch.name, type: ch.type, disabledAt: ch.disabledAt, consecutiveFailures: ch.consecutiveFailures, lastSuccessAt: ch.lastSuccessAt })
      .from(ch).where(eq(ch.teamId, teamId)).orderBy(asc(ch.name)),

    db.select({ bucket, kind: a.kind, severity: c.cvssSeverity, count: n })
      .from(a).innerJoin(w, eq(w.id, a.watchId)).leftJoin(c, eq(c.id, a.cveId))
      .where(inPeriod).groupBy(bucket, a.kind, c.cvssSeverity),

    db.select({ watchId: a.watchId, alerts: n, critical, kev, lastAlertAt: max(a.createdAt) })
      .from(a).innerJoin(w, eq(w.id, a.watchId)).leftJoin(c, eq(c.id, a.cveId))
      .where(inPeriod).groupBy(a.watchId),

    // The verdict is shown only for watches with the relevance check on (AGENTS.md).
    db.select({ verdict: a.verdict, count: n })
      .from(a).innerJoin(w, eq(w.id, a.watchId))
      .where(and(inPeriod, isNotNull(a.verdict), ne(w.aiTriage, 'off'))).groupBy(a.verdict),

    db.select({ bucket: deliveryBucket, status: d.status, count: n })
      .from(d).innerJoin(a, eq(a.id, d.alertId)).innerJoin(w, eq(w.id, a.watchId))
      .innerJoin(ch, and(eq(ch.id, d.channelId), eq(ch.teamId, teamId)))
      .where(inPeriod).groupBy(deliveryBucket, d.status),

    db.select({ channelId: d.channelId, status: d.status, count: n })
      .from(d).innerJoin(a, eq(a.id, d.alertId)).innerJoin(w, eq(w.id, a.watchId))
      .innerJoin(ch, and(eq(ch.id, d.channelId), eq(ch.teamId, teamId)))
      .where(inPeriod).groupBy(d.channelId, d.status),
  ])

  const watchStats = watches.map((watch) => {
    const s = perWatch.find(r => r.watchId === watch.id)
    return { ...watch, alerts: s?.alerts ?? 0, critical: s?.critical ?? 0, kev: s?.kev ?? 0, lastAlertAt: s?.lastAlertAt ?? null }
  })

  const channelStats = channels.map((channel) => {
    const of = (status: string) => perChannel.find(r => r.channelId === channel.id && r.status === status)?.count ?? 0
    return { ...channel, sent: of('sent'), failed: of('failed'), pending: of('pending') }
  })

  const sum = <T>(rows: T[], pick: (r: T) => number) => rows.reduce((s, r) => s + pick(r), 0)

  return {
    within,
    unit: period.unit,
    totals: {
      alerts: sum(watchStats, r => r.alerts),
      critical: sum(watchStats, r => r.critical),
      kev: sum(watchStats, r => r.kev),
      sent: sum(channelStats, r => r.sent),
      failed: sum(channelStats, r => r.failed),
      pending: sum(channelStats, r => r.pending),
    },
    series: fillAlertBuckets(seriesRows, period.starts),
    deliverySeries: fillDeliveryBuckets(deliverySeriesRows, period.starts),
    verdicts: verdicts.map(v => ({ verdict: v, count: verdictRows.find(r => r.verdict === v)?.count ?? 0 })),
    watches: watchStats,
    channels: channelStats,
  }
})
