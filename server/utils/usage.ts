import { sql } from 'drizzle-orm'
import { useDb, schema } from './db'
import { errorMessage, logger } from './logger'

interface RouteBucket {
  hour: Date
  method: string
  route: string
  status: number
  requests: number
  totalMs: number
  maxMs: number
}

interface UserBucket {
  day: string
  userId: string
  requests: number
  errors: number
}

// Distinct keys kept between flushes. A scanner hitting random paths folds into
// one "(other)" row instead of growing the buffer.
const maxRouteKeys = 500

let routes = new Map<string, RouteBucket>()
let users = new Map<string, UserBucket>()

export function recordRequest(entry: { at: Date, method: string, route: string, status: number, ms: number, userId: string | null }) {
  const hour = new Date(Math.floor(entry.at.getTime() / 3600000) * 3600000)
  let route = entry.route
  let key = `${hour.getTime()} ${entry.method} ${route} ${entry.status}`
  if (!routes.has(key) && routes.size >= maxRouteKeys) {
    route = '(other)'
    key = `${hour.getTime()} ${entry.method} ${route} ${entry.status}`
  }
  const ms = Math.max(0, Math.round(entry.ms))
  const bucket = routes.get(key) ?? { hour, method: entry.method, route, status: entry.status, requests: 0, totalMs: 0, maxMs: 0 }
  bucket.requests++
  bucket.totalMs += ms
  bucket.maxMs = Math.max(bucket.maxMs, ms)
  routes.set(key, bucket)

  if (entry.userId) {
    const day = entry.at.toISOString().slice(0, 10)
    const userKey = `${day} ${entry.userId}`
    const u = users.get(userKey) ?? { day, userId: entry.userId, requests: 0, errors: 0 }
    u.requests++
    if (entry.status >= 400) u.errors++
    users.set(userKey, u)
  }
}

// Writes the buffered counters and starts a new buffer. Called every minute and on
// shutdown. Losing a minute of counts on a crash is acceptable for usage stats.
export async function flushUsage() {
  if (!routes.size && !users.size) return
  const routeRows = [...routes.values()]
  const userRows = [...users.values()]
  routes = new Map()
  users = new Map()
  const db = useDb()
  try {
    if (routeRows.length) {
      await db.insert(schema.apiUsage).values(routeRows).onConflictDoUpdate({
        target: [schema.apiUsage.hour, schema.apiUsage.method, schema.apiUsage.route, schema.apiUsage.status],
        set: {
          requests: sql`${schema.apiUsage.requests} + excluded.requests`,
          totalMs: sql`${schema.apiUsage.totalMs} + excluded.total_ms`,
          maxMs: sql`greatest(${schema.apiUsage.maxMs}, excluded.max_ms)`,
        },
      })
    }
    if (userRows.length) {
      // A user deleted since the request has no row to point at; the join skips them.
      await db.execute(sql`
        insert into ${schema.userApiUsage} (day, user_id, metric, requests, errors)
        select v.day::date, v.user_id::uuid, 'requests', v.requests::int, v.errors::int
        from jsonb_to_recordset(${JSON.stringify(userRows.map(u => ({ day: u.day, user_id: u.userId, requests: u.requests, errors: u.errors })))}::jsonb)
          as v(day text, user_id text, requests int, errors int)
        join ${schema.users} u on u.id = v.user_id::uuid
        on conflict (day, user_id, metric) do update set
          requests = ${schema.userApiUsage}.requests + excluded.requests,
          errors = ${schema.userApiUsage}.errors + excluded.errors
      `)
    }
  }
  catch (err) {
    logger.warn('could not write api usage', { error: errorMessage(err) })
  }
}
