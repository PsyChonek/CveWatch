import { normalizeRoute } from '../../shared/admin'
import { authOf } from '../utils/auth'
import { recordRequest } from '../utils/usage'

// Counts every /api request for the admin page. Hooks the response "finish" event,
// which fires for errors too (Nitro's error handler skips the afterResponse hook).
// Named so it sorts before origin.ts and also counts the requests that one rejects.
export default defineEventHandler(async (event) => {
  if (!event.path.startsWith('/api/')) return
  const at = new Date()
  const start = performance.now()
  const method = event.method
  const route = normalizeRoute(event.path)
  // Only with a session cookie: reading a missing session would create one. h3 caches
  // the unsealed session on the event, so the handler does not unseal it again.
  const sessionUserId = getCookie(event, 'cvewatch-session')
    ? await getUserSession(event).then(s => s.user?.id ?? null, () => null)
    : null
  event.node.res.once('finish', () => {
    // A bearer-token call has no cookie; its user is known once the handler authenticated.
    const userId = authOf(event)?.userId ?? sessionUserId
    recordRequest({ at, method, route, status: event.node.res.statusCode, ms: performance.now() - start, userId })
  })
})
