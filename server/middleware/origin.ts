import { acceptsBearer, parseBearer } from '../../shared/api-auth'

// CSRF defence for cookie-authenticated mutations: the browser always sends
// Origin on cross-site POST/PUT/PATCH/DELETE, so it must match our host.
const safeMethods = new Set(['GET', 'HEAD', 'OPTIONS'])

export default defineEventHandler((event) => {
  if (safeMethods.has(event.method)) return
  const path = event.path
  if (!path.startsWith('/api/') || path.startsWith('/api/telegram/webhook')) return
  // A token client (a script, an agent) sends no Origin and no cookie, and a page on
  // another site cannot add an Authorization header without a CORS preflight, which we
  // never grant. So a bearer call on the token API needs no Origin; once a session
  // cookie rides along, the check applies again.
  if (acceptsBearer(path) && parseBearer(getHeader(event, 'authorization')).present && !getCookie(event, 'cvewatch-session')) return
  const origin = getHeader(event, 'origin') ?? getHeader(event, 'referer')
  if (!origin) throw createError({ statusCode: 403, statusMessage: 'Missing origin' })
  let host: string
  try {
    host = new URL(origin).host
  }
  catch {
    throw createError({ statusCode: 403, statusMessage: 'Bad origin' })
  }
  // The Host header, never X-Forwarded-Host: a client can send that one and nginx
  // sets Host itself.
  if (host !== getRequestHost(event)) {
    throw createError({ statusCode: 403, statusMessage: 'Cross-site request blocked' })
  }
})
