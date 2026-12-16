// CSRF defence for cookie-authenticated mutations: the browser always sends
// Origin on cross-site POST/PUT/PATCH/DELETE, so it must match our host.
const safeMethods = new Set(['GET', 'HEAD', 'OPTIONS'])

export default defineEventHandler((event) => {
  if (safeMethods.has(event.method)) return
  const path = event.path
  if (!path.startsWith('/api/') || path.startsWith('/api/telegram/webhook')) return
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
