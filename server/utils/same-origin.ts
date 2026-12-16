type H3Event = Parameters<typeof getHeader>[0]

// Whether an Origin or Referer value points at this host. Compared with the Host
// header, never X-Forwarded-Host: a client can send that one, and nginx sets Host itself.
export function assertSameOrigin(event: H3Event, origin: string) {
  let host: string
  try {
    host = new URL(origin).host
  }
  catch {
    throw createError({ statusCode: 403, statusMessage: 'Bad origin' })
  }
  if (host !== getRequestHost(event)) {
    throw createError({ statusCode: 403, statusMessage: 'Cross-site request blocked' })
  }
}
