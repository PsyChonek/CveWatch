// Sends the tab's current team with every request to the web app's own API, so the
// server acts in the team this tab shows even when another tab has switched the cookie.
// The token API (/api/v1) takes its team from the token and never sees this header.
export default defineNuxtPlugin(() => {
  if (import.meta.server) return
  const teamId = useState<string | null>('team-id')
  const base = globalThis.$fetch
  globalThis.$fetch = base.create({
    onRequest({ request, options }) {
      const target = new URL(typeof request === 'string' ? request : request.url, window.location.origin)
      if (target.origin !== window.location.origin) return
      const path = target.pathname
      if (!teamId.value || !path.startsWith('/api/') || path.startsWith('/api/v1')) return
      const headers = new Headers(options.headers)
      headers.set('x-cvewatch-team', teamId.value)
      options.headers = headers
    },
  }) as typeof base
})
