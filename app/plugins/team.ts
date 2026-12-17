// Sends the tab's current team with every request to the web app's own API, so the
// server acts in the team this tab shows even when another tab has switched the cookie.
// The token API (/api/v1) takes its team from the token and never sees this header.
export default defineNuxtPlugin(() => {
  if (import.meta.server) return
  const teams = useState('teams')
  const teamId = useState<string | null>('team-id')
  const cookie = useTeamCookie()
  const { user } = useUserSession()

  // Signing out and back in stays inside the app without a page load, so the team list
  // and the selected team of the previous account would otherwise carry over to the next.
  // Sync, so the state is gone before the sign-in navigation runs the auth middleware.
  watch(() => user.value?.id, (id, previous) => {
    if (!previous || id === previous) return
    teams.value = null
    teamId.value = null
    cookie.value = null
  }, { flush: 'sync' })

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
