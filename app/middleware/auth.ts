// Signed-in pages. Also settles the team this tab works in, before the page fetches its
// data, and sends someone who opened an invite before signing in back to it.
export default defineNuxtRouteMiddleware(async (to, from) => {
  const { loggedIn } = useUserSession()
  const localePath = useLocalePath()
  if (!loggedIn.value) return navigateTo(localePath('/login'))
  // Only right after signing in (a full page load after OAuth, or leaving the login page),
  // so someone who walks away from an open invite is not pulled back on every click.
  const justArrived = from.fullPath === to.fullPath || from.path.includes('/login')
  if (justArrived && useCookie(inviteCookieName).value && !to.path.endsWith('/invite')) return navigateTo(localePath('/invite'))
  const { load } = useTeam()
  const teams = await load()
  // Pages about the person rather than a team work without one; the rest need a team.
  const teamless = ['/app/account', '/app/teams/new', '/app/admin'].some(p => to.path.includes(p))
  if (!teams.items.length && !teamless) return navigateTo(localePath('/app/teams/new'))
})
