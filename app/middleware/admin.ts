// The admin API checks access on every request; this only keeps other users off a
// page that would show nothing but 404s.
export default defineNuxtRouteMiddleware(() => {
  const { loggedIn, user } = useUserSession()
  const localePath = useLocalePath()
  if (!loggedIn.value) return navigateTo(localePath('/login'))
  if (!user.value?.admin) return navigateTo(localePath('/app'))
})
