// Tells the login page which sign-in buttons to show.
export default defineEventHandler((event) => {
  const config = useRuntimeConfig(event)
  return {
    github: Boolean(config.oauth.github.clientId && config.oauth.github.clientSecret),
    dev: Boolean(config.public.devLogin) && process.env.NODE_ENV !== 'production',
  }
})
