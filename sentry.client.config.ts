import * as Sentry from '@sentry/nuxt'

// Error reports only: no tracing, no replay, no personal data. Off while
// NUXT_PUBLIC_SENTRY_DSN is empty, which is the default everywhere but production.
const dsn = useRuntimeConfig().public.sentryDsn

Sentry.init({
  dsn: dsn || undefined,
  environment: import.meta.dev ? 'development' : 'production',
  sendDefaultPii: false,
})
