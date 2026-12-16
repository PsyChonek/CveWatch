import * as Sentry from '@sentry/nuxt'

// Error reports only: no tracing, no replay, no personal data. Off while
// NUXT_PUBLIC_SENTRY_DSN is empty, which is the default everywhere but production.
const dsn = useRuntimeConfig().public.sentryDsn

Sentry.init({
  dsn: dsn || undefined,
  environment: import.meta.dev ? 'development' : 'production',
  // Sentry 11 collects user info, cookies, headers and bodies unless told otherwise.
  // Every category is off: reports carry the error and stack, never personal data.
  dataCollection: {
    userInfo: false,
    cookies: false,
    httpHeaders: false,
    httpBodies: [],
    urlQueryParams: false,
    graphQL: { document: false, variables: false },
    genAI: { inputs: false, outputs: false },
    mcp: { inputs: false, outputs: false },
    databaseQueryData: false,
    queues: false,
    stackFrameVariables: false,
  },
})
