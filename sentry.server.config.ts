import * as Sentry from '@sentry/nuxt'

// Preloaded with `node --import` (see Dockerfile) before Nitro starts, so runtime
// config is not available yet and the env is read directly. Error reports only,
// without personal data. Off while NUXT_PUBLIC_SENTRY_DSN is empty.
Sentry.init({
  dsn: process.env.NUXT_PUBLIC_SENTRY_DSN || undefined,
  release: process.env.APP_VERSION,
  environment: process.env.NODE_ENV === 'production' ? 'production' : 'development',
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
