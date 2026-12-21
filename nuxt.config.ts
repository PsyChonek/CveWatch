import { defaultLimits } from './shared/entitlements'

export default defineNuxtConfig({

  modules: [
    '@nuxt/eslint',
    '@nuxt/ui',
    '@nuxtjs/i18n',
    'nuxt-auth-utils',
    'nuxt-security',
    '@sentry/nuxt/module',
  ],
  devtools: { enabled: true },

  app: {
    head: {
      htmlAttrs: { lang: 'en' },
      link: [{ rel: 'icon', type: 'image/svg+xml', href: '/favicon.svg' }],
      meta: [{ name: 'theme-color', content: '#f4f5f7' }],
    },
  },

  css: ['~/assets/css/main.css'],

  runtimeConfig: {
    databaseUrl: '',
    // 32-byte key, base64. Encrypts channel secrets (webhook URLs, chat ids) at rest.
    encryptionKey: '',
    // Optional. Raises the GitHub REST rate limit for the advisory source.
    githubToken: '',
    telegramBotToken: '',
    telegramWebhookSecret: '',
    // Optional. Turns on the model insight of CVE text (server/utils/insight.ts); empty
    // means no calls and no insight. The model, run cap and daily cap are NUXT_AI_MODEL,
    // NUXT_AI_INSIGHT_RUN_CAP and NUXT_AI_INSIGHT_DAILY_CAP, read there from the environment;
    // the triage task adds NUXT_AI_TRIAGE_RUN_CAP (insights it asks for per run).
    anthropicApiKey: '',
    // Optional Slack/Discord webhook that gets source-stale and error alerts.
    adminAlertWebhook: '',
    // Comma-separated "provider:providerId" list of admins, e.g. "github:123456".
    adminUsers: '',
    logLevel: 'info',
    backfillDays: 14,
    // Set to false to run the web app without the ingest/dispatch jobs.
    jobsEnabled: true,
    // Fair-use limits per plan (shared/entitlements.ts). Any value can be overridden by
    // env, e.g. NUXT_LIMITS_FREE_READS_PER_DAY=5000 or NUXT_LIMITS_SUPPORTER_ACTIVE_TOKENS=50.
    limits: defaultLimits,
    // Session cookies are sealed with NUXT_APP_SECRET.
    session: {
      name: 'cvewatch-session',
      maxAge: 60 * 60 * 24 * 30,
      cookie: {
        httpOnly: true,
        sameSite: 'lax' as const,
        secure: process.env.NODE_ENV === 'production',
      },
    },
    oauth: {
      github: { clientId: '', clientSecret: '' },
    },
    public: {
      siteUrl: 'http://localhost:3000',
      devLogin: false,
      telegramBotUsername: '',
      // Error reporting (Sentry, EU region). Public by design: the browser needs it. Empty means off.
      sentryDsn: '',
      analytics: {
        // Cookieless analytics script (Plausible/Umami). Empty means off.
        src: '',
        siteId: '',
      },
    },
  },

  routeRules: {
    '/app/**': { headers: { 'X-Robots-Tag': 'noindex' } },
    '/cs/app/**': { headers: { 'X-Robots-Tag': 'noindex' } },
    '/auth/**': { security: { rateLimiter: { tokensPerInterval: 20, interval: 300000 } } },
    '/api/auth/passphrase/**': { security: { rateLimiter: { tokensPerInterval: 20, interval: 300000 } } },
    '/api/telegram/webhook': { security: { rateLimiter: false } },
    // Own per-IP buckets for routes that are expensive (public, uncached scans) or that
    // send messages out, so they cannot be driven at the global rate.
    // The preview is the heaviest query (up to 3,000 rows scanned) and is public.
    '/api/watches/preview': { security: { rateLimiter: { tokensPerInterval: 30, interval: 300000 } } },
    '/api/stats': { security: { rateLimiter: { tokensPerInterval: 60, interval: 300000 } } },
    '/api/channels/*/test': { security: { rateLimiter: { tokensPerInterval: 10, interval: 300000 } } },
    '/api/channels/*/test-checkin': { security: { rateLimiter: { tokensPerInterval: 10, interval: 300000 } } },
    // Minting a credential: a person makes a handful of tokens, not dozens.
    '/api/tokens': { security: { rateLimiter: { tokensPerInterval: 20, interval: 300000 } } },
    '/api/telegram/link': { security: { rateLimiter: { tokensPerInterval: 10, interval: 300000 } } },
    '/api/account/export': { security: { rateLimiter: { tokensPerInterval: 10, interval: 300000 } } },
    // Invite links are credentials too: a team hands out a few, and a person opens a few.
    '/api/teams/*/invites': { security: { rateLimiter: { tokensPerInterval: 20, interval: 300000 } } },
    '/api/invites/**': { security: { rateLimiter: { tokensPerInterval: 20, interval: 300000 } } },
    '/api/teams': { security: { rateLimiter: { tokensPerInterval: 30, interval: 300000 } } },
    // Decrypts a channel destination for an admin, so it is not something to loop over.
    '/api/admin/channels/*/reveal': { security: { rateLimiter: { tokensPerInterval: 30, interval: 300000 } } },
  },
  compatibilityDate: '2026-12-01',

  nitro: {
    experimental: { tasks: true },
    storage: {
      // Response cache of the public endpoints (server/utils/cache.ts). An LRU bounded by
      // entry count and serialized size, so unique search terms and crawled CVE pages
      // evict old entries instead of growing the 512 MB heap. The sitemap (~4 MB) fits.
      cache: { driver: 'lru-cache', max: 2000, maxSize: 24 * 1024 * 1024 },
    },
    scheduledTasks: {
      '* * * * *': ['triage:alerts'],
      '*/5 * * * *': ['ingest:cvelist', 'dispatch:retry', 'triage:insight'],
      '*/10 * * * *': ['ingest:ghsa', 'ingest:releases'],
      '15 * * * *': ['ingest:kev'],
      '25 * * * *': ['ingest:names'],
      '40 7 * * *': ['ingest:epss'],
      // Digests and check-ins go out at each watch's and channel's own hour and time zone.
      '*/15 * * * *': ['dispatch:digest', 'dispatch:heartbeat', 'health:check'],
      '35 */3 * * *': ['maintenance:catalog'],
      '20 3 * * *': ['maintenance:prune'],
      '50 3 * * *': ['maintenance:inactive-users'],
    },
  },

  typescript: {
    strict: true,
  },

  eslint: {
    config: { stylistic: true },
  },

  i18n: {
    defaultLocale: 'en',
    strategy: 'prefix_except_default',
    baseUrl: process.env.NUXT_PUBLIC_SITE_URL || 'http://localhost:3000',
    locales: [
      { code: 'en', language: 'en-US', name: 'English', file: 'en.json' },
      { code: 'cs', language: 'cs-CZ', name: 'Čeština', file: 'cs.json' },
    ],
    detectBrowserLanguage: {
      useCookie: true,
      cookieKey: 'cvewatch-locale',
      redirectOn: 'root',
    },
  },

  security: {
    headers: {
      contentSecurityPolicy: {
        'img-src': ['\'self\'', 'data:', 'https://avatars.githubusercontent.com'],
        'script-src': ['\'self\'', '\'nonce-{{nonce}}\'', '\'strict-dynamic\'', 'https:'],
        'connect-src': ['\'self\'', 'https:'],
      },
      crossOriginEmbedderPolicy: false,
      referrerPolicy: 'strict-origin-when-cross-origin',
      strictTransportSecurity: { maxAge: 31536000, includeSubdomains: true },
    },
    // Same-origin app: no CORS. The handler also answered preflights twice (204, then a
    // body), which threw "Cannot set headers after they are sent" on every OPTIONS request.
    corsHandler: false,
    rateLimiter: {
      tokensPerInterval: 300,
      interval: 300000,
    },
    // Off: it answers any < or > in a body or query with a bare 400 before the zod schema
    // can say what is wrong, which broke message templates. Escaping on output is the
    // protection here: Vue escapes, the app has no v-html, and every channel formatter
    // escapes for its own markup. Not per route: each route rule key is also its own
    // rate-limit bucket in nuxt-security, which would split the shared per-IP limit.
    xssValidator: false,
    // Request size guard: watches and channels are small JSON documents.
    requestSizeLimiter: {
      maxRequestSizeInBytes: 64000,
      maxUploadFileRequestInBytes: 64000,
    },
  },

  // The server config is preloaded with `node --import` (Dockerfile). No source map
  // upload: the server build is not minified and the sources are public.
  sentry: {
    sourcemaps: { upload: false, injectDebugIds: false },
    // Errors only: leave tracing and replay code out of the browser bundle.
    bundleSizeOptimizations: {
      excludeDebugStatements: true,
      excludeTracing: true,
      excludeReplayIframe: true,
      excludeReplayShadowDom: true,
      excludeReplayWorker: true,
    },
    telemetry: false,
  },
})
