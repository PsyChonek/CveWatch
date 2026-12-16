import { describe, expect, it } from 'vitest'

// Runs against a live server: CVEWATCH_TEST_URL=http://localhost:3000 pnpm test:db
const base = process.env.CVEWATCH_TEST_URL
const run = base ? describe : describe.skip

function sessionCookie(res: Response, previous: string | null): string | null {
  const cookie = res.headers.getSetCookie().find(c => c.startsWith('cvewatch-session='))
  return cookie ? cookie.split(';')[0]! : previous
}

function post(cookie: string | null, path: string, body?: unknown) {
  return fetch(`${base}${path}`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/json', 'origin': base!, ...(cookie ? { cookie } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
}

async function signedIn(cookie: string | null) {
  const res = await fetch(`${base}/api/_auth/session`, { headers: cookie ? { cookie } : {} })
  const session = await res.json() as { user?: { id: string, provider: string } }
  return session.user ?? null
}

run('passphrase accounts', () => {
  it('creates the account only after the shown phrase is typed back, then signs in with it', async () => {
    let cookie: string | null = null
    const issued = await post(cookie, '/api/auth/passphrase/new')
    expect(issued.status).toBe(200)
    cookie = sessionCookie(issued, cookie)
    const { phrase } = await issued.json() as { phrase: string }
    expect(phrase.split(' ')).toHaveLength(12)

    // Another valid phrase is not the one that was shown.
    const other = await (await post(null, '/api/auth/passphrase/new')).json() as { phrase: string }
    expect((await post(cookie, '/api/auth/passphrase/register', { phrase: other.phrase })).status).toBe(400)
    expect(await signedIn(cookie)).toBeNull()
    // Not registered yet, so it cannot sign in.
    expect((await post(null, '/api/auth/passphrase/login', { phrase })).status).toBe(401)

    const registered = await post(cookie, '/api/auth/passphrase/register', { phrase: phrase.toUpperCase() })
    expect(registered.status).toBe(200)
    const user = await signedIn(sessionCookie(registered, cookie))
    expect(user?.provider).toBe('passphrase')

    const again = await post(null, '/api/auth/passphrase/login', { phrase })
    expect(again.status).toBe(200)
    expect((await signedIn(sessionCookie(again, null)))?.id).toBe(user!.id)
  })

  it('needs a pending phrase in the session to register', async () => {
    const { phrase } = await (await post(null, '/api/auth/passphrase/new')).json() as { phrase: string }
    expect((await post(null, '/api/auth/passphrase/register', { phrase })).status).toBe(410)
  })

  it('tells a misspelled phrase apart from an unknown one', async () => {
    expect((await post(null, '/api/auth/passphrase/login', { phrase: 'not a real phrase at all' })).status).toBe(400)
  })

  it('refuses a cross-site sign-in', async () => {
    const res = await fetch(`${base}/api/auth/passphrase/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'origin': 'https://evil.example' },
      body: JSON.stringify({ phrase: 'abandon' }),
    })
    expect(res.status).toBe(403)
  })
})
