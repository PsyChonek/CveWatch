// Fetch helpers for the fixed upstream data sources (not for user URLs, see safe-http.ts).
const userAgent = 'CVEWatch/1.0 (+https://cve.vazac.dev)'

export class HttpError extends Error {
  constructor(public status: number, url: string) {
    super(`HTTP ${status} for ${url}`)
  }
}

export async function fetchUpstream(url: string, init: RequestInit & { timeoutMs?: number, retries?: number } = {}): Promise<Response> {
  const { timeoutMs = 60000, retries = 2, ...rest } = init
  let lastError: unknown
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res = await fetch(url, {
        ...rest,
        headers: { 'user-agent': userAgent, ...(rest.headers as Record<string, string> | undefined) },
        signal: AbortSignal.timeout(timeoutMs),
      })
      if (res.ok || res.status === 206 || res.status === 304) return res
      // Missing resources do not get better with retries.
      if (res.status === 404 || res.status === 410) throw new HttpError(res.status, url)
      lastError = new HttpError(res.status, url)
    }
    catch (err) {
      if (err instanceof HttpError && (err.status === 404 || err.status === 410)) throw err
      lastError = err
    }
    await new Promise(r => setTimeout(r, 1000 * 2 ** attempt))
  }
  throw lastError
}

export async function fetchJson<T>(url: string, init: Parameters<typeof fetchUpstream>[1] = {}): Promise<T> {
  const res = await fetchUpstream(url, init)
  return await res.json() as T
}

export async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const results: R[] = Array.from({ length: items.length })
  let next = 0
  async function worker() {
    while (next < items.length) {
      const index = next++
      results[index] = await fn(items[index]!)
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker))
  return results
}
