import { readdirSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { adminTasks, isAdminTask, normalizeRoute, parseAdminList } from '../../shared/admin'

describe('normalizeRoute', () => {
  it('replaces uuids, CVE and GHSA ids and numbers with placeholders', () => {
    expect(normalizeRoute('/api/watches/8f3a2b1c-1d2e-4f5a-9b8c-7d6e5f4a3b2c/alerts')).toBe('/api/watches/:id/alerts')
    expect(normalizeRoute('/api/cves/CVE-2021-44228')).toBe('/api/cves/:id')
    expect(normalizeRoute('/api/cves/GHSA-jfh8-c2jp-5v3q')).toBe('/api/cves/:id')
    expect(normalizeRoute('/api/things/12345')).toBe('/api/things/:n')
  })

  it('replaces catalog slugs, which are as many as products', () => {
    expect(normalizeRoute('/api/catalog/products/microsoft-exchange-server')).toBe('/api/catalog/products/:slug')
    expect(normalizeRoute('/api/catalog/products/microsoft-exchange-server/cves?page=2')).toBe('/api/catalog/products/:slug/cves')
    expect(normalizeRoute('/api/catalog/vendors/microsoft')).toBe('/api/catalog/vendors/:slug')
    expect(normalizeRoute('/api/catalog/products')).toBe('/api/catalog/products')
  })

  it('drops the query string and lower-cases fixed segments', () => {
    expect(normalizeRoute('/api/CVES?q=log4j&page=2')).toBe('/api/cves')
    expect(normalizeRoute('/api/admin/api?range=7d')).toBe('/api/admin/api')
    expect(normalizeRoute('/api/admin/tasks/ingest:cvelist')).toBe('/api/admin/tasks/ingest:cvelist')
  })

  it('never keeps free text a user typed into the path', () => {
    expect(normalizeRoute('/api/search/some%20secret%20text')).toBe('/api/search/:x')
    expect(normalizeRoute(`/api/${'a'.repeat(60)}`)).toBe('/api/:x')
  })

  it('caps the depth so paths cannot grow without bound', () => {
    expect(normalizeRoute('/api/a/b/c/d/e/f/g/h')).toBe('/api/a/b/c/d/e')
  })
})

describe('parseAdminList', () => {
  it('reads comma-separated provider:id entries and ignores junk', () => {
    const list = parseAdminList(' github:123 , passphrase:ab12,, nonsense ,:x')
    expect([...list]).toEqual(['github:123', 'passphrase:ab12'])
  })

  it('is empty when unset', () => {
    expect(parseAdminList(undefined).size).toBe(0)
  })
})

describe('isAdminTask', () => {
  it('accepts only the scheduled task names', () => {
    for (const task of adminTasks) expect(isAdminTask(task)).toBe(true)
    expect(isAdminTask('ingest:everything')).toBe(false)
    expect(isAdminTask('')).toBe(false)
  })

  // A task missing here is invisible on the admin Tasks page and cannot be run from it.
  it('lists every task in server/tasks', () => {
    const dir = fileURLToPath(new URL('../../server/tasks', import.meta.url))
    const tasks = readdirSync(dir, { recursive: true, encoding: 'utf8' })
      .filter(file => file.endsWith('.ts'))
      .map(file => file.replace(/\.ts$/, '').split(/[\\/]/).join(':'))
    expect([...adminTasks].sort()).toEqual(tasks.sort())
  })
})
