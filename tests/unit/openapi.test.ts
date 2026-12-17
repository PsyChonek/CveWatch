import { readdirSync, statSync } from 'node:fs'
import { join, relative, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { documentedRoutes, buildOpenApi, operations } from '../../shared/openapi'
import { profileFactIds } from '../../shared/profile'

const root = fileURLToPath(new URL('../../server/api/v1', import.meta.url))

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const full = join(dir, name)
    return statSync(full).isDirectory() ? files(full) : [full]
  })
}

// server/api/v1/watches/[id]/alerts.get.ts -> "GET /api/v1/watches/{id}/alerts"
function routeOf(file: string): string {
  const parts = relative(root, file).split(sep)
  const last = parts.pop()!
  const match = /^(.*)\.(get|post|put|patch|delete)\.ts$/.exec(last)
  if (!match) throw new Error(`not a route file: ${file}`)
  const name = match[1] === 'index' ? [] : [match[1]!]
  const path = ['/api/v1', ...parts, ...name].join('/').replace(/\[(\w+)\]/g, '{$1}')
  return `${match[2]!.toUpperCase()} ${path}`
}

describe('OpenAPI document', () => {
  const doc = buildOpenApi('https://cve.example')

  it('describes every route file under server/api/v1, and nothing else', () => {
    const real = files(root).map(routeOf).sort()
    expect(documentedRoutes()).toEqual(real)
  })

  it('is OpenAPI 3.1 with a path item for each operation', () => {
    expect(doc.openapi).toBe('3.1.0')
    for (const op of operations) {
      const item = doc.paths[op.path] as Record<string, { operationId: string }>
      expect(item?.[op.method]?.operationId, `${op.method} ${op.path}`).toBe(op.id)
    }
  })

  it('has unique operation ids', () => {
    const ids = operations.map(op => op.id)
    expect(new Set(ids).size).toBe(ids.length)
  })

  it('requires a bearer token everywhere except the document itself', () => {
    for (const op of operations) {
      const item = (doc.paths[op.path] as Record<string, { security: unknown[] }>)[op.method]!
      if (op.scope === 'public') expect(item.security).toEqual([])
      else expect(item.security).toEqual([{ bearer: [op.scope] }])
    }
  })

  it('only uses mutating methods with the write scope, apart from the heavy preview', () => {
    for (const op of operations.filter(o => o.method !== 'get')) {
      if (op.path === '/api/v1/watches/preview') expect(op.scope).toBe('read')
      else expect(op.scope, `${op.method} ${op.path}`).toBe('write')
    }
  })

  it('resolves every $ref', () => {
    const text = JSON.stringify(doc)
    const schemas = doc.components.schemas as Record<string, unknown>
    for (const m of text.matchAll(/#\/components\/schemas\/(\w+)/g)) {
      expect(schemas[m[1]!], m[1]).toBeDefined()
    }
  })

  it('generates the watch body from the validation schema', () => {
    const body = (doc.components.schemas as Record<string, { properties?: Record<string, unknown>, required?: string[] }>).WatchInput!
    expect(Object.keys(body.properties ?? {})).toEqual(expect.arrayContaining(['name', 'rules', 'filters', 'mode', 'digestHour', 'channelIds', 'routes']))
    expect(body.required).toEqual(expect.arrayContaining(['name', 'rules', 'filters', 'mode']))
  })

  it('shows the watch key in the body and in the stored watch, optional on input', () => {
    const schemas = doc.components.schemas as Record<string, { properties?: Record<string, unknown>, required?: string[] }>
    expect(Object.keys(schemas.WatchInput!.properties ?? {})).toContain('key')
    expect(schemas.WatchInput!.required).not.toContain('key')
    expect(Object.keys(schemas.Watch!.properties ?? {})).toContain('key')
    const create = (doc.paths['/api/v1/watches'] as Record<string, { responses: Record<string, unknown> }>).post!
    expect(Object.keys(create.responses)).toContain('409')
  })

  it('shows the exposure profile and the triage mode, optional on input', () => {
    type Schema = { properties?: Record<string, { enum?: string[], properties?: Record<string, unknown>, additionalProperties?: unknown }>, required?: string[] }
    const schemas = doc.components.schemas as Record<string, Schema>
    for (const name of ['WatchInput', 'Watch']) {
      const props = schemas[name]!.properties ?? {}
      expect(Object.keys(props), name).toEqual(expect.arrayContaining(['profile', 'aiTriage']))
      expect(props.aiTriage!.enum, name).toEqual(['off', 'label', 'downgrade', 'suppress'])
      expect(Object.keys(props.profile!.properties ?? {}).sort(), name).toEqual([...profileFactIds].sort())
      expect(props.profile!.additionalProperties, name).toBe(false)
    }
    expect(schemas.WatchInput!.required).not.toContain('profile')
    expect(schemas.WatchInput!.required).not.toContain('aiTriage')
  })
})
