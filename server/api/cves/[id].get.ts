import { eq } from 'drizzle-orm'
import { namesByCve } from '../../utils/cve-query'
import { useDb, schema } from '../../utils/db'

export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')!.toUpperCase()
  if (!/^(CVE-\d{4}-\d{4,7}|GHSA-[\w-]{4,40})$/.test(id)) throw createError({ statusCode: 404, statusMessage: 'Not found' })
  const [row] = await useDb().select().from(schema.cves).where(eq(schema.cves.id, id))
  if (!row) throw createError({ statusCode: 404, statusMessage: 'Not found' })
  const { haystack: _haystack, ...rest } = row
  const names = await namesByCve([id])
  return { ...rest, names: names.get(id) ?? [] }
})
