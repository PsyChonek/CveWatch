import { drizzle } from 'drizzle-orm/postgres-js'
import postgres from 'postgres'
import * as schema from '../database/schema'

export type Database = ReturnType<typeof createDatabase>

function createDatabase(url: string) {
  const client = postgres(url, { max: 10, onnotice: () => {} })
  return drizzle(client, { schema })
}

let instance: Database | undefined

export function useDb(): Database {
  if (!instance) {
    const url = process.env.NUXT_DATABASE_URL || process.env.DATABASE_URL
    if (!url) throw new Error('NUXT_DATABASE_URL is not set')
    instance = createDatabase(url)
  }
  return instance
}

export { schema }
