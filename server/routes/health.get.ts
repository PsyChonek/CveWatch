import { sql } from 'drizzle-orm'
import { useDb } from '../utils/db'

// APP_VERSION is baked into the image at build time; the release script polls it.
const version = process.env.APP_VERSION || 'dev'

export default defineEventHandler(async (event) => {
  try {
    await useDb().execute(sql`select 1`)
    return { status: 'ok', version }
  }
  catch {
    setResponseStatus(event, 503)
    return { status: 'error', version }
  }
})
