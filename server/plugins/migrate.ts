import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { migrate } from 'drizzle-orm/postgres-js/migrator'
import { useDb } from '../utils/db'
import { errorMessage, logger } from '../utils/logger'

// Applies pending SQL migrations on boot, before the scheduler fires.
export default defineNitroPlugin(async () => {
  const folder = [
    process.env.MIGRATIONS_DIR,
    resolve(process.cwd(), 'server/database/migrations'),
    resolve(process.cwd(), 'migrations'),
  ].find((p): p is string => Boolean(p) && existsSync(p!))
  if (!folder) {
    logger.warn('no migrations folder found, skipping')
    return
  }
  try {
    await migrate(useDb(), { migrationsFolder: folder })
    logger.info('migrations applied', { folder })
  }
  catch (err) {
    logger.error('migration failed', { error: errorMessage(err) })
    throw err
  }
})
