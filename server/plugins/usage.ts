import { flushUsage } from '../utils/usage'

// Writes the API usage counters once a minute and once more on shutdown.
export default defineNitroPlugin((nitroApp) => {
  const timer = setInterval(() => void flushUsage(), 60000)
  timer.unref()
  nitroApp.hooks.hook('close', async () => {
    clearInterval(timer)
    await flushUsage()
  })
})
