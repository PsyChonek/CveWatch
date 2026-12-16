import { authenticate } from '../../utils/auth'
import { accountUsage } from '../../utils/account-usage'

// Plan, limits and today's API and MCP calls, for the account page.
export default defineEventHandler(async (event) => {
  const { userId, plan } = await authenticate(event)
  return await accountUsage(userId, plan)
})
