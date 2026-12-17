import { requireTeam } from '../../utils/auth'
import { accountUsage } from '../../utils/account-usage'

// The current team's plan, limits and today's API and MCP calls, for the team page.
export default defineEventHandler(async (event) => {
  return await accountUsage(await requireTeam(event))
})
