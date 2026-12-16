import { checkSourceHealth } from '../../utils/health'
import { runJob } from '../../utils/jobs'

export default defineTask({
  meta: { name: 'health:check', description: 'Alert the operator when a data source goes stale' },
  run: () => runJob('health:check', () => checkSourceHealth()),
})
