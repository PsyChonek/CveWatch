import { processDeliveries } from '../../utils/dispatch'
import { runJob } from '../../utils/jobs'

export default defineTask({
  meta: { name: 'dispatch:retry', description: 'Send due and retried deliveries' },
  run: () => runJob('dispatch:retry', () => processDeliveries()),
})
