import { processDeliveries } from '../../utils/dispatch'
import { runJob } from '../../utils/jobs'
import { runAlertTriage } from '../../utils/triage'

export default defineTask({
  meta: { name: 'triage:alerts', description: 'Decide the alerts that wait for the relevance check, then send what it released (alerts never wait longer than 10 minutes)' },
  run: () => runJob('triage:alerts', async () => {
    const run = await runAlertTriage()
    if (run.resolved || run.failedOpen) await processDeliveries()
  }),
})
