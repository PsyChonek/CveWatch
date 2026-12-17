import { runInsightTask } from '../../utils/insight'
import { runJob } from '../../utils/jobs'

export default defineTask({
  meta: { name: 'triage:insight', description: 'Make the language model insight of recent alerted and KEV CVEs (off without NUXT_ANTHROPIC_API_KEY)' },
  run: () => runJob('triage:insight', () => runInsightTask()),
})
