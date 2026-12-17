<script setup lang="ts">
// Claude Code commands that install the agent skill from this repository's plugin
// marketplace (.claude-plugin/marketplace.json). They are slash commands, so each one
// is copied on its own: a pasted pair would reach Claude Code as one message.
const commands = ['/plugin marketplace add PsyChonek/CveWatch', '/plugin install cvewatch@cvewatch'] as const

const { t } = useI18n()
const toast = useToast()

async function copy(command: string) {
  try {
    await navigator.clipboard.writeText(command)
    toast.add({ title: t('skill.copied'), color: 'success' })
  }
  catch {
    toast.add({ title: t('skill.copyFailed'), color: 'error' })
  }
}
</script>

<template>
  <ol class="space-y-2">
    <li
      v-for="command in commands"
      :key="command"
      class="flex items-center gap-2"
    >
      <code class="min-w-0 grow rounded-md border border-(--ui-border) bg-(--ui-bg) px-2 py-1.5 font-mono text-xs break-all">{{ command }}</code>
      <UButton
        size="sm"
        color="neutral"
        variant="outline"
        icon="i-lucide-copy"
        :aria-label="t('skill.copyLabel', { command })"
        @click="copy(command)"
      />
    </li>
  </ol>
</template>
