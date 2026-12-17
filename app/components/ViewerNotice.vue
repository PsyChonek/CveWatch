<script setup lang="ts">
const { t } = useI18n()
</script>

<template>
  <ContentPanel
    tone="info"
    class="text-sm"
    role="note"
  >
    {{ t('team.viewerNotice') }}
  </ContentPanel>
</template>
