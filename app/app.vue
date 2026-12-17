<template>
  <!-- main.css reserves the scrollbar gutter (scrollbar-gutter: stable), so the scroll
       lock of an open select or modal must not add body padding on top of it, or the
       whole page jumps sideways. -->
  <UApp :scroll-body="false">
    <NuxtLayout>
      <NuxtPage />
    </NuxtLayout>
  </UApp>
</template>
