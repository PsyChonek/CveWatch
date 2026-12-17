<template>
  <!-- main.css reserves the scrollbar gutter (scrollbar-gutter: stable), so the scroll
       lock of an open select or modal must not add body padding on top of it, or the
       whole page jumps sideways. -->
  <UApp :scroll-body="false">
    <!-- Thin bar at the top while a navigation waits on code or data. The default
         throttle keeps it hidden on navigations that finish within 200 ms. -->
    <NuxtLoadingIndicator
      color="var(--ui-primary)"
      :height="2"
    />
    <NuxtLayout>
      <NuxtPage />
    </NuxtLayout>
  </UApp>
</template>
