<script setup>
import { onMounted, ref } from 'vue';

defineProps({ loginLabel: String });
const ready = ref(false);
onMounted(async () => {
  try {
    await import('../1017k-ui.js');
    ready.value = true;
  } catch {
    // Older WebViews can still use the direct link in the slot.
  }
});
</script>

<template>
  <slot v-if="!ready" />
  <component v-else-if="loginLabel" :is="'key1017-login-button'" :label="loginLabel" return-to="/" />
  <component v-else :is="'key1017-account'" />
</template>
