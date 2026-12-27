<script setup>
import store from '../store.js';
import UiAvatar from '../components/ui/Avatar.vue';
import UiButton from '../components/ui/Button.vue';
import UiSurface from '../components/ui/Surface.vue';
import LanguageSwitch from '../components/ui/LanguageSwitch.vue';
import { useI18n } from '../i18n.js';

const { t } = useI18n();
</script>

<template>
  <main class="guest-home">
    <LanguageSwitch />
    <UiSurface class="guest-card">
      <UiAvatar :src="store.session?.avatarUrl" :fallback="store.session?.username" size="lg" />
      <h1>{{ store.site.siteName }}</h1>
      <p class="guest-identity">@{{ store.session?.username }} · guest</p>
      <h2>{{ t('guest.title') }}</h2>
      <p>{{ t('guest.description') }}</p>
      <div class="guest-actions">
        <a href="/auth/account?section=profile">{{ t('guest.account') }}</a>
        <UiButton variant="secondary" @click="store.logout()">{{ t('auth.signOut') }}</UiButton>
      </div>
    </UiSurface>
  </main>
</template>

<style scoped>
.guest-home {
  min-height: 100dvh;
  display: grid;
  justify-items: center;
  align-content: center;
  gap: 2rem;
  padding: 1.5rem;
}
.guest-card {
  display: grid;
  justify-items: center;
  gap: 0.8rem;
  text-align: center;
  width: min(100%, 34rem);
  padding: 2.5rem 1.5rem;
}
.guest-card h1, .guest-card h2, .guest-card p { margin: 0; }
.guest-identity { opacity: 0.75; }
.guest-actions {
  margin-top: 1rem;
  display: flex;
  flex-wrap: wrap;
  gap: 1.2rem;
  align-items: center;
  justify-content: center;
}
</style>
