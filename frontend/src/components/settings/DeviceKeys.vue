<script setup>
import { onMounted, ref } from 'vue';
import api from '../../api.js';

const items = ref([]);
const limit = ref(1);
const name = ref('');
const secret = ref('');
const busy = ref(false);
const notice = ref('');
const ready = ref(false);

async function run(action, item) {
  if (busy.value) return;
  if (action === 'delete' && !window.confirm('删除「' + item.name + '」？原设备将立即失去访问权限。')) return;
  if (action === 'rotate' && !window.confirm('轮换「' + item.name + '」？旧密钥会立即失效，请重新导入配置。')) return;
  notice.value = '';
  busy.value = true;
  try {
    if (action === 'load') {
      const result = await api.deviceKeys();
      items.value = result.keys;
      limit.value = result.limit;
      ready.value = true;
    } else if (action === 'delete') {
      await api.deleteDeviceKey(item.id);
      items.value = items.value.filter(row => row.id !== item.id);
    } else {
      const result = action === 'rotate' ? await api.rotateDeviceKey(item.id) : await api.createDeviceKey(name.value.trim());
      items.value = [result.item, ...items.value.filter(row => row.id !== result.item.id)];
      name.value = '';
      secret.value = result.apiKey;
    }
  } catch (e) {
    notice.value = e.message || '操作失败，请重新检查密钥列表。';
  } finally { busy.value = false; }
}

function download() {
  const json = JSON.stringify({ baseUrl: location.origin, apiKey: secret.value }, null, 2);
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([json], {type:'application/json'}));
  link.download = 'pentool-edgechat.json';
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 30000);
}
async function copy() {
  try { await navigator.clipboard.writeText(secret.value); notice.value = '已复制'; }
  catch { notice.value = '请手动选择密钥复制'; }
}
onMounted(() => run('load'));
</script>
<template>
  <div class="keys">
    <h2>设备 API Key</h2>
    <p>供词典笔等设备使用，仅允许查看联系人、收发和已读私聊消息。{{ ready ? (limit === null ? '管理员可创建多把密钥。' : '普通账号限一把密钥。') : '' }}</p>
    <div v-if="secret" class="reveal">
      <strong>请立即保存，关闭后无法再次查看完整密钥。</strong>
      <input aria-label="新设备密钥" readonly :value="secret" @focus="$event.target.select()" />
      <div class="actions">
        <button @click="download">下载 PenTool 配置</button>
        <button @click="copy">复制密钥</button>
        <button @click="secret = ''; notice = ''">已保存，关闭</button>
      </div>
      <p>配置文件包含明文密钥，请妥善保管，导入后删除多余副本。</p>
    </div>
    <template v-else>
      <form v-if="ready && (limit === null || items.length < limit)" class="actions" @submit.prevent="run('create')">
        <input v-model="name" maxlength="48" aria-label="设备名称" placeholder="设备名称，如 bot-apikey" />
        <button :disabled="busy || !name.trim()">创建密钥</button>
      </form>
      <div v-for="item in items" :key="item.id" class="key-row">
        <div class="details"><strong>{{ item.name }}</strong><p>••••{{ item.suffix }} · {{ item.rotatedAt ? '轮换于' : '创建于' }} {{ item.rotatedAt || item.createdAt }} UTC</p></div>
        <button :disabled="busy" @click="run('rotate',item)">轮换</button>
        <button class="remove" :disabled="busy" @click="run('delete',item)">删除</button>
      </div>
      <button v-if="notice && !busy" @click="run('load')">刷新列表</button>
    </template>
    <p role="status">{{ busy ? '处理中…' : notice }}</p>
  </div>
</template>
<style scoped>
.keys { display:grid; gap:12px; min-width:0; }
.keys p { margin:0; font-size:13px; line-height:1.6; opacity:.8; }
.key-row,.actions { display:flex; flex-wrap:wrap; align-items:center; gap:8px; }
.key-row,.reveal { padding:12px; border:1px solid #8192a544; border-radius:14px; }
.reveal { display:grid; gap:10px; min-width:0; }
.details,.actions input { flex:1 1 160px; overflow-wrap:anywhere; }
.keys input,.keys button { font:inherit; padding:9px 12px; border:1px solid #8192a544; border-radius:10px; color:inherit; background:transparent; min-width:0; }
.keys button { cursor:pointer; background:#4586ea22; }
.keys button:disabled { opacity:.5; cursor:default; }
.keys .remove { background:#eb4c5320; }
</style>
