<script setup lang="ts">
import { ref } from 'vue'
import {
  ArrowRight,
  Fingerprint,
  KeyRound,
  ShieldCheck,
  Eye,
  EyeOff,
  CircleAlert,
  LoaderCircle,
  Network,
} from 'lucide-vue-next'
import { api, errorText } from '../lib/api'
import { loginPasskey } from '../lib/passkeys'
import MeshSurface from '../components/MeshSurface.vue'
defineProps<{ initialized?: boolean; statusError: string; checking: boolean }>()
const emit = defineEmits<{ loggedIn: [boolean]; retry: [] }>()
const recovery = ref(false),
  username = ref('admin'),
  token = ref(''),
  shown = ref(false),
  busy = ref(false),
  error = ref('')
async function login() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    if (recovery.value)
      await api('auth/recovery/login', 'POST', {
        username: username.value.trim(),
        recovery_token: token.value,
      })
    else await loginPasskey(username.value.trim())
    token.value = ''
    emit('loggedIn', recovery.value)
  } catch (e) {
    error.value = errorText(e)
  } finally {
    busy.value = false
  }
}
function method(value: boolean) {
  recovery.value = value
  error.value = ''
  token.value = ''
  shown.value = false
}
</script>
<template>
  <main class="login-layout">
    <section class="login-art">
      <div class="art-top">
        <span class="art-icon"><Network :size="21" /></span><span>网络管理平台</span>
      </div>
      <h1>SingPlane<span>网络控制台</span></h1>
      <p>统一管理节点、订阅线路与网络流量。</p>
      <MeshSurface />
      <div class="art-footer"><span class="art-dot" />SingPlane Network Console</div>
    </section>
    <section class="login-form">
      <div class="login-key"><Fingerprint :size="29" /></div>
      <h2>管理员登录</h2>
      <p class="muted">验证身份以进入网络控制台。</p>
      <div class="segments">
        <button type="button" :disabled="busy" :aria-pressed="!recovery" @click="method(false)">
          <Fingerprint :size="16" />通行密钥</button
        ><button type="button" :disabled="busy" :aria-pressed="recovery" @click="method(true)">
          <KeyRound :size="16" />恢复令牌
        </button>
      </div>
      <form @submit.prevent="login">
        <label>管理员账户<input v-model="username" autocomplete="username" required /></label>
        <label v-if="recovery"
          >恢复令牌
          <div class="with-action">
            <input
              v-model="token"
              :type="shown ? 'text' : 'password'"
              autocomplete="off"
              required
            /><button
              type="button"
              class="icon"
              :aria-label="shown ? '隐藏令牌' : '显示令牌'"
              @click="shown = !shown"
            >
              <component :is="shown ? EyeOff : Eye" :size="16" />
            </button></div
        ></label>
        <div v-if="error || statusError" class="inline-alert" role="alert">
          <CircleAlert :size="16" /><span>{{ error || statusError }}</span
          ><button
            v-if="statusError"
            type="button"
            class="link"
            :disabled="checking"
            @click="emit('retry')"
          >
            重试
          </button>
        </div>
        <button class="btn primary login-submit" :disabled="busy || checking">
          <LoaderCircle v-if="busy || checking" class="spin" :size="17" />{{
            checking
              ? '正在检查会话'
              : busy
                ? '验证中…'
                : recovery
                  ? '使用恢复令牌登录'
                  : '使用通行密钥登录'
          }}<ArrowRight :size="16" />
        </button>
      </form>
      <div class="login-help">
        <ShieldCheck :size="18" />
        <p>
          {{
            initialized === false
              ? '首次设置时，请使用服务初始化时生成的恢复令牌登录，然后在系统设置中绑定通行密钥。'
              : '首次登录或设备不可用时，可使用恢复令牌登录，再前往系统设置绑定通行密钥。'
          }}
        </p>
      </div>
    </section>
  </main>
</template>
