<script setup lang="ts">
import { ref } from 'vue'
import {
  ArrowRight,
  CircleAlert,
  Fingerprint,
  KeyRound,
  LoaderCircle,
  ShieldCheck,
} from 'lucide-vue-next'
import { api, errorText, notify } from '../lib/api'
import { loginPasskey, registerPasskey } from '../lib/passkeys'

const props = defineProps<{ enroll: boolean }>()
const emit = defineEmits<{ authenticated: [] }>()
const initial = ref(false)
const username = ref('')
const password = ref('')
const device = ref('')
const busy = ref(false)
const error = ref('')
function selectMethod(usePassword: boolean) {
  initial.value = usePassword
  password.value = ''
  error.value = ''
}
async function submit() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    if (props.enroll) {
      await registerPasskey(device.value.trim(), 'user-auth')
      notify('绑定成功！一次性初始密码已自动销毁，以后请直接使用 Passkey / FIDO2 登录')
    } else if (initial.value) {
      await api('user-auth/init-login', 'POST', {
        username: username.value.trim(),
        password: password.value,
      })
      password.value = ''
    } else {
      await loginPasskey(username.value.trim(), 'user-auth')
    }
    emit('authenticated')
  } catch (e) {
    error.value = errorText(e)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <main class="glass member-login">
    <div class="member-login-art" aria-hidden="true">
      <span class="credential-tile"
        ><component :is="enroll ? ShieldCheck : Fingerprint" :size="45" :stroke-width="1.3"
      /></span>
    </div>
    <div class="member-login-body">
      <h1>{{ enroll ? '强制安全升级 · 绑定 Passkey / FIDO2' : 'SingPlane 成员入口' }}</h1>
      <p class="muted">
        {{
          enroll
            ? '绑定安全密钥后，即可查看订阅和可用线路。'
            : '仅限管理员已开通账号的用户登录，不开放公开注册'
        }}
      </p>
      <div v-if="!enroll" class="segments" aria-label="登录方式">
        <button :aria-pressed="!initial" :disabled="busy" @click="selectMethod(false)">
          Passkey / FIDO2 登录
        </button>
        <button :aria-pressed="initial" :disabled="busy" @click="selectMethod(true)">
          首次使用初始密码登录
        </button>
      </div>
      <form class="member-form" @submit.prevent="submit">
        <label v-if="enroll"
          >设备名称<input
            v-model.trim="device"
            required
            maxlength="80"
            autocomplete="off"
            placeholder="例如 MacBook Touch ID、iPhone 或 YubiKey"
        /></label>
        <template v-else>
          <label
            >用户名<input
              v-model.trim="username"
              required
              autocomplete="username"
              autocapitalize="none"
              spellcheck="false"
          /></label>
          <label v-if="initial"
            >初始密码<input
              v-model="password"
              type="password"
              required
              autocomplete="current-password"
              placeholder="输入管理员提供的初始密码"
          /></label>
        </template>
        <p v-if="error" class="inline-alert" role="alert"><CircleAlert :size="16" />{{ error }}</p>
        <button
          class="btn primary"
          :disabled="busy || (enroll ? !device : !username || (initial && !password))"
        >
          <LoaderCircle v-if="busy" class="spin" :size="18" />
          <component v-else :is="initial ? KeyRound : Fingerprint" :size="18" />
          {{
            enroll
              ? '立即绑定 Passkey / FIDO2 安全密钥'
              : initial
                ? '使用初始密码登录'
                : '使用 Passkey / FIDO2 密钥登录'
          }}
          <ArrowRight :size="16" />
        </button>
      </form>
      <div v-if="initial" class="login-help">
        <ShieldCheck :size="17" />首次登录后必须绑定 Passkey 或 FIDO2 安全密钥，初始密码将立即失效
      </div>
    </div>
  </main>
</template>
