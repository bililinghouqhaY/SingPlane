import {
  startAuthentication,
  startRegistration,
  browserSupportsWebAuthn,
} from '@simplewebauthn/browser'
import type {
  PublicKeyCredentialRequestOptionsJSON,
  PublicKeyCredentialCreationOptionsJSON,
} from '@simplewebauthn/browser'
import { api } from './api'
function ensureSupport() {
  if (!window.isSecureContext || !browserSupportsWebAuthn())
    throw new Error('通行密钥需要支持 WebAuthn 的浏览器，以及 HTTPS 或 localhost 环境')
}
type Begin<T> = T | { publicKey: T }
function unwrap<T extends object>(data: Begin<T>): T {
  return 'publicKey' in data ? data.publicKey : data
}
type AuthScope = 'auth' | 'user-auth'
export async function loginPasskey(username: string, scope: AuthScope = 'auth') {
  ensureSupport()
  const options = await api<Begin<PublicKeyCredentialRequestOptionsJSON>>(
    scope + '/passkey/login/begin',
    'POST',
    { username },
  )
  const credential = await startAuthentication({ optionsJSON: unwrap(options) })
  await api(scope + '/passkey/login/finish', 'POST', credential)
}
export async function registerPasskey(name: string, scope: AuthScope = 'auth') {
  ensureSupport()
  const options = await api<Begin<PublicKeyCredentialCreationOptionsJSON>>(
    scope + '/passkey/register/begin',
    'POST',
  )
  const credential = await startRegistration({ optionsJSON: unwrap(options) })
  await api(scope + '/passkey/register/finish?name=' + encodeURIComponent(name), 'POST', credential)
}
