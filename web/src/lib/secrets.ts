import { onBeforeUnmount, onMounted } from 'vue'

// Invalidate pending clipboard/reveal requests along with anything already displayed.
export function useSecretLifetime(clear: () => void) {
  let generation = 0
  function invalidate() {
    generation++
    clear()
  }
  function onVisibility() {
    if (typeof document !== 'undefined' && document.hidden) invalidate()
  }
  function onRestore(event: PageTransitionEvent) {
    if (event.persisted) invalidate()
  }
  onMounted(() => {
    if (typeof document !== 'undefined' && typeof document.addEventListener === 'function')
      document.addEventListener('visibilitychange', onVisibility)
    if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
      window.addEventListener('pagehide', invalidate)
      window.addEventListener('pageshow', onRestore)
      window.addEventListener('singplane-clear-secrets', invalidate)
      window.addEventListener('singplane-session-ended', invalidate)
    }
  })
  onBeforeUnmount(() => {
    invalidate()
    if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function')
      document.removeEventListener('visibilitychange', onVisibility)
    if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
      window.removeEventListener('pagehide', invalidate)
      window.removeEventListener('pageshow', onRestore)
      window.removeEventListener('singplane-clear-secrets', invalidate)
      window.removeEventListener('singplane-session-ended', invalidate)
    }
  })
  function guard() {
    const started = generation
    return () => started === generation && !(typeof document !== 'undefined' && document.hidden)
  }
  return { invalidate, guard }
}
