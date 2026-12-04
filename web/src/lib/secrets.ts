import { onBeforeUnmount, onMounted } from 'vue'

// Invalidate pending clipboard/reveal requests along with anything already displayed.
export function useSecretLifetime(clear: () => void) {
  let generation = 0
  function invalidate() {
    generation++
    clear()
  }
  function onVisibility() {
    if (document.hidden) invalidate()
  }
  function onRestore(event: PageTransitionEvent) {
    if (event.persisted) invalidate()
  }
  onMounted(() => {
    document.addEventListener('visibilitychange', onVisibility)
    window.addEventListener('pagehide', invalidate)
    window.addEventListener('pageshow', onRestore)
    window.addEventListener('singplane-clear-secrets', invalidate)
    window.addEventListener('singplane-session-ended', invalidate)
  })
  onBeforeUnmount(() => {
    invalidate()
    document.removeEventListener('visibilitychange', onVisibility)
    window.removeEventListener('pagehide', invalidate)
    window.removeEventListener('pageshow', onRestore)
    window.removeEventListener('singplane-clear-secrets', invalidate)
    window.removeEventListener('singplane-session-ended', invalidate)
  })
  function guard() {
    const started = generation
    return () => started === generation && !document.hidden
  }
  return { invalidate, guard }
}
