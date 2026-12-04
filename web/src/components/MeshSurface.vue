<script setup lang="ts">
// Project a regularly sampled surface to a tilted plane.
function project(x: number, y: number) {
  const height =
    98 * Math.exp(-((x + 0.31) ** 2 / 0.19 + (y - 0.1) ** 2 / 0.45)) +
    70 * Math.exp(-((x - 0.58) ** 2 / 0.28 + (y + 0.28) ** 2 / 0.31)) +
    11 * Math.sin(x * 4 - y * 2)
  return [330 + x * 260 + y * 168, 172 + y * 73 - x * 29 - height]
}
function line(axis: 'x' | 'y', fixed: number) {
  return Array.from({ length: 90 }, (_, i) => {
    const step = -1 + (i * 2) / 89
    return (
      (i ? 'L' : 'M') +
      (axis === 'x' ? project(step, fixed) : project(fixed, step))
        .map((n) => n.toFixed(1))
        .join(' ')
    )
  }).join('')
}
const lines = Array.from({ length: 47 }, (_, i) => -1 + i / 23)
</script>
<template>
  <svg
    class="mesh-surface"
    viewBox="0 0 660 280"
    preserveAspectRatio="xMidYMid slice"
    aria-hidden="true"
  >
    <defs>
      <linearGradient id="mesh-color" x1="0" y1="1" x2="1" y2="0" gradientUnits="objectBoundingBox">
        <stop stop-color="#5799fa" />
        <stop offset=".42" stop-color="#b5a9ff" />
        <stop offset=".73" stop-color="#ad84fc" />
        <stop offset="1" stop-color="#efb9fc" />
      </linearGradient>
    </defs>
    <g fill="none" stroke="url(#mesh-color)" stroke-width="1">
      <path v-for="y in lines" :key="'x' + y" :d="line('x', y)" opacity=".82" />
      <path v-for="x in lines" :key="'y' + x" :d="line('y', x)" opacity=".35" />
    </g>
  </svg>
</template>
