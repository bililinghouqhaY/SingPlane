// QR Model 2, byte mode, error correction M. Each entry contains total codewords,
// block count, parity codewords per block, and alignment-pattern center coordinates.
const versions: [number, number, number, number[]][] = [
  [26, 1, 10, []], [44, 1, 16, [6, 18]], [70, 1, 26, [6, 22]],
  [100, 2, 18, [6, 26]], [134, 2, 24, [6, 30]], [172, 4, 16, [6, 34]],
  [196, 4, 18, [6, 22, 38]], [242, 4, 22, [6, 24, 42]], [292, 5, 22, [6, 26, 46]],
  [346, 5, 26, [6, 28, 50]], [404, 5, 30, [6, 30, 54]], [466, 8, 22, [6, 32, 58]],
  [532, 9, 22, [6, 34, 62]], [581, 9, 24, [6, 26, 46, 66]], [655, 10, 24, [6, 26, 48, 70]],
]

function pushBits(bits: number[], value: number, width: number) {
  for (let shift = width - 1; shift >= 0; shift--) bits.push((value >>> shift) & 1)
}

// Field multiplication modulo x^8 + x^4 + x^3 + x^2 + 1.
function multiply(a: number, b: number) {
  let product = 0
  while (b) {
    if (b & 1) product ^= a
    a = (a << 1) ^ (a & 0x80 ? 0x11d : 0)
    b >>>= 1
  }
  return product
}

function interleave(data: number[], blocks: number, parityLength: number) {
  let divisor = [1]
  let root = 1
  for (let i = 0; i < parityLength; i++) {
    const next = [...divisor, 0]
    divisor.forEach((coefficient, j) => { next[j + 1] ^= multiply(coefficient, root) })
    divisor = next
    root = multiply(root, 2)
  }
  const messages: number[][] = [], parities: number[][] = []
  let offset = 0
  const shortLength = Math.floor(data.length / blocks)
  for (let b = 0; b < blocks; b++) {
    const length = shortLength + Number(b >= blocks - data.length % blocks)
    const message = data.slice(offset, offset + length)
    offset += length
    const remainder = [...message, ...Array<number>(parityLength).fill(0)]
    for (let i = 0; i < length; i++) {
      const factor = remainder[i]
      for (let j = 0; j < divisor.length; j++) remainder[i + j] ^= multiply(divisor[j], factor)
    }
    messages.push(message)
    parities.push(remainder.slice(length))
  }
  const bits: number[] = []
  for (let i = 0; i <= shortLength; i++)
    for (const message of messages) if (i < message.length) pushBits(bits, message[i], 8)
  for (let i = 0; i < parityLength; i++)
    for (const parity of parities) pushBits(bits, parity[i], 8)
  return bits
}

function encode(text: string) {
  const bytes = new TextEncoder().encode(text)
  const utf8 = bytes.some(byte => byte >= 128)
  const bits: number[] = []
  if (utf8) {
    pushBits(bits, 7, 4) // ECI designator, assignment 26 (UTF-8).
    pushBits(bits, 26, 8)
  }
  pushBits(bits, 4, 4)
  const index = versions.findIndex(([total, blocks, parity], i) =>
    bits.length + (i < 9 ? 8 : 16) + 8 * bytes.length <= (total - blocks * parity) * 8)
  if (index < 0) throw new RangeError('链接过长，无法生成二维码，请复制链接')
  const [total, blocks, parity] = versions[index]
  const capacity = total - blocks * parity
  pushBits(bits, bytes.length, index < 9 ? 8 : 16)
  for (const byte of bytes) pushBits(bits, byte, 8)
  pushBits(bits, 0, Math.min(4, capacity * 8 - bits.length))
  while (bits.length % 8) bits.push(0)
  const data: number[] = []
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0
    for (let j = i; j < i + 8; j++) byte = byte * 2 + bits[j]
    data.push(byte)
  }
  for (let pad = 0xec; data.length < capacity; pad ^= 0xfd) data.push(pad)
  return { version: index + 1, bits: interleave(data, blocks, parity) }
}

function bch(value: number, degree: number, polynomial: number) {
  let remainder = value << degree
  for (let bit = 17; bit >= degree; bit--)
    if ((remainder >>> bit) & 1) remainder ^= polynomial << (bit - degree)
  return (value << degree) | remainder
}

function functionPatterns(version: number) {
  const size = version * 4 + 17
  const grid = Array.from({ length: size }, () => Array<number>(size).fill(-1))
  function finder(cx: number, cy: number) {
    for (let y = Math.max(0, cy - 4); y <= Math.min(size - 1, cy + 4); y++)
      for (let x = Math.max(0, cx - 4); x <= Math.min(size - 1, cx + 4); x++) {
        const radius = Math.max(Math.abs(x - cx), Math.abs(y - cy))
        grid[y][x] = Number(radius !== 2 && radius !== 4)
      }
  }
  finder(3, 3)
  finder(size - 4, 3)
  finder(3, size - 4)
  const centers = versions[version - 1][3]
  for (const y of centers) for (const x of centers) {
    if (grid[y][x] !== -1) continue
    for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++)
      grid[y + dy][x + dx] = Number(Math.max(Math.abs(dx), Math.abs(dy)) !== 1)
  }
  for (let i = 8; i < size - 8; i++) {
    if (grid[6][i] === -1) grid[6][i] = 1 - i % 2
    if (grid[i][6] === -1) grid[i][6] = 1 - i % 2
  }
  if (version >= 7) {
    const info = bch(version, 12, 0x1f25)
    for (let i = 0; i < 18; i++) {
      const x = size - 11 + i % 3, y = Math.floor(i / 3)
      grid[y][x] = grid[x][y] = (info >>> i) & 1
    }
  }
  return grid
}

function formatBits(grid: number[][], mask: number) {
  const size = grid.length
  const info = bch(mask, 10, 0x537) ^ 0x5412 // M is 00 in the format field.
  for (let i = 0; i < 15; i++) {
    const bit = (info >>> i) & 1
    const y = i < 6 ? i : i < 8 ? i + 1 : size - 15 + i
    const x = i < 8 ? size - 1 - i : i === 8 ? 7 : 14 - i
    grid[y][8] = grid[8][x] = bit
  }
  grid[size - 8][8] = 1
}

const masks: ((x: number, y: number) => number)[] = [
  (x, y) => (x + y) % 2,
  (_, y) => y % 2,
  x => x % 3,
  (x, y) => (x + y) % 3,
  (x, y) => (Math.floor(y / 2) + Math.floor(x / 3)) % 2,
  (x, y) => x * y % 2 + x * y % 3,
  (x, y) => (x * y % 2 + x * y % 3) % 2,
  (x, y) => ((x + y) % 2 + x * y % 3) % 2,
]

function placeData(base: number[][], bits: number[], mask: number) {
  const grid = base.map(row => row.slice())
  formatBits(grid, mask)
  const size = grid.length
  let index = 0, upward = true
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right--
    for (let i = 0; i < size; i++) {
      const y = upward ? size - 1 - i : i
      for (let x = right; x >= right - 1; x--)
        if (grid[y][x] === -1) grid[y][x] = (bits[index++] ?? 0) ^ Number(masks[mask](x, y) === 0)
    }
    upward = !upward
  }
  return grid
}

function linePenalty(line: number[]) {
  let score = 0, run = 1
  for (let i = 1; i < line.length; i++) {
    run = line[i] === line[i - 1] ? run + 1 : 1
    if (run === 5) score += 3
    else if (run > 5) score++
  }
  const pattern = '0000' + line.join('') + '0000'
  for (let i = 0; i + 11 <= pattern.length; i++)
    if (pattern.startsWith('00001011101', i) || pattern.startsWith('10111010000', i)) score += 40
  return score
}

function penalty(grid: number[][]) {
  let score = 0, dark = 0
  for (let y = 0; y < grid.length; y++) {
    score += linePenalty(grid[y]) + linePenalty(grid.map(row => row[y]))
    for (let x = 0; x < grid.length; x++) {
      const value = grid[y][x]
      dark += value
      if (x && y && grid[y][x - 1] === value && grid[y - 1][x] === value && grid[y - 1][x - 1] === value)
        score += 3
    }
  }
  return score + Math.floor(Math.abs(20 * dark / grid.length ** 2 - 10)) * 10
}

export function makeQrCode(text: string) {
  const { version, bits } = encode(text)
  const base = functionPatterns(version)
  let matrix: number[][] = [], best = Infinity
  masks.forEach((_, mask) => {
    const candidate = placeData(base, bits, mask)
    const score = penalty(candidate)
    if (score < best) { best = score; matrix = candidate }
  })
  // Run-length path with integral module boundaries and a four-module quiet zone.
  const runs: string[] = []
  matrix.forEach((row, y) => {
    for (let x = 0; x < row.length;) {
      if (!row[x]) { x++; continue }
      const start = x
      while (row[x]) x++
      const width = x - start
      runs.push(`M${start + 4} ${y + 4}h${width}v1h-${width}z`)
    }
  })
  return { matrix, size: matrix.length + 8, path: runs.join('') }
}

export function checkQrCode() {
  const url = 'https://example.test/sub/member-123?format=singbox'
  const { matrix, path } = makeQrCode(url)
  if (path !== makeQrCode(url).path) throw new Error('Non-deterministic QR encoding')
  const last = matrix.length - 7
  for (const [left, top] of [[0, 0], [last, 0], [0, last]]) {
    for (let y = 0; y < 7; y++) for (let x = 0; x < 7; x++)
      if (matrix[top + y][left + x] !== Number(Math.max(Math.abs(x - 3), Math.abs(y - 3)) !== 2))
        throw new Error('Invalid QR finder pattern')
  }
}
