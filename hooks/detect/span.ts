/**
 * How far one match of a regex can reach, read from its source.
 *
 * `len` is the most characters a match consumes. `back` and `fwd` are the most
 * characters any lookbehind, lookahead, `\b` or line anchor reads before the
 * match start and after the match end. The scan uses them to run a keyword rule
 * on a slice of the text around each keyword instead of on the whole text: a
 * match must contain a keyword, so it starts at most `len` before one, and a
 * slice that keeps `back` and `fwd` characters of context around that range
 * answers every lookaround exactly as the whole text would.
 *
 * null when the answer is not a finite number or the source uses something this
 * reader does not model (unicode flags, `^` and `$` without `m`, `\p{}`): the
 * rule then runs on the whole text, as before.
 */
export type Reach = { len: number; back: number; fwd: number }

type Meas = Reach

class Unsupported extends Error {}

const ZERO: Meas = { len: 0, back: 0, fwd: 0 }
const ONE: Meas = { len: 1, back: 0, fwd: 0 }

const seq = (parts: Meas[]): Meas => ({
  len: parts.reduce((a, p) => a + p.len, 0),
  back: Math.max(0, ...parts.map((p) => p.back)),
  fwd: Math.max(0, ...parts.map((p) => p.fwd)),
})

const alt = (parts: Meas[]): Meas => ({
  len: Math.max(...parts.map((p) => p.len)),
  back: Math.max(...parts.map((p) => p.back)),
  fwd: Math.max(...parts.map((p) => p.fwd)),
})

export function reachOf(source: string, flags: string): Reach | null {
  if (flags.includes('u') || flags.includes('v')) return null
  const multiline = flags.includes('m')
  const groups: Meas[] = []
  const names = new Map<string, Meas>()
  let i = 0

  const quantifier = (): [number, number] | null => {
    const c = source[i]
    let q: [number, number] | null = null
    if (c === '*' || c === '+' || c === '?') {
      q = c === '*' ? [0, Infinity] : c === '+' ? [1, Infinity] : [0, 1]
      i++
    } else if (c === '{') {
      const m = /^\{(\d+)(?:(,)(\d*))?\}/.exec(source.slice(i))
      if (m) {
        q = [Number(m[1]), m[2] ? (m[3] ? Number(m[3]) : Infinity) : Number(m[1])]
        i += m[0].length
      }
    }
    if (q && source[i] === '?') i++
    return q
  }

  const escape = (): Meas => {
    const c = source[i++]!
    if (c === 'b' || c === 'B') return { len: 0, back: 1, fwd: 1 }
    if (c >= '1' && c <= '9') {
      let digits = c
      while (/\d/.test(source[i] ?? '')) digits += source[i++]
      const g = groups[Number(digits) - 1]
      if (!g) throw new Unsupported('forward backreference')
      return { len: g.len, back: 0, fwd: 0 }
    }
    if (c === 'k') {
      const m = /^<([^>]+)>/.exec(source.slice(i))
      const g = m && names.get(m[1]!)
      if (!g) throw new Unsupported('named backreference')
      i += m![0].length
      return { len: g.len, back: 0, fwd: 0 }
    }
    if (c === 'p' || c === 'P') throw new Unsupported('property escape')
    if (c === 'x') i += 2
    else if (c === 'u') {
      if (source[i] === '{') throw new Unsupported('code point escape')
      i += 4
    } else if (c === 'c') i += 1
    return ONE
  }

  const charClass = (): Meas => {
    i++
    while (i < source.length && source[i] !== ']') i += source[i] === '\\' ? 2 : 1
    if (i >= source.length) throw new Unsupported('open class')
    i++
    return ONE
  }

  const group = (): Meas => {
    i++
    let kind: 'cap' | 'plain' | 'ahead' | 'behind' = 'cap'
    let name = ''
    if (source[i] === '?') {
      const rest = source.slice(i + 1)
      const named = /^<([A-Za-z_$][\w$]*)>/.exec(rest)
      const modifiers = /^[ims]*(?:-[ims]*)?:/.exec(rest)
      if (rest.startsWith(':')) {
        kind = 'plain'
        i += 2
      } else if (rest.startsWith('=') || rest.startsWith('!')) {
        kind = 'ahead'
        i += 2
      } else if (rest.startsWith('<=') || rest.startsWith('<!')) {
        kind = 'behind'
        i += 3
      } else if (named) {
        name = named[1]!
        i += 1 + named[0].length
      } else if (modifiers) {
        kind = 'plain'
        i += 1 + modifiers[0].length
      } else throw new Unsupported('group syntax')
    }
    const slot = kind === 'cap' ? groups.length : -1
    if (slot >= 0) groups.push(ZERO)
    const inner = disjunction()
    if (source[i] !== ')') throw new Unsupported('unbalanced group')
    i++
    if (slot >= 0) {
      groups[slot] = inner
      if (name) names.set(name, inner)
    }
    if (kind === 'ahead') return { len: 0, back: inner.back, fwd: inner.len + inner.fwd }
    if (kind === 'behind') return { len: 0, back: inner.len + inner.back, fwd: inner.fwd }
    return inner
  }

  const atom = (): Meas => {
    const c = source[i]!
    if (c === '(') return group()
    if (c === '[') return charClass()
    if (c === '\\') return (i++, escape())
    if (c === '^' || c === '$') {
      if (!multiline) throw new Unsupported('anchor without m')
      i++
      return { len: 0, back: 1, fwd: 1 }
    }
    i++
    return ONE
  }

  const sequence = (): Meas => {
    const parts: Meas[] = []
    while (i < source.length && source[i] !== '|' && source[i] !== ')') {
      const a = atom()
      const q = quantifier()
      parts.push(q ? { len: a.len === 0 ? 0 : a.len * q[1], back: a.back, fwd: a.fwd } : a)
    }
    return seq(parts)
  }

  const disjunction = (): Meas => {
    const parts = [sequence()]
    while (source[i] === '|') {
      i++
      parts.push(sequence())
    }
    return alt(parts)
  }

  try {
    const total = disjunction()
    if (i !== source.length) return null
    return Number.isFinite(total.len + total.back + total.fwd) ? total : null
  } catch (e) {
    if (e instanceof Unsupported) return null
    throw e
  }
}
