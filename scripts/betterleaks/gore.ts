// A Go (RE2) regular expression, parsed, rewritten and printed as JavaScript.
//
// A parser rather than text substitution (plan R4): `(?i)` in the middle of a
// pattern scopes to the end of its group in Go and means something else to a
// text replace; `\z` is the literal letter z in JS; `.` excludes `\r` in JS and
// not in Go. Each of those is decided on a tree, and every construct this file
// does not translate throws instead of passing through.

export type Flags = { i: boolean; m: boolean; s: boolean }

type ClsItem = { lo: number; hi: number } | { esc: 'd' | 'D' | 'w' | 'W' | 's' | 'S' }

export type Node =
  | { t: 'lit'; c: number; f: Flags }
  | { t: 'cls'; neg: boolean; items: ClsItem[]; f: Flags }
  | { t: 'esc'; c: 'd' | 'D' | 'w' | 'W' | 's' | 'S'; f: Flags }
  | { t: 'any'; f: Flags }
  | { t: 'assert'; k: 'bol' | 'eol' | 'wb' | 'nwb' | 'bot' | 'eot'; f: Flags }
  | { t: 'group'; kind: 'cap' | 'non'; idx: number; name?: string; alts: Node[][]; f: Flags }
  /** A lookaround. RE2 has none, so only generators that build JS-flavoured text may parse one. */
  | { t: 'look'; behind: boolean; neg: boolean; alts: Node[][]; f: Flags }
  | { t: 'rep'; min: number; max: number; lazy: boolean; body: Node; f: Flags }
  /** Text already in JS syntax, produced by a rewrite (a lookaround). */
  | { t: 'raw'; s: string; f: Flags }

const NONE: Flags = { i: false, m: false, s: false }

const POSIX: Record<string, string> = {
  alnum: '0-9A-Za-z',
  alpha: 'A-Za-z',
  ascii: '\\x00-\\x7f',
  blank: ' \\t',
  cntrl: '\\x00-\\x1f\\x7f',
  digit: '0-9',
  graph: '!-~',
  lower: 'a-z',
  print: ' -~',
  punct: '!-/:-@\\[-`{-~',
  space: '\\t\\n\\v\\f\\r ',
  upper: 'A-Z',
  word: '0-9A-Za-z_',
  xdigit: '0-9A-Fa-f',
}

const SIMPLE_ESCAPES: Record<string, number> = { n: 10, r: 13, t: 9, f: 12, v: 11, a: 7 }

class Parser {
  i = 0
  caps = 0
  constructor(
    readonly src: string,
    readonly extended = false,
  ) {}

  fail(msg: string): never {
    throw new Error(`unsupported regex construct: ${msg} at ${this.i} in ${JSON.stringify(this.src.slice(0, 120))}`)
  }

  parse(): Node[][] {
    const alts = this.alternation(NONE, false)
    if (this.i < this.src.length) this.fail('unbalanced )')
    return alts
  }

  /** Alternatives up to `)` or the end. Flags set by `(?i)` last to the end of this group. */
  alternation(start: Flags, inGroup: boolean): Node[][] {
    let f = { ...start }
    const alts: Node[][] = [[]]
    while (this.i < this.src.length) {
      const c = this.src[this.i]!
      if (c === ')') {
        if (!inGroup) this.fail('unbalanced )')
        break
      }
      if (c === '|') {
        this.i++
        alts.push([])
        continue
      }
      const seq = alts[alts.length - 1]!
      const flagSet = this.src.slice(this.i).match(/^\(\?([imsU]*)(?:-([imsU]*))?\)/)
      if (flagSet) {
        f = this.applyFlags(f, flagSet[1]!, flagSet[2] ?? '')
        this.i += flagSet[0].length
        continue
      }
      let atom = this.atom(f)
      atom = this.quantified(atom, f)
      seq.push(atom)
    }
    return alts
  }

  applyFlags(f: Flags, on: string, off: string): Flags {
    if (on.includes('U') || off.includes('U')) this.fail('(?U) ungreedy flag')
    const g = { ...f }
    for (const ch of on) g[ch as 'i' | 'm' | 's'] = true
    for (const ch of off) g[ch as 'i' | 'm' | 's'] = false
    return g
  }

  quantified(atom: Node, f: Flags): Node {
    for (;;) {
      const c = this.src[this.i]
      let min: number
      let max: number
      if (c === '*') [min, max] = [0, Infinity]
      else if (c === '+') [min, max] = [1, Infinity]
      else if (c === '?') [min, max] = [0, 1]
      else if (c === '{') {
        const m = this.src.slice(this.i).match(/^\{(\d+)(?:(,)(\d*))?\}/)
        if (!m) return atom
        min = Number(m[1])
        max = m[2] ? (m[3] === '' ? Infinity : Number(m[3])) : min
        if (max < min) this.fail('repeat max below min')
        this.i += m[0].length - 1
      } else return atom
      this.i++
      let lazy = false
      if (this.src[this.i] === '?') {
        lazy = true
        this.i++
      }
      if (atom.t === 'assert') this.fail('quantified assertion')
      atom = { t: 'rep', min, max, lazy, body: atom, f }
    }
  }

  atom(f: Flags): Node {
    const c = this.src[this.i]!
    if (c === '(') return this.group(f)
    if (c === '[') return this.cls(f)
    if (c === '.') {
      this.i++
      return { t: 'any', f }
    }
    if (c === '^') {
      this.i++
      return { t: 'assert', k: f.m ? 'bol' : 'bot', f }
    }
    if (c === '$') {
      this.i++
      return { t: 'assert', k: f.m ? 'eol' : 'eot', f }
    }
    if (c === '\\') return this.escape(f)
    if (c === '*' || c === '+' || c === '?') this.fail(`dangling quantifier ${c}`)
    this.i++
    return { t: 'lit', c: c.codePointAt(0)!, f }
  }

  group(f: Flags): Node {
    const rest = this.src.slice(this.i)
    let kind: 'cap' | 'non' = 'cap'
    let inner = f
    let skip = 1
    const look = rest.match(/^\(\?(<?)([=!])/)
    if (look) {
      if (!this.extended) this.fail('lookaround (RE2 has none)')
      this.i += look[0].length
      const alts = this.alternation(f, true)
      if (this.src[this.i] !== ')') this.fail('missing )')
      this.i++
      return { t: 'look', behind: look[1] === '<', neg: look[2] === '!', alts, f }
    }
    const named = rest.match(/^\(\?P?<([A-Za-z_]\w*)>/)
    const scoped = rest.match(/^\(\?([imsU]*)(?:-([imsU]*))?:/)
    if (named) {
      skip = named[0].length
    } else if (rest.startsWith('(?')) {
      if (!scoped) this.fail(`group syntax ${rest.slice(0, 4)}`)
      kind = 'non'
      skip = scoped[0].length
      inner = this.applyFlags(f, scoped[1]!, scoped[2] ?? '')
    }
    const idx = kind === 'cap' ? ++this.caps : 0
    this.i += skip
    const alts = this.alternation(inner, true)
    if (this.src[this.i] !== ')') this.fail('missing )')
    this.i++
    return { t: 'group', kind, idx, name: named?.[1], alts, f }
  }

  cls(f: Flags): Extract<Node, { t: 'cls' }> {
    this.i++
    let neg = false
    if (this.src[this.i] === '^') {
      neg = true
      this.i++
    }
    const items: ClsItem[] = []
    let first = true
    while (this.i < this.src.length && (this.src[this.i] !== ']' || first)) {
      first = false
      const posix = this.src.slice(this.i).match(/^\[:(\^?)([a-z]+):\]/)
      if (posix) {
        if (posix[1]) this.fail('negated POSIX class')
        const body = POSIX[posix[2]!]
        if (!body) this.fail(`POSIX class ${posix[2]}`)
        this.i += posix[0].length
        items.push(...new Parser(`[${body}]`).cls(f).items)
        continue
      }
      const lo = this.classChar()
      if (typeof lo !== 'number') {
        items.push(lo)
        continue
      }
      if (this.src[this.i] === '-' && this.src[this.i + 1] !== ']' && this.i + 1 < this.src.length) {
        this.i++
        const hi = this.classChar()
        if (typeof hi !== 'number') this.fail('class escape as range end')
        if (hi < lo) this.fail('inverted range')
        items.push({ lo, hi })
      } else items.push({ lo, hi: lo })
    }
    if (this.src[this.i] !== ']') this.fail('missing ]')
    this.i++
    return { t: 'cls', neg, items, f }
  }

  classChar(): number | { esc: 'd' | 'D' | 'w' | 'W' | 's' | 'S' } {
    const c = this.src[this.i]!
    if (c !== '\\') {
      this.i++
      return c.codePointAt(0)!
    }
    const e = this.src[this.i + 1]!
    if ('dDwWsS'.includes(e)) {
      this.i += 2
      return { esc: e as 'd' }
    }
    const lit = this.escapedChar()
    return lit
  }

  /** `\n`, `\x60`, `\.`: one literal character. Class escapes are the caller's. */
  escapedChar(): number {
    const e = this.src[this.i + 1]
    if (e === undefined) this.fail('trailing backslash')
    if (e in SIMPLE_ESCAPES) {
      this.i += 2
      return SIMPLE_ESCAPES[e]!
    }
    if (e === 'x') {
      const m = this.src.slice(this.i).match(/^\\x(?:([0-9a-fA-F]{2})|\{([0-9a-fA-F]+)\})/)
      if (!m) this.fail('\\x escape')
      this.i += m[0].length
      return parseInt(m[1] ?? m[2]!, 16)
    }
    if (/[A-Za-z0-9]/.test(e)) this.fail(`escape \\${e}`)
    this.i += 2
    return e.codePointAt(0)!
  }

  escape(f: Flags): Node {
    const e = this.src[this.i + 1]
    if (e === undefined) this.fail('trailing backslash')
    if ('dDwWsS'.includes(e)) {
      this.i += 2
      return { t: 'esc', c: e as 'd', f }
    }
    if (e === 'b' || e === 'B') {
      this.i += 2
      return { t: 'assert', k: e === 'b' ? 'wb' : 'nwb', f }
    }
    if (e === 'A') {
      this.i += 2
      return { t: 'assert', k: 'bot', f }
    }
    if (e === 'z') {
      this.i += 2
      return { t: 'assert', k: 'eot', f }
    }
    return { t: 'lit', c: this.escapedChar(), f }
  }
}

export function parseGo(src: string, extended = false): Node[][] {
  return new Parser(src, extended).parse()
}

// ── printing ────────────────────────────────────────────────────────────────

const hex = (n: number) => (n < 256 ? `\\x${n.toString(16).padStart(2, '0')}` : `\\u${n.toString(16).padStart(4, '0')}`)

function litText(c: number, inClass: boolean): string {
  if (c > 0xffff) throw new Error('unsupported regex construct: character above U+FFFF')
  if (c === 0x60) return '\\x60'
  if (c === 10) return '\\n'
  if (c === 13) return '\\r'
  if (c === 9) return '\\t'
  const ch = String.fromCharCode(c)
  const special = inClass ? /[\\\][^-]/ : /[\\^$.|?*+()[\]{}/]/
  if (special.test(ch)) return `\\${ch}`
  if (c < 0x20 || c >= 0x7f) return hex(c)
  return ch
}

function classBody(items: ClsItem[]): string {
  return items
    .map((it) => {
      if ('esc' in it) return `\\${it.esc}`
      if (it.lo === it.hi) return litText(it.lo, true)
      return `${litText(it.lo, true)}-${litText(it.hi, true)}`
    })
    .join('')
}

const hasLetters = (n: Node): boolean => {
  if (n.t === 'lit') return /[A-Za-z]/.test(String.fromCharCode(n.c))
  if (n.t === 'cls') {
    const letters = (lo: number, hi: number) => (lo <= 0x7a && hi >= 0x61) || (lo <= 0x5a && hi >= 0x41)
    return n.neg || n.items.some((it) => !('esc' in it) && letters(it.lo, it.hi))
  }
  return false
}

/** The case rule every case-bearing node under `alts` shares; null when none carries a letter, undefined when they disagree. */
function uniformCase(alts: Node[][]): boolean | null | undefined {
  let seen: boolean | null = null
  let mixed = false
  const visit = (n: Node) => {
    if (n.t === 'rep') return visit(n.body)
    if (n.t === 'group' || n.t === 'look') return n.alts.forEach((s) => s.forEach(visit))
    if (!hasLetters(n)) return
    if (seen === null) seen = n.f.i
    else if (seen !== n.f.i) mixed = true
  }
  alts.forEach((s) => s.forEach(visit))
  return mixed ? undefined : seen
}

/** Which nodes care about the `i` flag: a letter or a class. Everything else joins any run. */
const needsCase = (n: Node): boolean | null => (n.t === 'rep' ? needsCase(n.body) : hasLetters(n) ? n.f.i : null)

export function printAlts(alts: Node[][], ambient: boolean): string {
  return alts.map((seq) => printSeq(seq, ambient)).join('|')
}

/**
 * One sequence, with `(?i:…)` / `(?-i:…)` wrapped around each maximal run of
 * nodes whose case rule differs from the surrounding one. Nodes that cannot
 * care (digits, assertions) join an open run instead of splitting it.
 */
function printSeq(seq: Node[], ambient: boolean): string {
  let out = ''
  let run: { i: boolean; text: string } | undefined
  const flush = () => {
    if (run) out += `(?${run.i ? '' : '-'}i:${run.text})`
    run = undefined
  }
  for (const n of seq) {
    const want = needsCase(n)
    const text = printNode(n, want === null && run ? run.i : ambient)
    if (want === null) {
      if (run) run.text += text
      else out += text
    } else if (want === ambient) {
      flush()
      out += text
    } else if (run && run.i === want) run.text += text
    else {
      flush()
      run = { i: want, text }
    }
  }
  flush()
  return out
}

function printNode(n: Node, ambient: boolean): string {
  switch (n.t) {
    case 'lit':
      return litText(n.c, false)
    case 'esc':
      return `\\${n.c}`
    case 'any':
      return n.f.s ? '[\\s\\S]' : '[^\\n]'
    case 'cls':
      return `[${n.neg ? '^' : ''}${classBody(n.items)}]`
    case 'assert':
      return {
        bol: '(?m:^)',
        eol: '(?m:$)',
        wb: '\\b',
        nwb: '\\B',
        bot: '^',
        eot: '$',
      }[n.k]
    case 'group': {
      // A group whose letters all share one case rule says so once, on the group.
      const u = uniformCase(n.alts)
      const scoped = u !== null && u !== undefined && u !== ambient
      const inner = printAlts(n.alts, scoped ? u : ambient)
      if (n.kind === 'non') return scoped ? `(?${u ? '' : '-'}i:${inner})` : `(?:${inner})`
      return scoped ? `((?${u ? '' : '-'}i:${inner}))` : `(${inner})`
    }
    case 'rep': {
      const inner = printNode(n.body, ambient)
      const wrapped = n.body.t === 'raw' && !n.body.s.startsWith('[') ? `(?:${inner})` : inner
      const q =
        n.min === 0 && n.max === Infinity ? '*' : n.min === 1 && n.max === Infinity ? '+' : n.min === 0 && n.max === 1 ? '?' : n.max === Infinity ? `{${n.min},}` : n.min === n.max ? `{${n.min}}` : `{${n.min},${n.max}}`
      return wrapped + q + (n.lazy ? '?' : '')
    }
    case 'look':
      return `(?${n.behind ? '<' : ''}${n.neg ? '!' : '='}${printAlts(n.alts, ambient)})`
    case 'raw':
      return n.s
  }
}

// ── analysis ────────────────────────────────────────────────────────────────

export const minLen = (n: Node): number => {
  switch (n.t) {
    case 'lit':
    case 'cls':
    case 'esc':
    case 'any':
      return 1
    case 'assert':
    case 'look':
    case 'raw':
      return 0
    case 'rep':
      return n.min * minLen(n.body)
    case 'group':
      return Math.min(...n.alts.map((s) => s.reduce((a, x) => a + minLen(x), 0)))
  }
}

export function groups(alts: Node[][], out: Extract<Node, { t: 'group' }>[] = []): Extract<Node, { t: 'group' }>[] {
  const visit = (n: Node) => {
    if (n.t === 'group') {
      out.push(n)
      for (const s of n.alts) s.forEach(visit)
    } else if (n.t === 'rep') visit(n.body)
  }
  for (const s of alts) s.forEach(visit)
  return out
}

/** Whether two nodes can never both take part in one match: they sit in different alternatives of a shared group. */
export function exclusive(root: Node[][], a: Node, b: Node): boolean {
  const path = (target: Node): { g: Node[][]; k: number }[] | undefined => {
    const walk = (alts: Node[][], acc: { g: Node[][]; k: number }[]): { g: Node[][]; k: number }[] | undefined => {
      for (let k = 0; k < alts.length; k++) {
        for (const n of alts[k]!) {
          const here = [...acc, { g: alts, k }]
          if (n === target) return here
          const kids = n.t === 'group' ? n.alts : n.t === 'rep' && n.body.t === 'group' ? n.body.alts : undefined
          if (n.t === 'rep' && n.body === target) return here
          const found = kids && walk(kids, here)
          if (found) return found
        }
      }
      return undefined
    }
    return walk(root, [])
  }
  const pa = path(a)
  const pb = path(b)
  if (!pa || !pb) return false
  for (let d = 0; d < Math.min(pa.length, pb.length); d++) {
    if (pa[d]!.g !== pb[d]!.g) return false
    if (pa[d]!.k !== pb[d]!.k) return true
  }
  return false
}

/** Longest run of characters every match must contain, lowercased. Two-case classes (`[Mm]`) count as the letter. */
export function requiredLiteral(alts: Node[][]): string {
  // Only a single alternative has a mandatory literal; an alternation of literals is the caller's job.
  if (alts.length !== 1) return ''
  let best = ''
  let cur = ''
  for (const n of alts[0]!) {
    let ch = ''
    if (n.t === 'lit') ch = String.fromCharCode(n.c).toLowerCase()
    else if (n.t === 'cls' && !n.neg && n.items.length === 2 && n.items.every((x) => 'lo' in x && x.lo === x.hi)) {
      const [x, y] = n.items.map((it) => String.fromCharCode((it as { lo: number }).lo))
      if (x!.toLowerCase() === y!.toLowerCase()) ch = x!.toLowerCase()
    }
    if (ch) cur += ch
    else {
      if (cur.length > best.length) best = cur
      cur = ''
      if (n.t === 'group' && n.alts.length === 1) {
        const inner = requiredLiteral(n.alts)
        if (inner.length > best.length) best = inner
      }
    }
  }
  return cur.length > best.length ? cur : best
}
