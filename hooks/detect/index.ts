import { entropyTokens, shannon } from './entropy'
import { isPlaceholder, trimCapture } from './suppress'
import { captureHead, captureSource, fixedHead, literalPrefix } from './prefix'
import type { Rule } from './rule'
import { reachOf, type Reach } from './span'
import { RULES } from './rules'

export { RULES } from './rules'

export type DetectConfig = {
  entropy: boolean
  entropyThreshold: number
  entropyMinLen: number
}

export const DEFAULT_DETECT: DetectConfig = {
  entropy: false,
  entropyThreshold: 4.0,
  entropyMinLen: 24,
}

export type Finding = {
  value: string
  rule: string
  severity: string
}

/**
 * Each rule paired with what the scan needs to know about it.
 *
 * Carried together rather than in a parallel array indexed by position: a
 * filter or reorder of `RULES` would silently desync two arrays, and this
 * cannot.
 *
 * `head` is what a fake copies verbatim: the whole fixed start of the value, up
 * to its first open-ended element (`gh[pousr]_`, not just `gh`). A capture-group
 * rule matches the context around its secret, so its head is read from the
 * capture's own subpattern, not from the rule's start; `prefix` stays the
 * literal start of the whole pattern. `gate` is what the scan tests, and it is
 * empty for a case-insensitive rule: `authorization:` and `Authorization:` are the
 * same rule but not the same string, so gating one on the other drops the match
 * and the credential reaches the model. Such a rule runs on every string, which
 * is correct and costs one regex.
 *
 * A rule runs only when BOTH gates pass: its case-sensitive literal `gate`
 * (when it has one) is present, and, when it declares `keywords`, at least one
 * keyword occurs in the lowercased text. Neither can change what a rule finds,
 * only whether it is tried, so a keyword must be text the pattern cannot match
 * without. `scanUngated` runs every rule without either gate to check that.
 */
type Entry = {
  rule: Rule
  prefix: string
  head: RegExp | null
  gate: string
  keywords: readonly string[]
  /** How far a match reaches, for a keyword rule whose source this reads; null scans the whole text. */
  reach: Reach | null
  whole?: RegExp | null
}

function compile(rule: Rule): Entry {
  const prefix = literalPrefix(rule.re.source)
  const insensitive = rule.re.flags.includes('i')
  const headSource = rule.group === 0 ? fixedHead(rule.re.source) : captureHead(rule.re.source, rule.group)
  const head = headSource === null ? null : new RegExp(`^(?:${headSource})`, insensitive ? 'i' : '')
  const keywords = (rule.keywords ?? []).map((k) => k.toLowerCase()).filter(Boolean)
  // A rule that opens with a capture group (`(eyJ…`, a JWT) has no literal prefix of its own, but the text inside the group still gates it.
  const gate = insensitive ? '' : prefix || literalPrefix(rule.re.source.replace(/^\((?!\?)/, ''))
  return { rule, prefix, head, gate, keywords, reach: keywords.length > 0 ? reachOf(rule.re.source, rule.re.flags) : null }
}

const ENTRIES = new WeakMap<Rule, Entry>()
const entryOf = (rule: Rule): Entry => ENTRIES.get(rule) ?? ENTRIES.set(rule, compile(rule)).get(rule)!

const GATED = RULES.map(entryOf)

/** The rule's pattern anchored to a whole value (its capture, for a capture-group rule); null when it cannot be. */
function wholeOf(entry: Entry): RegExp | null {
  if (entry.whole !== undefined) return entry.whole
  const { re, group } = entry.rule
  const source = group === 0 ? re.source : captureSource(re.source, group)
  try {
    entry.whole = source === null ? null : new RegExp(`^(?:${source})$`, re.flags.replace(/[gmy]/g, ''))
  } catch {
    entry.whole = null
  }
  return entry.whole
}

/** Past this a fake is not fitted to its rule: probing costs the square of the length. */
const MAX_FIT_LEN = 512

/**
 * A test that a candidate is still a whole value of every rule that accepts
 * `value` as one, or null when no rule does. `garble` uses it to keep a fake
 * inside the alphabet the real value's rule allows.
 */
export function fitsRulesOf(value: string): ((candidate: string) => boolean) | null {
  if (value.length > MAX_FIT_LEN) return null
  const wholes = GATED.filter((e) => e.gate === '' || value.includes(e.gate))
    .map(wholeOf)
    .filter((re): re is RegExp => re !== null && re.test(value))
  return wholes.length > 0 ? (candidate) => wholes.every((re) => re.test(candidate)) : null
}

/** The one lookahead pattern over `words`, and for each word the shorter words it starts with. */
function lookaheadOf(words: Iterable<string>) {
  const sorted = [...new Set(words)].sort((a, b) => b.length - a.length)
  const pattern = new RegExp(`(?=(${sorted.map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')}))`, 'g')
  const startsWith = new Map(sorted.map((w) => [w, sorted.filter((o) => w.startsWith(o))]))
  return { pattern, startsWith }
}

/**
 * A scan of one string for every word in `words` at once, so a string is
 * scanned once to learn which rules can possibly match instead of once per rule.
 *
 * `mask()` runs per string in a result tree, so a 1000-string tool result was
 * paying 127 full `String.includes` passes per string before a single regex
 * ran.
 *
 * A lookahead, longest word first, so it tests every position and no word
 * consumes text another needs. A plain alternation did: `https://` ate the
 * start of every Slack and Discord webhook URL and `xox` the start of
 * `xoxe-`, so those four rules never ran at all. Found by running
 * claude-code-redact's fixtures through `scan`. Each word found also marks the
 * shorter words it starts with, since those match at the same spot.
 */
function wordFinder(words: Iterable<string>): (text: string) => Set<string> {
  const { pattern, startsWith } = lookaheadOf(words)
  return (text) => {
    const present = new Set<string>()
    for (const m of text.matchAll(pattern)) {
      for (const w of startsWith.get(m[1]!)!) present.add(w)
    }
    return present
  }
}

/** Past this many hits of one keyword its rules scan the whole text: the slices would cover it anyway. */
const MAX_HITS = 2048

/**
 * `wordFinder` with the position of every hit, for the keyword rules. A word
 * with more than MAX_HITS hits maps to null.
 */
function hitFinder(words: Iterable<string>): (text: string) => Map<string, number[] | null> {
  const { pattern, startsWith } = lookaheadOf(words)
  return (text) => {
    const hits = new Map<string, number[] | null>()
    for (const m of text.matchAll(pattern)) {
      for (const w of startsWith.get(m[1]!)!) {
        const at = hits.get(w)
        if (at === null) continue
        if (at === undefined) hits.set(w, [m.index])
        else if (at.length >= MAX_HITS) hits.set(w, null)
        else at.push(m.index)
      }
    }
    return hits
  }
}

/** Every gate present in `text`. */
export const gatesIn = wordFinder(GATED.map((g) => g.gate).filter(Boolean))

const KEYWORDS = GATED.flatMap((g) => g.keywords)
/** Every keyword present in lowercased `text` with where; null when no rule has one, so the text is never lowercased. */
const keywordsIn = KEYWORDS.length > 0 ? hitFinder(KEYWORDS) : null

/**
 * Fixed text inside a credential rather than at its start, which a fake keeps
 * where it was: Azure DevOps PATs carry `AZDO` at offset 75, legacy OpenAI keys
 * `T3BlbkFJ` at offset 23. A literal prefix cannot express either. Only the
 * documented offset counts, so a secret that merely contains the text
 * elsewhere keeps none of its real characters.
 */
export const SIGNATURES = [
  { at: 75, text: 'AZDO' },
  { at: 23, text: 'T3BlbkFJ' },
] as const

/**
 * The length of the longest rule head `value` begins with; 0 when none matches.
 *
 * A head of one character is ignored: Discord's `[MN]` would copy the real
 * first character of every secret that happens to begin with M or N.
 */
export function literalPrefixLen(value: string): number {
  let best = 0
  for (const { prefix, head } of GATED) {
    const len = head ? (head.exec(value)?.[0].length ?? 0) : value.startsWith(prefix) ? prefix.length : 0
    if (len > best) best = len
  }
  return best > 1 ? best : 0
}

/**
 * Every value one rule finds in `text`, after everything that decides whether a
 * match is a secret. The only place that decides it, so `scan` and
 * `findingsFor` cannot drift apart.
 */
function matchesOf({ rule }: Entry, text: string, into: (value: string) => void, from = 0, end = Infinity): void {
  // exec on the rule's own regex: matchAll builds a copy of it per call, which costs more than a short text takes to scan.
  const re = rule.re
  re.lastIndex = from
  for (let m = re.exec(text); m; m = re.exec(text)) {
    if (m[0] === '') re.lastIndex++
    // A match that runs into the cut-off edge of a slice was read with a lookahead that could not see past it, and every later one does too.
    if (m.index + m[0].length > end) break
    const raw = m[rule.group]
    if (!raw) continue
    // A whole-match rule is its own evidence. A capture group holds whatever
    // followed `PASSWORD=`, so it is trimmed of the syntax it ran into and
    // dropped when it names a secret instead of being one.
    let value = raw
    if (rule.group > 0) {
      value = trimCapture(raw)
      // Both forms are tested: trimming strips the very brackets that make
      // `${DB_PASSWORD}` and `[MASKED-0001]` recognisable as placeholders.
      if (value.length < 3 || isPlaceholder(raw, rule.name) || isPlaceholder(value, rule.name)) continue
    }
    if (rule.minEntropy !== undefined && shannon(value) < rule.minEntropy) continue
    if (rule.accept && !rule.accept(value)) continue
    into(value)
  }
  re.lastIndex = 0
}

/**
 * Which entries a trigger wakes: a keyword, else a gate, else always. A short text
 * then visits the few rules it can trigger instead of testing every one of them.
 */
const ALWAYS: number[] = []
const BY_GATE = new Map<string, number[]>()
const BY_KEYWORD = new Map<string, number[]>()
GATED.forEach((entry, i) => {
  const waits = (map: Map<string, number[]>, word: string) => map.set(word, [...(map.get(word) ?? []), i])
  if (entry.keywords.length > 0) new Set(entry.keywords).forEach((k) => waits(BY_KEYWORD, k))
  else if (entry.gate !== '') waits(BY_GATE, entry.gate)
  else ALWAYS.push(i)
})

/** The entries the gates and keywords found can run, in rule order, since the first rule to claim a value names it. */
function woken(present: Set<string>, hits: Map<string, number[] | null> | null): Entry[] {
  const todo = new Set<number>(ALWAYS)
  for (const gate of present) for (const i of BY_GATE.get(gate) ?? []) todo.add(i)
  if (hits) for (const word of hits.keys()) for (const i of BY_KEYWORD.get(word) ?? []) todo.add(i)
  return [...todo].sort((a, b) => a - b).map((i) => GATED[i]!)
}

type Slice = { from: number; first: number; to: number }

/**
 * The slices of `n` characters a keyword rule is tried on, or null for the whole text.
 *
 * A match holds a keyword, so it starts at most `len` before one and ends at most
 * `len` after its start. Each slice runs from `back` characters before the earliest
 * such start to `fwd` after the latest end, and scanning begins at `first`, so every
 * lookaround reads real text, as in a scan of the whole. Overlapping ranges merge.
 * Null when a keyword has too many hits or the slices would cover over half the text.
 */
function slicesOf(keywords: readonly string[], hits: Map<string, number[] | null>, { len, back, fwd }: Reach, n: number): Slice[] | null {
  const positions: number[] = []
  for (const k of keywords) {
    const at = hits.get(k)
    if (at === null) return null
    if (at) positions.push(...at)
  }
  positions.sort((a, b) => a - b)
  const out: Slice[] = []
  let covered = 0
  let a = -1
  let b = -1
  const close = () => {
    if (a < 0) return
    const from = Math.max(0, a - back)
    const to = Math.min(n, b + fwd)
    out.push({ from, first: a - from, to })
    covered += to - from
  }
  for (const p of positions) {
    const lo = Math.max(0, p - len)
    if (a >= 0 && lo <= b) b = Math.min(n, p + len)
    else {
      close()
      a = lo
      b = Math.min(n, p + len)
    }
  }
  close()
  return covered * 2 > n ? null : out
}

/**
 * Every distinct secret in `text`, first rule to claim a value winning.
 *
 * `into` receives each value with the rule that found it. Callers that only
 * need the values pass a `Set`, and nothing is allocated per match beyond the
 * value itself; `scan` passes a `Map` when it wants the attribution too.
 * `gated` is false only for the check that the gates change no finding.
 */
function run(text: string, cfg: DetectConfig, into: (value: string, rule?: Rule) => void, gated = true): void {
  const present = gated ? gatesIn(text) : null
  const lower = gated && keywordsIn ? text.toLowerCase() : null
  const hits = lower && keywordsIn ? keywordsIn(lower) : null
  // Positions in the lowercased text are positions in the text only while lowercasing kept every length.
  const aligned = lower !== null && lower.length === text.length

  for (const entry of present ? woken(present, hits) : GATED) {
    if (present && entry.gate !== '' && !present.has(entry.gate)) continue
    let slices: Slice[] | null = null
    if (hits && entry.keywords.length > 0) {
      let found: string[] | undefined
      for (const k of entry.keywords) if (hits.has(k)) (found ??= []).push(k)
      if (!found) continue
      if (aligned && entry.reach) slices = slicesOf(found, hits, entry.reach, text.length)
    }
    if (slices) {
      for (const s of slices) {
        const limit = s.to < text.length ? s.to - s.from - entry.reach!.fwd : Infinity
        matchesOf(entry, text.slice(s.from, s.to), (value) => into(value, entry.rule), s.first, limit)
      }
    } else matchesOf(entry, text, (value) => into(value, entry.rule))
  }

  if (cfg.entropy) {
    for (const token of entropyTokens(text, cfg.entropyThreshold, cfg.entropyMinLen)) {
      into(token)
    }
  }
}

/**
 * The values alone, which is all the masking path needs.
 *
 * Unordered: the caller puts them straight into a set. Sorting them, as an
 * earlier version did, ordered an array nobody read on every string in every
 * tool result.
 */
export function scanValues(text: string, cfg: DetectConfig = DEFAULT_DETECT): Set<string> {
  const found = new Set<string>()
  run(text, cfg, (value) => found.add(value))
  return found
}

function collect(text: string, cfg: DetectConfig, gated: boolean): Finding[] {
  const seen = new Map<string, Finding>()
  run(
    text,
    cfg,
    (value, rule) => {
      if (seen.has(value)) return
      seen.set(value, {
        value,
        rule: rule?.name ?? 'entropy',
        severity: rule?.severity ?? 'medium',
      })
    },
    gated,
  )
  return [...seen.values()]
}

/** The values with the rule that claimed each one, for reporting paths. */
export function scan(text: string, cfg: DetectConfig = DEFAULT_DETECT): Finding[] {
  return collect(text, cfg, true)
}

/** `scan` with every gate off: the oracle that the gates are an optimisation and nothing more. */
export function scanUngated(text: string, cfg: DetectConfig = DEFAULT_DETECT): Finding[] {
  return collect(text, cfg, false)
}

/**
 * What one rule alone finds in `text`: the same gates and the same post-processing
 * as `scan`, but no other rule to claim a value first. The oracle for a rule's
 * own match and no-match fixtures. `_cfg` is the scan's signature, kept so a caller
 * passes one config everywhere; the entropy layer belongs to no rule.
 */
export function findingsFor(rule: Rule, text: string, _cfg: DetectConfig = DEFAULT_DETECT): Finding[] {
  const entry = entryOf(rule)
  if (entry.gate !== '' && !text.includes(entry.gate)) return []
  if (entry.keywords.length > 0) {
    const lower = text.toLowerCase()
    if (!entry.keywords.some((k) => lower.includes(k))) return []
  }
  const found = new Map<string, Finding>()
  matchesOf(entry, text, (value) => found.set(value, { value, rule: rule.name, severity: rule.severity }))
  return [...found.values()]
}
