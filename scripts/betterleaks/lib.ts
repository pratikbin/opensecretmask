// Shared by every script in this directory: the pinned catalog, its types, and
// the one rule about printing.
//
// Printing: osm is installed on the machine that runs these scripts and masks
// whatever secret-shaped text reaches a tool result. A fixture secret printed
// here is also registered in the vault and masked in later sessions. So
// scripts name a secret by its first four characters and its length (`show`)
// and never print one in full.

import { existsSync, readFileSync } from 'node:fs'

export type CatalogTest = {
  name: string
  input: string
  secret: string
  kind: 'match' | 'nomatch'
  /** A test of a composite rule's component rule; the rule's own regex is not asked to find it. */
  component: boolean
  mode?: string
  attributes?: Record<string, string>
  captures?: Record<string, string>
  componentSets?: Record<string, string>[]
  expectCount: number
}

export type CatalogRule = {
  id: string
  description: string
  regex: string
  keywords: string[] | null
  confidence: string
  filter: string
  skipReport: boolean
  components: { id: string; optional: boolean; within: string }[]
  path: string
  valueGroup: number
  specificity: number
  tags: string[] | null
  file: string
  tests: CatalogTest[]
}

export const REPO_ROOT = new URL('../../', import.meta.url).pathname
export const BETTERLEAKS_DIR = new URL('./', import.meta.url).pathname
export const CATALOG_PATH = `${REPO_ROOT}corpus/betterleaks.json`

let cached: CatalogRule[] | undefined

export function loadCatalog(): CatalogRule[] {
  if (!existsSync(CATALOG_PATH)) throw new Error('corpus/betterleaks.json is not in the repository; scripts/betterleaks/README.md says how to rebuild it')
  cached ??= JSON.parse(readFileSync(CATALOG_PATH, 'utf8')) as CatalogRule[]
  return cached
}

export const loadJson = <T>(name: string): T => JSON.parse(readFileSync(`${BETTERLEAKS_DIR}${name}`, 'utf8')) as T

/** A secret named without revealing it. */
export const show = (s: string) => `${s.slice(0, 4)}…(${s.length})`

/** The test id divergences.json and every report use: rule id plus test name. */

export type Shape = 'token' | 'assignment' | 'provider' | 'domain' | 'context' | 'generic' | 'path-only' | 'composite-only'
export type Value = 'secret' | 'identifier' | 'public' | 'hash' | 'other'
export type Family = 'llm' | 'cloud' | 'devtools' | 'chat' | 'saas' | 'core'
export type Disposition = 'port' | 'fix-existing' | 'already-covered' | 'drop'

export type ClassRow = {
  id: string
  shape: Shape
  /** The rulebuilder call, or `raw` for a hand-written regex. */
  builder: string
  value: Value
  /** Why a value is not a secret, or a note on a judgement call. */
  reason?: string
  family: Family
  disposition: Disposition
  /** Why a rule is dropped. */
  dropReason?: string
  names?: string[]
  fields?: string[]
  aliases?: string[]
  domains?: string[]
  params?: string[]
  body?: string
  /** Case-sensitive literal head, when the regex has one. */
  head?: string
  overlap: {
    /** osm rules that find the exact expected secret in at least one Match test. */
    rules: string[]
    /** The same, minus generic context rules (Secret Field, Authorization Header, …). */
    specific: string[]
    /** Match tests whose exact secret an overlapping specific rule finds, of those that are not component tests. */
    caught: number
    total: number
    /** NoMatch tests an overlapping specific rule fires on. */
    nomatchHits: number
    /** Per test name: the osm rules that found the exact secret. Only tests with a hit are listed. */
    byTest: Record<string, string[]>
  }
  notes?: string[]
}

/** `--name` and `--name value` from the command line. */
export const flag = (name: string) => process.argv.slice(2).includes(`--${name}`)
export const option = (name: string) => {
  const args = process.argv.slice(2)
  const k = args.indexOf(`--${name}`)
  return k >= 0 ? args[k + 1] : undefined
}
