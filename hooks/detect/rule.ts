/**
 * One detection pattern.
 *
 * `group` is the submatch index holding the credential itself (0 = the whole
 * match), so a context-bearing rule masks the secret and not the text around
 * it. Every pattern carries the `g` flag; `scan` relies on `matchAll`.
 *
 * The optional fields carry what an upstream catalog knows about a rule beyond
 * its regex. All three are inert when absent, so a rule written without them
 * behaves exactly as before.
 */
export type Rule = {
  name: string
  severity: 'low' | 'medium' | 'high' | 'critical'
  re: RegExp
  group: number
  /** Lowercase literals; the rule runs only when one occurs in the lowercased text. */
  keywords?: readonly string[]
  /** Shannon floor in bits per character, applied to the reported value; below it the finding is dropped. */
  minEntropy?: number
  /** A last test on the reported value, for what no regex can express (a base64 payload that must decode to JSON); false drops the finding. */
  accept?: (value: string) => boolean
  /** Upstream provenance id, such as `betterleaks:deepgram-api-key`. Metadata only. */
  source?: string
}

export type RuleOptions = Pick<Rule, 'keywords' | 'minEntropy' | 'accept' | 'source'>

export const rule = (
  name: string,
  severity: Rule['severity'],
  re: RegExp,
  group = 0,
  opts: RuleOptions = {},
): Rule => ({ name, severity, re, group, ...opts })
