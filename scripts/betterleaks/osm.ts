// What the scripts here use from osm itself: the rules by file, and one rule
// evaluated alone.
//
// `findingsFor` is the detector's own entry point (hooks/detect/index.ts): one
// rule, with the full scan's post-processing, so another rule's claim on a
// value in `scan()` cannot hide a miss (plan R5).

import type { Rule } from '../../hooks/detect/rule'
import { builtinRules, genericRules } from '../../hooks/detect/rules/builtin'
import { chatRules } from '../../hooks/detect/rules/chat'
import { cloudRules } from '../../hooks/detect/rules/cloud'
import { devtoolsRules } from '../../hooks/detect/rules/devtools'
import { gitRules } from '../../hooks/detect/rules/git'
import { llmRules } from '../../hooks/detect/rules/llm'
import { saasRules } from '../../hooks/detect/rules/saas'

export type { Rule }
export { findingsFor, scan } from '../../hooks/detect'

/** Every osm rule with the file it lives in; `core` stands for builtin.ts and git.ts. */
export const OSM_RULES: { rule: Rule; file: 'llm' | 'cloud' | 'devtools' | 'chat' | 'saas' | 'builtin' | 'git' }[] = [
  ...builtinRules.map((rule) => ({ rule, file: 'builtin' as const })),
  ...genericRules.map((rule) => ({ rule, file: 'builtin' as const })),
  ...llmRules.map((rule) => ({ rule, file: 'llm' as const })),
  ...cloudRules.map((rule) => ({ rule, file: 'cloud' as const })),
  ...chatRules.map((rule) => ({ rule, file: 'chat' as const })),
  ...gitRules.map((rule) => ({ rule, file: 'git' as const })),
  ...devtoolsRules.map((rule) => ({ rule, file: 'devtools' as const })),
  ...saasRules.map((rule) => ({ rule, file: 'saas' as const })),
]
