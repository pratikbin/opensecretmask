# Contributing to osm

The most useful contribution is a new detection rule. The bar is one rule, one
line, one test. This guide covers that first, then the rest of the project.

## Setup

You need [bun](https://bun.sh) to run the checks, and Claude Code 2.1.287 or
newer to run the plugin.

```sh
git clone https://github.com/pratikbin/opensecretmask
cd opensecretmask
bun run scripts/unit-check.ts
claude plugin test .
bunx -p typescript@7.1.2 tsc -p tsconfig.json
```

There is no build step and no dependency to install. The hooks are TypeScript
that the engine loads directly.

To try your change against a real session:

```sh
cd ~/some-project
claude --plugin-dir /path/to/opensecretmask
```

## The one invariant

**A fake looks exactly like the real thing.** Same vendor prefix, same length,
same character classes. Never `[REDACTED]`, never a hash, never a placeholder.

An opaque token changes how the model reasons about the value. A same-shaped
fake preserves the plan the model would have made. A change that breaks this is
not a trade-off to discuss. It is the reason the project exists.

## Adding a detection rule

### 1. Pick the file

| File | Holds |
| --- | --- |
| `hooks/detect/rules/builtin.ts` | The common vendors and every shape or context rule |
| `hooks/detect/rules/llm.ts` | Model providers |
| `hooks/detect/rules/cloud.ts` | Cloud, hosting and observability |
| `hooks/detect/rules/chat.ts` | Chat platforms and webhook URLs |
| `hooks/detect/rules/git.ts` | Git platforms |
| `hooks/detect/rules/devtools.ts` | Everything else a developer signs into |
| `hooks/detect/rules/saas.ts` | SaaS products |

Pick by where a reader would look for it. Nothing else depends on the choice.
Adding a whole new group is one file plus one line in `rules/index.ts`.

To port a [betterleaks](https://github.com/betterleaks/betterleaks) rule, follow
[scripts/betterleaks/README.md](scripts/betterleaks/README.md): a script writes
the line and the upstream tests prove it.

### 2. Write the rule

```ts
rule('Vendor Token', 'critical', /vnd_[A-Za-z0-9]{32}/g)
```

The arguments are the display name, the severity, the pattern, an optional
capture-group index, and optional `{ keywords, minEntropy, accept, source }`.
A rule runs only when one of its `keywords` is in the text, so every match of the
pattern must contain one. Keep quantifiers bounded, or the rule cannot be
limited to the text around a keyword.

**The pattern must carry the `g` flag.** The scanner uses `matchAll`.

**Do not anchor a vendor pattern to a line.** It must work in JSON, file
contents and a bare token. A leading `\b` is supported when a word boundary
belongs to the format: `literalPrefix()` skips that zero-width assertion, so
the gate and the fake still retain the vendor prefix.

**Start with a literal prefix when the vendor has one.** `literalPrefix()` in
`hooks/detect/prefix.ts` reads the fixed text a pattern must begin with, and
that prefix does two jobs. It gates the scan, so 498 rules cost one prefix scan
instead of a separate full-text search per rule. And `garble()` keeps it verbatim, so the fake stays
recognizable as that vendor's key. For the Anthropic rule the prefix is
`sk-ant-`, which is why `sk-ant-` survives and `api03` becomes something else.

A rule with no literal prefix and no `keywords` runs against every string. That is acceptable for
a shape rule such as a JWT, and wasteful for a vendor that has a prefix you did
not write into the pattern.

**Use a capture group when the match carries context.** The fourth argument is
the group index that holds the credential itself, and only that group is
masked.

```ts
// Only the password is masked, so the DSN stays a valid DSN.
rule('Connection String Password', 'critical',
  /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s/@:]{1,80}:([^\s/@]{3,200})@/gi, 1)
```

**Severity** is `low`, `medium`, `high` or `critical`. Nothing filters on it
today. It documents what the value unlocks: `critical` for a credential that
acts on an account, lower for an identifier.

**Order matters.** When two rules claim the same value, the first one in
`RULES` wins, so a specific vendor rule must come before a generic shape. Generic
shapes live in `genericRules` (in `builtin.ts`), which `rules/index.ts` puts last.

### 3. Avoid the false positive

Before you send the rule, ask what else has that shape. A 32-character hex
string is also a git object id. A `pk_` prefix is a Stripe *publishable* key,
which is public by design and must stay readable.

`hooks/detect/suppress.ts` holds the shapes that must survive: git SHAs, UUIDs,
digit runs, and public object ids. A value in that set is masked only when a
credential name sits immediately to its left. If your rule needs the same
treatment, add the shape there rather than making the pattern more clever.

A capture-group rule takes whatever follows its context, so what it must refuse
lives in `hooks/detect/rules/deny.ts`: one line per shape, and one decoy for it in
`scripts/pattern-fixtures.ts`. A line made with `field(...)` applies only to the
rules listed in `FIELD_RULES`; use it when the shape is a real value for an older
rule. Name a fixture value from parts in code, never from a real file.

### 4. Test it

Add both directions to `scripts/unit-check.ts`: one string that must be masked,
and one look-alike that must not be.

```ts
hit('Vendor token', 'vnd_' + 'a'.repeat(32))
keep('a vendor docs URL', 'https://vendor.example/docs/vnd_format')
```

Then run the checks:

```sh
bun run scripts/unit-check.ts
npx --yes --package typescript@7.1.2 tsc -p tsconfig.json
```

Use a fabricated value. Never put a real credential in a test, a commit or an
issue, even a revoked one.

### 5. Update the counts

The rule total appears in `README.md`, in `CLAUDE.md` and in the check counts
of both. They say 498 rules and 1254 checks today; `CLAUDE.md` also counts how
many rules match a whole value and how many match a context.
Expanded-rule fixtures live in `scripts/pattern-fixtures.ts`; `pattern-check.ts`
checks full extraction, format, boundaries and round trips through `unit-check.ts`.
Keep format evidence and deliberate corpus differences in `PATTERNS.md`.

## Working on the hooks

Two engine behaviors shape every hook in this repository. Neither is a style
choice. Each one caused a bug.

**A skipped hook fails open.** The engine skips a hook that throws *or*
overruns its budget and runs its own code in that place, which sends the
unmasked content to the model. So every hook catches its own errors and denies
or drops. Use `guard()` from `hooks/policy/budget.ts`, and never wrap a
`next()` call in it: that charges every hook beneath us to our budget, and a
slow unrelated plugin then makes `osm` drop your prompt.

**`ref` pins the unmasked messages.** `next(e)` returns a `ref` that names the
messages the engine already built. Return that `ref` and the engine uses those
messages, which are the unmasked ones. A rewritten result must answer without
it. `hooks/policy/boundary.ts` is the one place that strips it.

**An option must be declared in the manifest.** `register(on, options)`
receives the fields that `.claude-plugin/plugin.json`'s `userConfig` declares,
and nothing else. A new option therefore lands in two places: `hooks/options.ts`
reads it, and `userConfig` declares its type, title, description and default.
Skip the second and the engine passes `{}`, so the option silently keeps its
default however the user sets it.

**`$` never crosses an import boundary.** The engine's validator follows `$`
only inside the file that declares the function. Passing `$` to a function from
another module makes `claude plugin validate` reject the whole module, and then
no hook loads at all and the plugin silently does nothing. Build the adapter in
the file that uses it.

Run `claude plugin validate .claude-plugin/plugin.json` before you send a hook
change. Pass the manifest and not the directory. This repository also holds
`.claude-plugin/marketplace.json`, and a directory that has one validates the
marketplace alone and never reads the hooks, so `validate .` would pass while
the module is broken. The `noload` scenario in `scripts/scenario-e2e.sh`
guards this.

## Tests

| Command | Covers | Needs |
| --- | --- | --- |
| `bun run scripts/unit-check.ts` | Detection, vault, `.env`, guards; persistence and ledger in `store-check.ts` | bun |
| `claude plugin test .` | Every hook, through the real engine | Claude Code (no login) |
| `npx --yes --package typescript@7.1.2 tsc -p tsconfig.json` | Types | npx |
| `claude plugin validate .claude-plugin/plugin.json` | The engine accepts the module | Claude Code |
| `bun run scripts/betterleaks/check.ts` | Each ported rule against its upstream tests | bun |
| `bash scripts/local-e2e.sh` | One round trip against a real model | Claude Code, money |
| `bash scripts/scenario-e2e.sh` | Every channel and the fail cases | Claude Code, tmux, jq, money |
| `cos offload … 'bash /work/scripts/sandbox-scenarios.sh'` | The same matrix in a disposable box | CreateOS, OpenRouter |

The first four are the ones a pull request must pass. The last two cost real
model calls, so run them when you change a hook rather than a rule.

`--package` is required: the package is `typescript`, its bin is `tsc`. Without
it, npx reads `tsc` as a source file and TypeScript 7 answers `TS5042: Option
'project' cannot be mixed with source files`. On TypeScript 5 the same mistake
read "could not determine executable to run".

## Pull requests

- One logical change per pull request.
- Conventional commit subjects: `feat(detect): add Vendor token rule`.
- Say what you ran. "52 unit checks pass" is enough for a rule.
- No real credentials anywhere, including in the commit message.

## Reporting a leak

If you find input that makes the plugin hand a real credential to the model,
open a GitHub issue that describes the *shape* of the input. Do not include the
real value. A fabricated value with the same format is what the fix needs.
