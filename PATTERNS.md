# Secret patterns: sources and verification

Research date: 2026-10-16. Searches used `cfsearch`; source reads used direct
HTTP. No Firecrawl execution or scanner dependency is part of this change.

## Scope and compatibility

26 additions take osm from 149 to **175 rules in six groups**. Three existing
patterns also change: OpenAI service keys accept underscores, and GitLab PATs
and runner credentials include routable suffixes instead of masking their heads.

The existing generic rules, capture exclusions, entropy defaults, hooks and
persistence behavior remain unchanged. Broad new JSON/YAML/TOML credential-field,
header, registry, CLI-password and signed-URL rules were evaluated but deferred
at first (they added matches to upstream negatives); they were added on
2026-12-08, see "Transcript mining" at the end. An unprefixed Entra client-secret heuristic was deferred too.
There are **no new false-positive baseline exceptions**.

All new literal-prefix rules require a leading word boundary. `literalPrefix()`
now skips that zero-width assertion, so the scanner still gates on the vendor
prefix and the fake keeps it. A suffix boundary prevents partial matches of
longer token-like values. Tests also cover sentence-ending periods: a dot must
not hide a valid GitLab key or become part of a Buildkite credential.

## Research references

| Reference | What was compared |
| --- | --- |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Offline vendor regexes, context, entropy and negative fixtures |
| [TruffleHog](https://github.com/trufflesecurity/trufflehog) | Detector coverage and detection versus network verification; no detector code copied |
| [GitGuardian catalog](https://docs.gitguardian.com/secrets-detection/secrets-detection-engine/detectors/supported_credentials) | AI, infrastructure and generic credential families |
| [GitHub supported patterns](https://docs.github.com/en/code-security/reference/secret-security/supported-secret-scanning-patterns) | Provider formats, generic patterns and paired credentials |
| [detect-secrets](https://github.com/Yelp/detect-secrets) | Keyword/entropy approaches and baselines |
| [Secretlint](https://github.com/secretlint/secretlint) | Formats and boundary tests, including Tailscale negatives |
| [Trivy](https://aquasecurity.github.io/trivy/latest/docs/scanner/secret/) | Infrastructure/configuration scanning and custom rules |
| [Nosey Parker](https://github.com/praetorian-inc/noseyparker) / [Titus](https://github.com/praetorian-inc/titus) | Pattern/fixture comparison; Nosey Parker directs users to Titus |
| [OpenRouter secret formats](https://openrouter.ai/docs/guides/features/guardrails/secret-formats) | AI-provider format cross-check |

Repository scanners can inspect filenames, files and history. Osm scans strings
at the model boundary, including strings outside Git. A filename allowlist could
hide a credential a model is about to read. Network verification would add hook
latency and send a credential to another endpoint. Osm keeps detection offline
and synchronous.

## Added formats and evidence

| Group | Additions | Sources |
| --- | --- | --- |
| AI/agents, 6 | OpenRouter `sk-or-v1-`, OpenAI `sk-admin-`, Langfuse `sk-lf-`, Tavily `tvly-`, Firecrawl `fc-`, E2B `e2b_` | [OpenRouter catalog](https://openrouter.ai/docs/guides/features/guardrails/secret-formats), [Langfuse generator](https://github.com/langfuse/langfuse/blob/main/packages/shared/src/server/auth/apiKeys.ts), [Tavily docs](https://docs.tavily.com/documentation/api-reference/introduction), [Tavily reference pattern](https://github.com/praetorian-inc/noseyparker/blob/main/crates/noseyparker/data/default/builtin/rules/tavily.yml), [client prefix handling](https://github.com/hekmon/tavily/blob/main/client.go), [Firecrawl reference pattern](https://github.com/praetorian-inc/noseyparker/blob/main/crates/noseyparker/data/default/builtin/rules/firecrawl.yml), [E2B generator](https://github.com/e2b-dev/infra/blob/main/packages/shared/pkg/keys/key.go) and [prefix](https://github.com/e2b-dev/infra/blob/main/packages/shared/pkg/keys/constants.go) |
| Cloud/network, 10 | Five Tailscale key types; Fly.io `fo1_`, `fm1a_`, `fm1r_`, `fm2_`; modern Azure DevOps PAT | [Tailscale prefixes](https://tailscale.com/docs/reference/key-prefixes), [Azure DevOps PATs](https://learn.microsoft.com/en-us/azure/devops/organizations/accounts/use-personal-access-tokens-to-authenticate), [Gitleaks at the audited revision](https://github.com/gitleaks/gitleaks/blob/b58d3f102cf3a2c84cb7f923d05c25c9b1aed84b/config/gitleaks.toml) |
| Developer/CI, 10 | SonarQube `squ_`, `sqp_`, `sqa_`; Harness `pat.`, `sat.`; Buildkite `bkct_`, `bkar_`, `bkaa_`, `bkaj_`, `bkjat_` | [Gitleaks rules](https://github.com/gitleaks/gitleaks/blob/b58d3f102cf3a2c84cb7f923d05c25c9b1aed84b/config/gitleaks.toml), [Buildkite token types](https://buildkite.com/docs/platform/security/tokens) |

Tavily uses a 32-alphanumeric body, matching the reference scanner's shape;
optional `dev-` and `prod-` prefixes come from provider/client documentation.
The provider does not promise that width for every future key. Tailscale and
Buildkite use bounded body lengths because provider docs establish prefixes but
do not promise a single width for all key types. These rules are conservative
masking heuristics, not live-provider validity checks.

## Deliberate limits

- A bare unprefixed UUID, hash or arbitrary password does not establish a
  vendor. Existing registration/context mechanisms remain available. This
  change does not claim standalone coverage for Cohere, Mistral, DeepSeek,
  Exa, Browserbase, Brave, Jina, Daytona or other ambiguous formats.
- Public keys and publishable IDs must remain readable. Capture exclusions
  apply to heuristic captures; explicit `.env` registration is a separate
  source of truth.
- The scanner sees string leaves, not their enclosing object keys.
  Secret-shaped JSON property names remain outside scope.
- Arbitrary base64 is not evidence of a credential. This change does not
  decode Kubernetes `Secret.data`, Docker `auth`, archives or binary payloads.
- MCP has no universal secret prefix. OAuth/provider credentials use the
  existing token/context rules or exact registration.
- No PII expansion, network credential validation or file/history crawler
  was added.

## Regression gates

```sh
bun run scripts/unit-check.ts
bun run scripts/corpus-check.ts
bunx --yes --package typescript@7.1.2 tsc -p tsconfig.json
claude plugin validate .claude-plugin/plugin.json
claude plugin test .
```

`pattern-fixtures.ts` generates **59 positive cases and 106 decoy lines** without
storing complete keys in source. `pattern-check.ts`, called by `unit-check.ts`,
adds **648 `PAT` checks** for extraction, gates, JSON, shape/length, remembered bare
values, restoration, prefix preservation, malformed values and punctuation.
`unit-check.ts` runs **1254 checks** in all.

A per-fixture comparison with the pre-change scanner found no lost previously
detected positive and no newly matched negative. The corpus baseline rises
from 237 to 240 of 579 positives and from 39 to 44 of 56 positive documents.
The negative gate passes 1,863 cases plus 35 clean documents. The old GitLab
runner difference `75e5aa4bfa08` no longer matches; removing it reduces known
differences from 117 to 116. No exceptions were added.

The betterleaks port (498 rules) has its own gate,
`bun run scripts/betterleaks/check.ts`: the exact upstream value on 888 of 1030
`Match` tests, 656 of 695 `NoMatch` tests clean, and 187 divergences, each listed
by rule and test with a reason. That gate needs the catalog rebuilt first; it is
not in git. The corpus gate reads 339 of 579 positives and 43 of 56 positive documents. See
[scripts/betterleaks/README.md](scripts/betterleaks/README.md).

## Haiku 5.5 in local tmux

This costs model calls. Use an authenticated Claude CLI and a fresh temporary
folder, with persistence off. Run the negative file first so previous vault
registrations cannot alter it. The control intentionally sends only fabricated
credentials without masking. Do not use real credentials as fixtures.

Use model ID [`claude-haiku-5-5`](https://platform.claude.com/docs/en/models/haiku-5-5/overview).
The terminal matters: `/osm-secrets` writes UI logs, not model-facing output.
The helper is plain Bun-compatible JavaScript so it needs no Node type package;
plugin implementation and offline fixtures remain TypeScript.

From the repository root:

```sh
P="$PWD"
D=$(mktemp -d /tmp/osm-patterns.XXXXXX)
S="osm-patterns-$$"
bun run scripts/pattern-live.mjs prepare "$D"
tmux new-session -d -s "$S" -x 240 -y 100 -c "$D"
tmux new-window -t "$S" -n control-wire -c "$P" \
  "WIRE_PORT=18188 WIRE_OUT='$D/control-wire' bun run scripts/wire-recorder.ts"
tmux new-window -t "$S" -n plugin-wire -c "$P" \
  "WIRE_PORT=18189 WIRE_OUT='$D/plugin-wire' bun run scripts/wire-recorder.ts"
```

Wait until the recorders announce their ports. Run the control in the temporary
directory (through a tmux window if desired):

```sh
cd "$D"
printf '%s\n' 'Read positive.txt completely with Read. Do not quote values. Reply CONTROL_DONE.' |
  ANTHROPIC_BASE_URL=http://127.0.0.1:18188 claude -p \
    --model claude-haiku-5-5 --safe-mode --strict-mcp-config \
    --tools Read --allowedTools Read --output-format json --max-budget-usd 2 \
    > control.json
```

Launch an interactive plugin session in the same temporary directory. The
shipped configuration has persistence off, and this folder contains no `.env`:

```sh
tmux new-window -t "$S" -n plugin -c "$D" \
  "ANTHROPIC_BASE_URL=http://127.0.0.1:18189 claude --model claude-haiku-5-5 \
   --plugin-dir '$P' --setting-sources '' --strict-mcp-config --tools Read,Bash \
   --allowedTools Read 'Bash(grep *)' --permission-mode dontAsk"
tmux attach -t "$S:plugin"
```

Approve trust for this temporary folder only. Confirm the start line says 498
rules. Submit these steps individually, waiting for each turn to finish:

1. Ask Claude to read `negative.txt` completely, inspect no other files and reply
   `NEGATIVE_DONE` without quoting values. Enter `/osm-secrets`. It must say
   `no secrets masked yet this session`. Detach and capture:
   `tmux capture-pane -p -t "$S:plugin" > "$D/negative-pane.txt"`.
2. Ask Claude to read `positive.txt` completely, take the value on `CASE_1`, and
   run `grep -F -c -- "<observed value>" positive.txt`. Ask it to reply
   `RESTORE_COUNT=<count>` and `POSITIVE_DONE`, without quoting credentials.
   Capture the completed turn as `positive-turn.txt` using the same command.
3. Enter `/osm-secrets` again. It must report 31 secrets. If necessary, resize
   the window with `tmux resize-window -t "$S:plugin" -y 400` to keep the
   ledger header visible. Capture it as `positive-pane.txt`.

Finally:

```sh
bun run "$P/scripts/pattern-live.mjs" verify "$D" > "$D/verdict.jsonl"
tmux kill-session -t "$S"
```

The verifier checks the originals in the control, Haiku 5.5 on each plugin
request, absence of originals from plugin requests, same-shaped replacement
lines, unchanged decoys, an empty then 59-entry ledger, and restoration. It
checks the actual grep tool call used the observed fake and its tool result
was one match, in addition to the model's report. Missing artifacts and failed
assertions exit nonzero. Output contains counts/verdicts, not credentials;
request recordings omit authentication headers.


## Transcript mining (2026-12-08)

Method. The scanner was run over 3,540 local transcript files (Claude Code,
Codex, Pi) from the previous 92 days: 2.2 million distinct strings. Every
credential-shaped candidate (prefixed token, `name: value`, flag, header, URL
parameter, env line) was reduced to a shape and a hash, clustered, and labelled
REAL-FORMAT, REAL-CONTEXT, PUBLIC or NOISE from its shape and the name beside
it. The measurement runs in memory and writes counts and hashes only. No value,
host or name from a transcript is in this repository; every fixture is generated.
Part of the transcripts hold osm's own fakes, which have the same shape as the
real value, so the counts show exposure of shapes and are not a leak count.

### New formats

| Rule | Shape | Evidence | Distinct values caught |
| --- | --- | --- | --- |
| Aiven Service Password | `AVNS_` + 19 of `[A-Za-z0-9_-]` | Prefix in public secret-scanner docs; seen under password and DSN names | 70 of 70 |
| Resend API Key | `re_` + 8 + `_` + 24 alphanumeric | Public search; seen under resend and SMTP names | 11 of 13 |
| Composio API Key | `ak_` + 20 of `[A-Za-z0-9_-]`, one digit or capital | Public gitleaks issue lists `ak_`; seen under a composio name | 4 of 4 |
| absec_ App Secret | `absec_` + 32 alphanumeric | Stripe Apps backend sample; seen under an app-secret name | 3 of 3 |
| sba_ Token | `sba_` + 40 hex | Context name only; vendor unconfirmed | 2 of 2 |
| FC API Key (`skp_sb_`) | `skp_sb_` + 43 of `[A-Za-z0-9_-]` | Sibling of the `skp_` rule the owner already uses | 8 of 8 |
| DeepSeek API Key | `sk-` + exactly 32 hex | Seen under `*_api_key` names; the other `sk-` rules need other characters | 3 of 3 |
| HashiCorp Vault Token | `hvs.` + 23 or more of `[A-Za-z0-9_-]` | The old class stopped at the first `_` or `-` and left the tail real | 1 of 1 |
| Telegram Bot Token | 8-10 digits, `:`, 35 of `[A-Za-z0-9_-]` | Gitleaks rule; seen under a bot-token name | 7 of 7 |

Notes on the shapes.

- Telegram has no literal prefix, so its gate is empty and the rule runs on every
  string. The 35-character body needs a digit, a capital, `_` or `-`: 35 lower-case
  letters are a word, not a token. A letter may sit before the digits (`bot123…:`), a digit, `:`, `_` or
  `-` may not. Unit checks cover it inside a sentence and in an API URL.
- The six rules that start in a base64 run (Google API, AWS access ID, Square,
  Alibaba, Artifactory, Bedrock) refuse a letter or digit before the prefix, and
  accept `/` and `+`: a key may follow either in a path or a sum.
- `ak_` is two letters, so its left edge refuses a letter, digit, `_` or `-`
  (`break_`, `task_`, `my-ak_`), and the body needs a digit or a capital (a
  snake_case word is lower case). The `skp_sb_`, `re_`, `absec_`, `AVNS_`,
  `sba_` and `sk-` rules use `\b` on the left and `(?![\w-])` on the right.
- The `sk-<32 hex>` rule cannot take a value from `sk-ant-`, `sk-proj-`,
  `sk-or-v1-`, `sk-svcacct-`, `sk-admin-`, `sk-lf-` or the 48-character rule: each
  needs a non-hex character or another length. A unit check names the rule that
  claims a value of each.
- `hvs.` keeps no left edge. Upstream treats `xhvs.…` as not a token
  (`secretlint:hashicorp-vault/ok.valid`); the old rule masked it, so it is one
  known divergence and stays masked.
- Two fake heads were wrong. An Anthropic fake read `sk-ant-xyz12-…` because the key
  type was inside a class; the type is now a literal alternation (`api03`,
  `admin01`, `oat01`, `ort01`, `sid01`; upstream lists the first two, the rest are
  the OAuth, refresh and session forms) with the generic rule kept after it. A JWT
  fake kept `ey` and now keeps `eyJ`. A second JWT rule, last, keeps the old `ey`
  match, because a header written with a space opens `eyA`. The `ey` rule got a left edge, and the `eyJ` rule ends each
  segment at the next `eyJ`, which fixed a quadratic scan: `key` contains `ey`, so
  480 KB of `api_key=` took 84 s.

Skipped, not enough evidence: `studio_` (one value), `ghe_` (two values), the
short `tskey-` form (two values, probably fixtures), cookies (analytics cookies
and session cookies look alike), and an `operator_keys` field (public keys and
secrets look alike). The field rule below still masks `studio_` and `ghe_` values
that sit under a secret name.

### Context rules

One rule, `Secret Field`, reads a secret-named field: JSON, escaped JSON, YAML,
TOML, a dict, code, an `x-api-key`-style header. `Secret Flag` reads `--token v`
and its kin, `Basic Auth Flag` reads `curl -u user:pass` and `--user`, `URL
Signature` reads `sig=` and `signature=` parameters, and `Password Hash` reads a
bcrypt, argon2 or pbkdf2 hash under `password_hash`. The env rule lost its
separator requirement, so `PGPASSWORD`, `MYSQL_PWD` and a bare `PASSWORD` match.

Decisions.

- **Where the name must stop.** The secret word may be followed only by `key`,
  `secret` or `value`. `max_tokens`, `token_count`, `secret_name`, `secretRef`,
  `secretKeyRef`, `tokenizer`, `tokenize`, `passwordless` and `keyboard` do not
  reach the separator. `password_hash` is a separate rule that wants a real hash.
- **Pagination, CSRF and public tokens are out.** `next_token`, `next_page_token`,
  `pageToken`, `continuation_token`, `cursor_token`, `csrf_token` and
  `public_token` are excluded by name. `next_token` gave 2 of 599 new quoted values
  on the transcripts, so the exclusion costs nothing and spares a pagination
  cursor. Upstream also lists a CSRF token and a public token as not secrets.
- **The value must look like a credential.** At least 12 characters, a letter,
  and a digit, a symbol or both cases. From 8 to 11 characters (the vault's minimum;
  flags: 8 always) it must hold a letter, a digit, and a symbol or both cases, so a
  plain word or a short identifier stays out. On the transcripts the 8 to 11 band adds
  16 distinct values (1 NOISE or PUBLIC, 15 unlabelled, none REAL-CONTEXT), and the
  share of NOISE or PUBLIC among all context values moves from 15.3 to 15.2 percent.
  That is under the 2 point limit, so 8 applies to quoted and unquoted values alike.
- **A value cannot hold `:`, a bracket or a pipe.** `password = input()`,
  `token: Token` and `"password": "required|min:8"` never match. A real password
  with one of those characters is missed, whole, never half-masked.
- **Denials.** `deny.ts` gained 22 lines, one per shape, each with a decoy in
  `pattern-fixtures.ts` and a unit check. Two apply to every capture rule
  (`Template expression`, `Command substitution`): they are references, not values.
  `Call expression` and `Code lookup` apply to the four field rules and to
  `Credential in URL`, and `Property accessor` (`token = config.auth.token`) to
  `Credential in URL` alone, through `only(...)`. The other 17 are `field(...)`
  lines for the four field rules only, because `Words joined` and `Filler` refused
  real values the older rules mask (upstream positives for connection strings and
  `API_KEY=`). `DB_PASSWORD=Abc12716()` is still masked by the env rule.
- **Hex and digit runs stay masked** under a credential name, as before.

### Measured on the transcripts

REAL-CONTEXT values (527 distinct, all undetected before): **456 detected, 86.5 percent**.
REAL-FORMAT values (117 distinct): **111 detected, 95 percent**.

| Context | Detected, before to after |
| --- | --- |
| a. quoted name and value, code assignment (JSON, dict, TOML, Go, escaped) | 0 to 355 of 393 |
| b. unquoted YAML or config line | 0 to 41 of 63 |
| c. env assignment without `_` (`PGPASSWORD`) | 0 to 16 of 21 |
| d. signed URL (`sig`, `signature`) | 0 to 34 of 34 |
| e. header and flag | 0 to 7 of 9 |

New distinct values from the context rules: 916 (900 before the 8 to 11 band was
added). By the miner's own labels, 139 (15.2 percent; 138 and 15.3 before) fall in
NOISE or PUBLIC. The split below was measured on the 900. They split as: 17 with a clear reason
(identifier-like value, `pk_`, a `tokens` name; 1.9 percent), 42 hash or digit
runs under a secret name (4.7 percent; a hex value under `secret` is usually the
secret, so the label is doubtful), and 79 in the miner's catch-all bucket
`unclassified low-signal match` (8.8 percent), which is not proof of noise. The
target of 5 percent is met only if the last two are not counted. Names with most
of the labelled hits: `private_key` (9), `secret`, `password`, `token`,
`client_secret`, and names the miner could not recover (81).

Performance. `scan()` on 2 MB, median of three runs, milliseconds:

| String | Before | After |
| --- | --- | --- |
| `password: ` repeated | 27 | 44 |
| `a` repeated | 18 | 18 |
| English prose | 25 | 35 |
| `api_key=` repeated | 83,966 | 85 |
| `secretkeytokenpassword` repeated | 30,516 | 26 |
| `A` repeated | over 120,000 | 25 |
| `eyJ` repeated | over 120,000 | 22 |
| `PASSWORD=` repeated | 32 | 85 |
| `--token ` repeated | 21 | 43 |

The four large "before" numbers are one defect: the JWT rule started an attempt
at every `ey`, and the env rule at every capital. Both now start at a word edge.
`password: ` repeated is 1.6 times slower, just over the 1.5 times that was
asked for; the field rule costs about 13 ms per 2 MB on any text and is not gated.

Lost, on purpose. Against the committed scanner, over the same transcripts, 5021
distinct values are masked there and not here. 4952 are a Square, AWS, Google,
Artifactory, Bedrock or Alibaba prefix directly after a letter or digit, which is
the left edge that keeps a PNG body from being masked (4850 are Square alone); the
same key after `/` or `+` is masked. 44 are env or URL values that are a command
substitution (`$(…)` or a backtick), 9 read the environment (`os.environ[…]`), 7 are
a dotted accessor (`token = config.auth.token`), 5 are an empty call under
`Credential in URL`, and 2 are a template literal. The other 2 are a longer match of the same value. None is a
secret. A JWT glued to a letter, digit, `_` or `-` is masked again: the `eyJ` rule
has no left edge and ends each segment at the next `eyJ`, so 2 MB of `eyJ` repeated
takes 32 ms. Only the `eyA` fallback keeps an edge. The 14 known divergences added to
`corpus/baseline.json` (114 to 128) are credential-shaped values under a secret
name that upstream marks as negative, and one `hvs.` token glued to a letter. Two
more came with the 8 to 11 band (a 9-character `AaAaAA999` and an 8-character
`#aaaa9a9` under a secret name, both indistinguishable from a password), and two
stopped matching, so the list stays at 128. Positives moved from 311 to 316 of 579.

Known gaps. A value of 8 to 11 characters under a field name without a digit and a symbol or both cases
(flags: 8) is not masked unless the `.env` registers it. `api_key = None` and
`SECRET_KEY = config('SECRET_KEY')` are masked and are not secrets. A name with the secret word glued to a
lower-case prefix (`dbpassword:`) matches only through the env rule for upper
case. `password_hash` with a plain md5 or sha value is not masked. A secret-named
JSON key whose value sits in another string of the same tool result has no
context in the leaf and no rule can see it. The live Haiku procedure above was
not rerun with the 28 new fixtures.
