import { rule, type Rule } from '../rule'

/**
 * A field name that carries a secret, up to its `:` or `=`, for the field rule
 * at the end of this file. The name must START at a word edge, so a scan
 * costs one attempt per name and not one per character; the secret word may sit
 * after a prefix (`STRIPE_API_KEY`, `db.password`) and be followed only by a word
 * that makes it more specific (`secret_key`, `tokenValue`). `max_tokens`,
 * `secretRef`, `tokenizer`, `passwordless` and `monkey` end somewhere else and
 * never reach the separator.
 */
/** `word` in any case, because the field rules run case-sensitive: `looksRandom` needs to tell `a` from `A`. */
const anyCase = (word: string) => word.replace(/[a-z]/g, (c) => `[${c}${c.toUpperCase()}]`)

const SECRET_WORD = [
  `${anyCase('passw')}(?:${anyCase('or')})?${anyCase('d')}`,
  anyCase('pwd'),
  anyCase('secret'),
  anyCase('token'),
  `${anyCase('api')}[_-]?${anyCase('key')}`,
  `${anyCase('access')}[_-]?${anyCase('key')}`,
  `${anyCase('private')}[_-]?${anyCase('key')}`,
  anyCase('credential'),
].join('|')

// A CSRF token, a public token and a pagination token are not credentials.
// `next_token` and its kin were 2 of 599 new quoted values on the transcripts.
// The check runs after the secret word matched, so it costs nothing per character.
const NOT_SECRET_PREFIX = ['csrf', 'xsrf', 'public', 'publishable', 'next', 'page', 'continuation', 'cursor']
  .map((w) => `${anyCase(w)}[_.-]?`)
  .join('|')

const SECRET_NAME =
  String.raw`(?<![A-Za-z0-9_.-])(?=[A-Za-z0-9_.-]{1,80}[\\"']{0,3}[ \t]*[:=])[A-Za-z0-9_.-]{0,40}?(?:${SECRET_WORD})(?<!(?:${NOT_SECRET_PREFIX})(?:${SECRET_WORD}))(?:[_.-]?(?:${anyCase('key')}|${anyCase('secret')}|${anyCase('value')}))?[\\"']{0,3}[ \t]*`

/**
 * What a field value must look like to be worth masking: a letter, and a digit
 * or a symbol somewhere or else both cases. A dictionary word, an i18n label
 * and a type name are one case with nothing else, a timestamp and a port have
 * no letter, and a random key nearly always has both (a 24-character key with
 * no digit is 1.5 percent of them).
 */
const looksRandom = (c: string) =>
  String.raw`(?=${c}{0,200}?[A-Za-z])(?=${c}{0,200}?[\d_.~+/=%@#$!^*-]|(?=${c}{0,200}?[a-z])${c}{0,200}?[A-Z])`

/**
 * What a field value of 8 to 11 characters must look like: it passes the vault's
 * minimum, but plain words and short identifiers are that long too, so it needs
 * a letter, a digit, and a symbol or both cases. A twelve-character value keeps
 * the lighter test above.
 */
const looksGenerated = (c: string) =>
  String.raw`(?=${c}{0,11}?[A-Za-z])(?=${c}{0,11}?\d)(?=${c}{0,11}?[_.~+/=%@#$!^*-]|(?=${c}{0,11}?[a-z])${c}{0,11}?[A-Z])`

/**
 * A value stops at whitespace, a quote or any bracket, and must end there. It is
 * taken inside a lookahead and read back with `\1`, so a value that fails the
 * ending is dropped at once and not retried at every shorter length.
 */
const BARE_CHAR = String.raw`[^\s"'\x60\\,;:(){}\[\]<>|&]`
const bareValue = (min: number, shortValues = false) =>
  String.raw`(?=${BARE_CHAR}{${min}})` +
  (shortValues
    ? String.raw`(?:(?=${BARE_CHAR}{12})${looksRandom(BARE_CHAR)}|(?!${BARE_CHAR}{12})${looksGenerated(BARE_CHAR)})`
    : looksRandom(BARE_CHAR)) +
  String.raw`(?=(${BARE_CHAR}{${min},300}))\1(?![^\s"'\x60\\,;)}\]>|&])`

/**
 * Vendor credentials with a distinctive prefix, plus the two context-bearing
 * shapes (`KEY=value`, `?token=value`) that need a capture group.
 *
 * The private-key rule matches the WHOLE PEM block, not just the header: the
 * header alone is reconstructible, so masking it protects nothing while the
 * base64 body passes through.
 */
export const builtinRules: Rule[] = [
  // 24, not 10: a real key runs past 90 characters, and the short form only
  // ever turns up as a truncated sample in documentation.
  // The type segment is literal, so a fake keeps `sk-ant-api03-` and not just
  // `sk-ant-`. Upstream gitleaks lists api03 and admin01; oat01, ort01 and sid01
  // are the OAuth, refresh and session forms. The generic rule below keeps every
  // other type matching exactly as before.
  rule('Anthropic API Key', 'critical', /sk-ant-admin01-[a-zA-Z0-9\-_]{18,}/g, 0, { source: 'betterleaks:anthropic-admin-api-key' }),
  rule('Anthropic API Key', 'critical', /sk-ant-api03-[a-zA-Z0-9\-_]{18,}/g, 0, { source: 'betterleaks:anthropic-api-key' }),
  rule('Anthropic API Key', 'critical', /sk-ant-oat01-[a-zA-Z0-9\-_]{18,}/g, 0, { minEntropy: 3.5, source: 'betterleaks:anthropic-oauth-access-token' }),
  rule('Anthropic API Key', 'critical', /sk-ant-ort01-[a-zA-Z0-9\-_]{18,}/g, 0, { minEntropy: 3.5, source: 'betterleaks:anthropic-oauth-refresh-token' }),
  rule('Anthropic API Key', 'critical', /sk-ant-sid01-[a-zA-Z0-9\-_]{18,}/g),
  rule('Anthropic API Key', 'critical', /sk-ant-[a-zA-Z0-9\-_]{24,}/g, 0, { minEntropy: 3 }),
  rule('OpenAI API Key', 'critical', /sk-proj-[a-zA-Z0-9\-_]{24,}/g),
  rule('OpenAI Service Key', 'critical', /sk-svcacct-[a-zA-Z0-9_\-]{10,}/g),
  rule('Fireworks API Key', 'critical', /fw_[a-zA-Z0-9]{24,}/g),
  rule('Google API Key', 'high', /(?<![A-Za-z0-9])AIza[0-9A-Za-z\-_]{35}(?![0-9A-Za-z\-_])/g, 0, {
    minEntropy: 3.5,
    source: 'betterleaks:gcp-api-key',
  }),
  rule('Google OAuth Client Secret', 'critical', /GOCSPX-[A-Za-z0-9_\-]{28,}/g),
  rule('Stripe Webhook Secret', 'critical', /whsec_[a-zA-Z0-9_\-]{20,}/g),
  rule('GitHub Token', 'critical', /ghp_[A-Za-z0-9_]{36,}/g, 0, { minEntropy: 3, source: 'betterleaks:github-pat' }),
  rule('GitHub Token', 'critical', /gho_[A-Za-z0-9_]{36,}/g, 0, { minEntropy: 3, source: 'betterleaks:github-oauth' }),
  rule('GitHub Token', 'critical', /gh[us]_[A-Za-z0-9_]{36,}/g, 0, { minEntropy: 3, source: 'betterleaks:github-app-token' }),
  rule('GitHub Token', 'critical', /ghr_[A-Za-z0-9_]{36,}/g, 0, { minEntropy: 3, source: 'betterleaks:github-refresh-token' }),
  rule('GitHub Fine-Grained PAT', 'critical', /github_pat_[a-zA-Z0-9_]{36,}/g, 0, { minEntropy: 3, source: 'betterleaks:github-fine-grained-pat' }),
  // Include the routing suffix: masking just its head leaves part of a PAT real.
  rule('GitLab PAT', 'critical', /glpat-[a-zA-Z0-9\-_]{20,}(?:\.(?:[a-z0-9]{2}\.)?[a-z0-9]{9})?(?![\w-])/g, 0, { source: 'betterleaks:gitlab-pat-routable-versioned' }),
  // `ABIA` and `ACCA` from claude-code-redact's aws-access-key rule (MIT).
  rule(
    'AWS Access ID',
    'critical',
    /(?<![A-Za-z0-9])(AKIA|A3T|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA|ABIA|ACCA)[A-Z0-9]{16,}/g,
  ),
  rule(
    'AWS Secret Key',
    'critical',
    /(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY|secret.?access.?key|SecretAccessKey)\s*["'=:\s]{1,5}\s*([A-Za-z0-9/+=]{40})/g,
    1,
  ),
  rule('Google OAuth Token', 'critical', /ya29\.[a-zA-Z0-9_-]{20,}/g),
  // Slack tokens carry digit groups: `xoxb-xxxxx` and `xoxp-XXXXX` are documentation, not tokens.
  rule('Slack Token', 'critical', /xoxb-[0-9]{8,14}-(?:[0-9]{8,14}|[a-zA-Z0-9]{18,})[a-zA-Z0-9-]*/g, 0, { source: 'betterleaks:slack-bot-token' }),
  rule('Slack Token', 'critical', /xox[pe](?:-[0-9]{8,14}){3}-[a-zA-Z0-9-]{28,}/g, 0, { source: 'betterleaks:slack-user-token' }),
  rule('Slack Token', 'critical', /xox[os](?:-[0-9]+){3}-[a-fA-F0-9]+/g, 0, { source: 'betterleaks:slack-legacy-token' }),
  rule('Slack Token', 'critical', /xox[ar]-[0-9a-zA-Z-]{15,}/g),
  rule('Slack App Token', 'critical', /xapp-[0-9]+-[A-Za-z0-9_]+-[0-9]+-[a-f0-9]+/g, 0, { source: 'betterleaks:slack-app-token' }),
  rule(
    'Discord Bot Token',
    'critical',
    /[MN][A-Za-z0-9]{23,}\.[A-Za-z0-9\-_]{6}\.[A-Za-z0-9\-_]{27,}/g,
  ),
  rule('Twilio API Key', 'high', /SK[a-f0-9]{32}/g, 0, { source: 'betterleaks:twilio-api-key' }),
  rule('SendGrid API Key', 'critical', /\bSG\.[A-Za-z0-9=_\-.]{66}(?![\w-])/g, 0, { source: 'betterleaks:sendgrid-api-token' }),
  rule('Mailgun API Key', 'high', /(?<![A-Za-z0-9])key-[a-zA-Z0-9]{32}/g, 0, { source: 'betterleaks:mailgun-private-api-token' }),
  rule('New Relic API Key', 'critical', /NRAK-[A-Z0-9]{27,}/g),
  rule('Hugging Face Token', 'critical', /(?<![A-Za-z0-9_])hf_[A-Za-z]{34}(?![A-Za-z0-9_])/g, 0, { minEntropy: 2, source: 'betterleaks:huggingface-access-token' }),
  rule('Databricks Token', 'critical', /dapi[a-f0-9]{32}(?:-\d)?(?![\w-])/g, 0, { minEntropy: 3, source: 'betterleaks:databricks-api-token' }),
  rule('Replicate API Token', 'critical', /(?<![A-Za-z0-9])r8_[A-Za-z0-9]{37}(?![A-Za-z0-9])/g, 0, { minEntropy: 3, source: 'betterleaks:replicate-api-token' }),
  rule('Together AI Key', 'critical', /tok_[a-z0-9]{40,}/g),
  rule('Groq API Key', 'critical', /gsk_[a-zA-Z0-9]{48,}/g, 0, { source: 'betterleaks:groq-api-key' }),
  rule('xAI API Key', 'critical', /xai-[a-zA-Z0-9\-_]{80,}/g, 0, { source: 'betterleaks:xai-api-key' }),
  rule('DigitalOcean Token', 'critical', /dop_v1_[a-f0-9]{64}/g, 0, { source: 'betterleaks:digitalocean-pat' }),
  // Newer service tokens are base64url and carry `_` and `-`; a class without
  // them cut the token at the first one and left the tail real.
  rule('HashiCorp Vault Token', 'critical', /hvs\.[a-zA-Z0-9_-]{23,}/g, 0, { minEntropy: 3.5, source: 'betterleaks:vault-service-token' }),
  // The pre-1.10 `s.` token has no prefix worth the name, so `vault` on the same line is the evidence.
  // A body of letters alone is a word (`s.makeKeyFromArgs`), which is what this shape mostly is.
  rule(
    'HashiCorp Vault Token',
    'critical',
    /(?i:vault)[^\n]{0,60}?(?<![A-Za-z0-9])(s\.(?=[A-Za-z]{0,23}\d)[A-Za-z0-9]{24})(?![A-Za-z0-9])/g,
    1,
    { keywords: ['vault'], minEntropy: 3.5, source: 'betterleaks:vault-service-token' },
  ),
  rule('Vercel Token', 'critical', /vercel_[a-zA-Z0-9]{24,}/g),
  rule('Vercel Token', 'critical', /(?<![A-Za-z0-9])vcp_[A-Za-z0-9_-]{56}(?![A-Za-z0-9_-])/g, 0, { minEntropy: 3.5, source: 'betterleaks:vercel-personal-access-token' }),
  rule('Vercel Token', 'critical', /(?<![A-Za-z0-9])vci_[A-Za-z0-9_-]{56}(?![A-Za-z0-9_-])/g, 0, { minEntropy: 3.5, source: 'betterleaks:vercel-integration-token' }),
  rule('Vercel Token', 'critical', /(?<![A-Za-z0-9])vca_[A-Za-z0-9_-]{56}(?![A-Za-z0-9_-])/g, 0, { minEntropy: 3.5, source: 'betterleaks:vercel-app-access-token' }),
  rule('Vercel Token', 'critical', /(?<![A-Za-z0-9])vcr_[A-Za-z0-9_-]{56}(?![A-Za-z0-9_-])/g, 0, { minEntropy: 3.5, source: 'betterleaks:vercel-app-refresh-token' }),
  rule('Vercel Token', 'critical', /(?<![A-Za-z0-9])vck_[A-Za-z0-9_-]{56}(?![A-Za-z0-9_-])/g, 0, { minEntropy: 3.5, source: 'betterleaks:vercel-ai-gateway-key' }),
  rule('Supabase Service Key', 'critical', /sb_secret_[a-zA-Z0-9_-]{31}(?![a-zA-Z0-9_-])/g, 0, { minEntropy: 3, source: 'betterleaks:supabase-project-api-key' }),
  rule('npm Token', 'critical', /npm_[A-Za-z0-9]{36,}/g, 0, { source: 'betterleaks:npm-access-token' }),
  rule('PyPI Token', 'critical', /pypi-[A-Za-z0-9_-]{16,}/g, 0, { source: 'betterleaks:pypi-upload-token' }),
  rule('Linear API Key', 'high', /lin_api_[a-zA-Z0-9]{40,}/g, 0, { source: 'betterleaks:linear-api-key' }),
  rule('Notion API Key', 'high', /ntn_[a-zA-Z0-9]{40,}/g, 0, { minEntropy: 4, source: 'betterleaks:notion-api-token' }),
  rule('Sentry Auth Token', 'high', /sntrys_[a-zA-Z0-9]{40,}/g),
  // The whole block, BEGIN through END. A header-only match leaves the key
  // material intact and the header is trivially reconstructible.
  //
  // The trailing `[^\n-]{0,10}` carries PGP, whose header reads
  // `BEGIN PGP PRIVATE KEY BLOCK` and so does not end at `PRIVATE KEY`.
  //
  // The body cap is 64 KiB, redact's figure: a PGP keyring with subkeys runs
  // past 20 000 characters, and above the cap no rule matches the block at all.
  //
  // The body stops at the next `-----BEGIN`. Without that, every unclosed
  // header re-scanned up to 64 KiB, so a string of N headers and no END cost
  // N x 64 KiB: seconds in a hook that runs synchronously.
  rule(
    'Private Key Block',
    'critical',
    /-----BEGIN[^\n-]{0,40}PRIVATE KEY[^\n-]{0,10}-----(?:(?!-----BEGIN)[\s\S]){20,65536}?-----END[^\n-]{0,40}PRIVATE KEY[^\n-]{0,10}-----/g,
    0,
    { source: 'betterleaks:private-key' },
  ),
  // A key cut off before its END line: `head -4 id_rsa`, a log that truncates,
  // a service-account JSON with `\n` escapes. The trailing lookahead refuses
  // when another key line or the END marker follows (past a PGP `=XXXX`
  // checksum line), so a whole block is left to the rule above instead of
  // being matched twice. From
  // claude-code-redact's private-key-truncated rule (MIT).
  rule(
    'Private Key (truncated)',
    'critical',
    /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----[ \t]{0,16}(?:(?:\r?\n|\\r\\n|\\n)[ \t]{0,16}[A-Za-z][A-Za-z0-9-]{0,63}:[ \t][^\r\n\\]{0,256}){0,8}(?:(?:\r?\n|\\r\\n|\\n)[ \t]{0,16}(?=\r?\n|\\r\\n|\\n))?(?:(?:\r?\n|\\r\\n|\\n)[ \t]{0,16}[A-Za-z0-9+/=]{16,128}){2,2048}(?![A-Za-z0-9+/=])(?!(?:\r?\n|\\r\\n|\\n)[ \t]{0,16}(?:(?:=[A-Za-z0-9+/]{4}(?:\r?\n|\\r\\n|\\n)[ \t]{0,16})?-----END|[A-Za-z0-9+/=]{16,128}(?![A-Za-z0-9+/=])))/g,
  ),
  // Every JWT segment is base64url of a JSON object, so it opens `eyJ`: the fake
  // keeps all three. A segment stops at the next `eyJ`, so a run like
  // `eyJeyJeyJ…` fails each attempt in a few characters instead of scanning to
  // its end, which was quadratic. A JWT glued to a letter or digit still matches.
  rule('JWT Token', 'high', /eyJ(?:(?!eyJ)[a-zA-Z0-9_\-=]){9,}\.eyJ(?:(?!eyJ)[a-zA-Z0-9_\-=]){9,}\.[a-zA-Z0-9_\-=]{10,}/g),
  // `alg: none` leaves the signature empty, so the token ends in its second dot.
  rule('JWT Token', 'high', /eyJ(?:(?!eyJ)[a-zA-Z0-9_\-=]){9,}\.eyJ(?:(?!eyJ)[a-zA-Z0-9_\-=]){9,}\.(?![a-zA-Z0-9_\-=])/g),
  // A header written with a space (`{ "alg"`) opens `eyA`, not `eyJ`. The old rule
  // masked it, so it stays, last. It keeps a left edge: `ey` is two characters,
  // so `ey` repeated would otherwise start a scan at every second one.
  rule('JWT Token', 'high', /ey(?<![A-Za-z0-9_=-]ey)[a-zA-Z0-9_\-=]{10,}\.ey[a-zA-Z0-9_\-=]{10,}\.[a-zA-Z0-9_\-=]{10,}/g),
  rule('JWT Base64', 'critical', /\bZXlK(?:(?:aGJHY2lPaU)|(?:aGNIVWlPaU)|(?:aGNIWWlPaU)|(?:aGRXUWlPaU)|(?:aU5qUWlP)|(?:amNtbDBJanBi)|(?:amRIa2lPaU)|(?:bGNHc2lPbn)|(?:bGJtTWlPaU)|(?:cWEzVWlPaU)|(?:cWQyc2lPb)|(?:cGMzTWlPaU)|(?:cGRpSTZJ)|(?:cmFXUWlP)|(?:clpYbGZiM0J6SWpwY)|(?:cmRIa2lPaUp)|(?:dWIyNWpaU0k2)|(?:d01tTWlP)|(?:d01uTWlPaU)|(?:d2NIUWlPaU)|(?:emRXSWlPaU)|(?:emRuUWlP)|(?:MFlXY2lPaU)|(?:MGVYQWlPaUp)|(?:MWNtd2l)|(?:MWMyVWlPaUp)|(?:MlpYSWlPaU)|(?:MlpYSnphVzl1SWpv)|(?:NElqb2)|(?:NE5XTWlP)|(?:NE5YUWlPaU)|(?:NE5YUWpVekkxTmlJNkl)|(?:NE5YVWlPaU)|(?:NmFYQWlPaU))[a-zA-Z0-9/\\_+\-]{40,}={0,2}/g, 0, { source: 'betterleaks:jwt-base64' }),
  rule('Extended Private Key', 'critical', /[xyzt]prv[1-9A-HJ-NP-Za-km-z]{107,108}/g),
  rule('Ethereum Private Key', 'critical', /0x[0-9a-f]{64}/g),
  // Guarded on both sides: unanchored it fired inside a version string and
  // any longer run of digits and dashes.
  rule('Social Security Number', 'low', /(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])/g),
  rule(
    'Google OAuth Client ID',
    'medium',
    /[0-9]{6,}-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com/g,
  ),
  rule('Twilio Account SID', 'medium', /AC[a-f0-9]{32}/g),
]

/**
 * The shapes that several vendors share and the contexts that take whatever sits
 * after a secret-looking name. They sit last in `RULES`: a value a vendor rule also finds is then reported
 * under the vendor, not under `Secret Field`. Only the label changes.
 */
export const genericRules: Rule[] = [
  // The sk_live_ head is shared: Clerk, WorkOS and Highnote keys carry it, so their rules go first.
  rule('Stripe Key', 'critical', /(?<![A-Za-z0-9])[sr]k[-_](?:live|test|prod)[-_][a-zA-Z0-9]{20,}/g, 0, { source: 'betterleaks:stripe-access-token' }),
  rule(
    'Credential in URL',
    'high',
    /(?:^|[?&;])\s*(?:password|passwd|secret|access_token|token|auth|apikey|api_key|api-key)\s*=\s*([^\s&]{4,})/gm,
    1,
  ),
  // A signed URL (Azure SAS, S3, GCS, a CDN) is a bearer credential until it
  // expires. 16 characters keeps `?signature=ordinary-text` readable; the cap
  // keeps the deny checks, which are not linear, off a megabyte of text.
  rule(
    'URL Signature',
    'high',
    /(?:^|[?&;])\s*(?:sig|signature|x-amz-signature|x-goog-signature|x-amz-security-token)\s*=\s*([^\s&]{16,1024})/gim,
    1,
  ),
  // The password inside a connection string: postgres://user:PASSWORD@host.
  // Group 2 alone is masked, so the DSN stays a valid DSN.
  // The user may be empty, as in `redis://:PASSWORD@host`; claude-code-redact's
  // fixtures caught that gap.
  rule(
    'Connection String Password',
    'critical',
    /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s/@:]{0,80}:([^\s/@]{3,200})@/gi,
    1,
  ),
  // `Authorization: Bearer <token>`, whatever vendor minted the token, and the
  // `Basic` and `Token` schemes beside it, bare or as a quoted JSON key. Group
  // 1 alone is masked, so the header keeps its shape. Widened from
  // claude-code-redact's auth-header rule (MIT).
  rule(
    'Authorization Header',
    'high',
    /Authorization["']?\s*[:=]\s*["']?(?:Bearer|Basic|Token)[ \t]+([A-Za-z0-9._~+/=-]{8,})/gi,
    1,
  ),
  // The separator before the secret word is optional, so `PGPASSWORD`,
  // `MYSQL_PWD` and a bare `PASSWORD` match. The lookbehind starts a name at a
  // word edge, not inside an upper-case run: without it every capital of a long
  // run began a new attempt that scanned to the end of the run.
  rule(
    'Environment Variable Secret',
    'high',
    /(?<![A-Z0-9])(?=[A-Z0-9_-]{0,60}\s*=)(?:[A-Z][A-Z0-9]*[_-]?)?(?:SECRET(?:[_-]ACCESS)?[_-]?KEY|SECRET|PASSWORD|PASSWD|PWD|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY)\s*=\s*(?!\$\{[^}\s]*\}\\[nrt](?:["'`\s]|$|[A-Za-z_][\w-]*=))(\S{8,})/g,
    1,
  ),
  // A secret-named field and its value: `"password": "v"`, `apiKey = 'v'`,
  // `STRIPE_API_KEY: "v"`, `key := "v"`, `secret: v`, `x-api-key: v`, `X-Auth-Token: v`,
  // in JSON, YAML, TOML, a dict, a header or code. Group 1 only. The value may sit
  // in quotes, plain or backslash-escaped, but it cannot hold `:` or a bracket, so
  // `password = input()` and `token: Token` never get this far; what else it must
  // refuse (`required|min:8`, `process.env.X`) is in deny.ts.
  rule(
    'Secret Field',
    'high',
    new RegExp(SECRET_NAME + String.raw`(?::=|=>|[:=])[ \t]*(?:\\{1,3})?["'\x60]?(?![,;])` + bareValue(8, true), 'g'),
    1,
  ),
  // `--token v`, `--password=v`, `--api-key v`, `--client-secret v`. The `--` is the gate.
  rule(
    'Secret Flag',
    'high',
    new RegExp(
      String.raw`(?<![\w-])--(?:[a-z][a-z0-9-]{0,24}-)?(?:password|passwd|token|secret|api-?key|access-?key|private-?key|credential)(?:=|[ \t]+)(?!--)["']?` +
        bareValue(8),
      'g',
    ),
    1,
  ),
  // `curl -u user:pass` and `--user user:pass`: only the password is masked.
  rule(
    'Basic Auth Flag',
    'high',
    /(?<=^|\s)(?:-u|--user)[ \t=]+["']?[^\s:"']{1,64}:([^\s"'\\<>]{6,512})(?![^\s"'\\])/gm,
    1,
  ),
  // A hash is still a password: crackable offline. Only the modular-crypt
  // shapes count, so `password_hash: "bcrypt"` stays readable.
  rule(
    'Password Hash',
    'high',
    /(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]{0,30}?passw(?:or)?d[_-]?hash[\\"']{0,3}[ \t]*[:=][ \t]*[\\"']{0,3}(\$(?:2[abxy]|argon2(?:id|i|d)|pbkdf2[\w-]{0,12}|scrypt|[156])\$[^\s"'\\]{20,})/gi,
    1,
  ),
]
