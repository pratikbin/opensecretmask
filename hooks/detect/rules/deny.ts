// What a captured value must NOT be, declared the way a rule is declared.
//
// Whole-value rules treat `sk-ant-…` as a credential by construction and
// need no second opinion. Capture-group rules match a CONTEXT and take
// whatever follows — `SERVICE_TOKEN=(\S{8,})` cannot know what sits to its
// right. That wildcard is the price of catching a credential with no vendor
// shape, such as a Postgres password, and it is where every false positive
// came from: `${DB_PASSWORD}`, `[MASKED-0001]`, a bare UUID, a printf format
// string, and this repository's own regex source read back out of a file.
//
// These lived as private constants in `suppress.ts`, which made the codebase
// asymmetric: what counts as a credential was declared in `rules/`, what
// obviously is not was buried a directory away. Both halves are here now.
// Excluding a class costs one line, the same as including one.
//
// Order does not matter: the first match wins and they all mean "not a
// credential". Never give one the `g` flag — `test()` on a global regex
// carries `lastIndex` between calls and starts skipping matches.

/** One shape a capture-group rule must refuse. */
export type Deny = {
  name: string
  re: RegExp
  why: string
  /** Applies to the field rules only: it would refuse values another rule means to mask. */
  field?: true
  /** Applies to this one rule only: its wildcard meets a shape the others never see. */
  only?: readonly string[]
  /**
   * Applies only to a rule whose capture can match whatever follows its context.
   * A vendor rule with a closed body (`[0-9a-f]{8}-…` after `heroku`) takes its
   * evidence from the vendor, so a shape that is merely an identifier elsewhere
   * is the credential there.
   */
  wildcard?: true
}

export const deny = (name: string, re: RegExp, why: string): Deny => ({ name, re, why })

/**
 * The rules that take whatever follows a secret-looking NAME, in any file type.
 * Their wildcard meets code and prose, so they get the extra denials below. The
 * older rules are left out on purpose: `Filler` and `Words joined` refuse values
 * a connection string or an `API_KEY=` line really does carry.
 */
export const FIELD_RULES: ReadonlySet<string> = new Set([
  'Secret Field',
  'Secret Flag',
  'Basic Auth Flag',
  'URL Signature',
])

const field = (name: string, re: RegExp, why: string): Deny => ({ name, re, why, field: true })
/** The rules that take a value after a secret-looking name, where the value may be code reading the secret. */
const CODE_READERS = [...FIELD_RULES, 'Credential in URL']

const wildcard = (name: string, re: RegExp, why: string): Deny => ({ name, re, why, wildcard: true })

const only = (rules: readonly string[], name: string, re: RegExp, why: string): Deny => ({ name, re, why, only: rules })

export const denyRules: readonly Deny[] = [
  deny(
    'Variable reference',
    /^(?:\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%)$/,
    'names the secret rather than being it: $KEY, ${KEY}, %KEY%',
  ),
  deny(
    'Bracketed placeholder',
    /^(?:<[^>]*>|\{\{[^}]*\}\}|\[[^\]]*\])$/,
    'a slot in documentation or a template: <your-key>, {{KEY}}, [MASKED-0001]',
  ),
  // Two patterns rather than one with `i`: a case-insensitive `[A-Z]` class
  // matches any letter, which suppressed every lowercase bearer token.
  deny(
    'Shouted placeholder',
    /^(?:[A-Z][A-Z_-]{2,}|x{3,}|\*{3,}|\.{3,})$/,
    'the word standing in for the value in a documented example',
  ),
  deny(
    'Documentation word',
    /^(?:changeme|your[_-]?\w*|example\w*|redacted|dummy|placeholder|sample)$/i,
    'says outright that it is not a real credential',
  ),
  deny(
    'Regex syntax',
    /\\[bdswBDSW]|\[\^|\(\?:|\{\d+,\d*\}|\\\//,
    'a pattern, which arrives whenever a rule file is read aloud',
  ),
  // `op://vault/item/field`, `vault://…`, `https://…`: a locator for the
  // credential, not the credential. A DSN that carries one inline has an `@`
  // before the host, and `Connection String Password` masks that group on its
  // own, so requiring no `@` anywhere keeps the two apart.
  deny(
    'Secret reference',
    /^[a-z][a-z0-9+.-]{1,20}:\/\/[^\s@]*$/i,
    'points at where the secret lives: op://vault/item/field',
  ),
  wildcard(
    'UUID',
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
    'an identifier, and a session id under a credential name is still an id',
  ),
  // `\S{8,}` does not stop at a second assignment glued on with no whitespace
  // — a compact debug dump or a joined log line reads as one token. The
  // session store held `ARTIFACT_TOKEN=oss://bucket/path` captured whole under
  // an unrelated `API_KEY=`, which `Secret reference` above cannot catch: that
  // rule requires the ENTIRE value to be a bare locator, and this one is a
  // second name glued to the front of one. The vocabulary matches
  // `env.ts`'s `SECRETISH` and the builtin `Environment Variable Secret` rule.
  deny(
    'Chained assignment',
    /^[A-Za-z][A-Za-z0-9]*[_-](?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|CREDENTIAL|PRIVATE|AUTH|DSN|SALT|SIGNATURE|CERT)[A-Za-z0-9_-]*\s*=/i,
    'a second NAME=value swallowed whole, not the value the first name pointed at',
  ),
  // The field rules take a value after any secret-named key, in code and in
  // config alike. Each line below is a thing that sits there and is not a secret.
  only(
    CODE_READERS,
    'Code lookup',
    /^(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|System\.getenv|Deno\.env|ENV|env)(?:[.[]|$)/,
    'reads the secret from the environment: process.env.KEY, os.environ[KEY]',
  ),
  only(
    CODE_READERS,
    'Call expression',
    /^[A-Za-z_][\w$.]*\(\)?$/,
    'a function that returns the secret: getSecret(), input()',
  ),
  deny(
    'Template expression',
    /^[$#%]?\{.*\}$|^<%.*%>$/,
    'a template slot: ${{ secrets.KEY }}, #{key}, {Key}, <%= key %>',
  ),
  field('Filler', /(.)\1{9,}/, 'one character repeated, which is a placeholder and never a key'),
  deny('Command substitution', /^`|^\$\(/, 'a command that prints the secret: `cat key`, $(pass show x)'),
  field('HTML-escaped bracket', /^&(?:lt|#60|#x3c);/i, 'an escaped <placeholder> from a page or a markdown dump'),
  field('ARN', /^arn:/, 'names an AWS resource: arn:aws:iam::aws:policy/Name'),
  field(
    'Public key prefix',
    /^(?:pk_(?:live|test)_|pk-lf-|phc_)/,
    'a publishable key, public by design, even under a secret-looking name',
  ),
  field(
    'Masked or truncated',
    /^[\s\S]{0,200}?(?:\*{3}|\.{3}|…|•{3}|x{8}|redacted)/i,
    'a value someone already hid or cut short: sk-ant-abc..., ********',
  ),
  field(
    'Plain keyword',
    /^(?:undefined|null|nil|none|true|false|required|optional|nullable|password|passwd|secret|token|username|string|default|empty|unset|hidden|masked|disabled|enabled)$/i,
    'a type, a flag or a field name standing where a value would be',
  ),
  field(
    'Validation rule',
    /^[a-z_]+(?::[\w,.-]+)?(?:\|[a-z_]+(?::[\w,.-]+)?)+$/i,
    'a form-validation string, not a password: required|min:8',
  ),
  field(
    'Words joined',
    /^[#.:@/]?(?:[A-Za-z][a-z]{2,}[-_.])+[A-Za-z][a-z]{2,}$|^[A-Za-z][a-z]{1,}(?:[A-Z]+[a-z]{2,})+$/,
    'a slug, a selector, a domain or a code name: my-secret-name, #add-password, getSecretValue',
  ),
  field(
    'Relative path',
    /^[a-z][a-z0-9._-]*(?:\/[a-z][a-z0-9._#:-]*)+$/,
    'a route or a file under a directory: cms/sites/passwords#edit',
  ),
  field(
    'Versioned name',
    /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*-v?\d+\.\d+(?:\.\d+)*(?:[-.]\w+)*$/,
    'a package and its version: jjwt-jackson-0.11.2',
  ),
  field(
    'File path',
    /^(?:\.{1,2}|~)?\/(?:[\w.@-]+\/)+[\w.@-]*$|^[A-Za-z]:[\\/]/,
    'where the secret is kept, not the secret: /etc/app/token, ~/.config/key',
  ),
  field(
    'Dotted words',
    /^\.?[A-Za-z_]+(?:\??\.[A-Za-z_]+)+$/,
    'a property chain, not a token: data?.items.apiKey',
  ),
  field('Glued assignment', /^[A-Za-z_][\w.-]{0,40}=[^=]/, 'a second name=value, since base64 only ends in ='),
  field('PEM marker', /^-----/, 'the header of a key block, which the private-key rules mask whole'),
  field(
    'Dotted accessor',
    /^(?:this|self|req|ctx|config|cfg|settings|options|opts|props|state|secrets?|vars?|args?|params?|data|user|session|request|response|headers)\.[A-Za-z_$][\w$.]*$/i,
    'reads the secret from an object: this.secretKey, config.api.token',
  ),
  field(
    'Hyphenated name',
    /^[a-z][a-z0-9]+(?:[-_.][a-z0-9]{2,}){2,}$|^[a-z][a-z0-9]+(?:[-_.][a-z0-9]{2,})+[-_.]\d{1,3}$/,
    'a resource or release name in lower case: pg-main-replica-2, my_app_v2_prod',
  ),
  only(
    ['Credential in URL'],
    'Property accessor',
    /^(?!.*\d\d)[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$/,
    'code that reads the value, not the value: config.auth.token',
  ),
  field('Low variety', /^(?=.{0,64}$)(?!(?:.*?(.)(?!.*\1)){6})/s, 'under six different characters, which no generated key has'),
  field(
    'Environment variable name',
    /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/,
    'names the variable that holds the secret: GITHUB_TOKEN',
  ),
]

/**
 * Deliberately absent: plain hex and digit runs.
 *
 * Under an explicit `API_KEY=` the name is the evidence, and a 32-hex value
 * there is usually the real thing. The entropy layer suppresses them, because
 * a bare 40-hex run in prose is a git SHA — but that is a different question,
 * asked of a different candidate, and it lives in `suppress.ts`.
 */
