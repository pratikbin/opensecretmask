// Fabricated credentials only. Shared by offline checks and the live runner;
// complete fixture values are generated, never printed by either checker.
export type PatternCase = { name: string; rule: string; value: string; text: string; prefix?: string }

export function patternFixtures(seed = 7): PatternCase[] {
  const rnd = (n: number, alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789') => {
    let value = ''
    for (let i = 0; i < n; i++) {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0
      value += alphabet[seed % alphabet.length]
    }
    return value
  }
  const hex = (n: number) => rnd(n, '0123456789abcdef')
  const uuid = () => `${hex(8)}-${hex(4)}-${hex(4)}-${hex(4)}-${hex(12)}`
  const cases: PatternCase[] = []
  const bare = (rule: string, prefix: string, body: string, name = rule) => {
    const value = prefix + body
    cases.push({ name, rule, value, text: value, prefix })
  }

  bare('OpenRouter API Key', 'sk-or-v1-', hex(64))
  bare('OpenAI Admin Key', 'sk-admin-', rnd(40) + '_-' + rnd(40))
  bare('OpenAI Service Key', 'sk-svcacct-', rnd(20) + '_' + rnd(30), 'OpenAI service underscore')
  bare('Langfuse Secret Key', 'sk-lf-', uuid())
  for (const prefix of ['tvly-', 'tvly-dev-', 'tvly-prod-']) bare('Tavily API Key', 'tvly-', prefix.slice(5) + rnd(32), prefix)
  bare('Firecrawl API Key', 'fc-', hex(32))
  bare('E2B API Key', 'e2b_', hex(40))
  for (const [kind, label] of [
    ['api', 'API Token'], ['auth', 'Auth Key'], ['client', 'OAuth Client Secret'],
    ['scim', 'SCIM Key'], ['webhook', 'Webhook Key'],
  ]) bare(`Tailscale ${label}`, `tskey-${kind}-`, rnd(10) + '-' + rnd(48))
  bare('Fly.io OAuth Token', 'fo1_', rnd(43))
  for (const [prefix, label] of [['fm1a_', 'Access'], ['fm1r_', 'Refresh'], ['fm2_', 'Macaroon']])
    bare(`Fly.io ${label} Token`, prefix!, rnd(100) + '+/==')
  bare('Azure DevOps PAT', '', rnd(75) + 'AZDO' + rnd(5))
  for (const [prefix, kind] of [['squ_', 'User'], ['sqp_', 'Project'], ['sqa_', 'Global']])
    bare(`SonarQube ${kind} Token`, prefix!, hex(40))
  for (const [prefix, kind] of [['pat.', 'Personal'], ['sat.', 'Service']])
    bare(`Harness ${kind} Token`, prefix!, rnd(22) + '.' + rnd(24) + '.' + rnd(20))
  for (const [prefix, kind] of [
    ['bkct_', 'Cluster'], ['bkar_', 'Registration'], ['bkaa_', 'Agent Session'],
    ['bkaj_', 'Agent Job'], ['bkjat_', 'Job Acquisition'],
  ]) bare(`Buildkite ${kind} Token`, prefix!, rnd(73))
  bare('GitLab PAT', 'glpat-', rnd(50) + '.' + hex(9), 'GitLab routable PAT')
  bare('GitLab Runner Authentication Token', 'glrt-', 't1_' + rnd(50) + '.' + hex(9), 'GitLab routable runner')

  // Vendor formats mined from agent transcripts (PATTERNS.md); values are generated.
  const urlsafe = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-'
  bare('Aiven Service Password', 'AVNS_', rnd(19, urlsafe))
  bare('sba_ Token', 'sba_', hex(40))
  bare('DeepSeek API Key', 'sk-', hex(32))
  bare('Resend API Key', 're_', rnd(8) + '_' + rnd(24))
  bare('FC API Key', 'skp_sb_', rnd(43, urlsafe), 'FC skp_sb_ key')
  bare('Composio API Key', 'ak_', rnd(19) + '7')
  bare('absec_ App Secret', 'absec_', rnd(32))
  bare('Telegram Bot Token', '', String(100000000 + (seed % 900000000)) + ':' + rnd(35, urlsafe))
  bare('HashiCorp Vault Token', 'hvs.', rnd(60) + '_' + rnd(10) + '-' + rnd(20), 'Vault token with _ and -')
  for (const type of ['api03', 'admin01', 'oat01', 'ort01', 'sid01'])
    bare('Anthropic API Key', 'sk-ant-' + type + '-', rnd(80, urlsafe), 'Anthropic ' + type)
  bare('JWT Token', 'eyJ', rnd(20) + '.eyJ' + rnd(30) + '.' + rnd(30))
  // Context rules: the value is what must be masked, the text is what carries it.
  const field = (name: string, rule: string, value: string, text: (v: string) => string) =>
    cases.push({ name, rule, value, text: text(value) })
  const key = () => rnd(21) + 'aZ9'
  const word = 'PASS' + 'WORD'
  field('JSON password', 'Secret Field', key(), (v) => '{"password": "' + v + '"}')
  field('JSON env-style key', 'Secret Field', key(), (v) => '{"STRIPE_API_KEY": "' + v + '"}')
  field('code client_secret', 'Secret Field', key(), (v) => "client_secret = '" + v + "'")
  field('YAML token', 'Secret Field', key(), (v) => 'token: ' + v)
  field('x-api-key header', 'Secret Field', key(), (v) => 'x-api-key: ' + v)
  field('X-Auth-Token header', 'Secret Field', key(), (v) => 'X-Auth-Token: ' + v)
  field('PG password', 'Environment Variable Secret', key(), (v) => 'PG' + word + '=' + v)
  field('MYSQL_PWD', 'Environment Variable Secret', key(), (v) => 'MYSQL_PWD=' + v)
  field('--token flag', 'Secret Flag', key(), (v) => 'cli --token ' + v)
  field('--password= flag', 'Secret Flag', key(), (v) => 'cli --password=' + v)
  field('curl -u', 'Basic Auth Flag', rnd(14) + 'q9', (v) => 'curl -u admin:' + v + ' https://api.test')
  field('SAS signature', 'URL Signature', rnd(43, urlsafe) + '%3D', (v) => 'https://files.test/b?sv=2024&sig=' + v)
  field('bcrypt hash', 'Password Hash', '$2b$12$' + rnd(53, './' + urlsafe), (v) => 'password_hash: "' + v + '"')

  return cases
}

export const patternDecoys = [
  // Preserve existing treatment of ambiguous fields; do not widen the scanner.
  '{"apiKey": process.env.SERVICE_KEY}',
  '{"clientSecret":"configurationValueNotACredential"}',
  '<add key="ClearTextPassword" value="configuration value" />',
  'client_credential: "aB18Q~' + 'x'.repeat(34) + '"',
  'commit ' + '9f2c1e7b3d5a8c04e6f1b2d39c7e5a10aaaa1111',
  'request_id 550e8400-e29b-41d4-a716-446655440000',
  'port: 3000', 'mode: development', 'api_key: ${SERVICE_KEY}',
  'client_secret: <your-client-secret>', 'password: op://vault/item/password',
  'api_key: your_api_key_here', 'password: process.env.DB_PASSWORD',
  'password: import.meta.env.DB_PASSWORD', 'api_key: "pk_live_' + 'a'.repeat(32) + '"',
  'api_key: "pk-lf-550e8400-e29b-41d4-a716-446655440000"',
  'client_id: 550e8400-e29b-41d4-a716-446655440000',
  'public_key: ssh-ed25519 ' + 'A'.repeat(48),
  '_authToken=${NPM_TOKEN}', '--password <password>', 'x-api-key: YOUR_API_KEY',
  'https://example.org/?signature=ordinary-text', 'sk-or-v1-short', 'sk-admin-docs',
  'sk-lf-not-a-uuid', 'tvly-dev-YOUR_API_KEY', 'fc-not-a-key', 'e2b_code_interpreter',
  'squ_docs', 'sqp_short', 'sqa_example', 'pat.docs.example', 'sat.docs.example',
  'bkct_example', 'bkar_example', 'bkaa_example', 'bkaj_example', 'bkjat_example',
  'fo1_short', 'fm1a_example', 'fm1r_example', 'fm2_example',
  'tskey-api-xxxxxxxxxx', 'tskey-auth-xxxxxxxxxx', 'tskey-client-xxxxxxxxxx',
  'tskey-scim-xxxxxxxxxx', 'tskey-webhook-xxxxxxxxxx',
  // Context rules: names that contain a secret word and are not secrets, and
  // values that sit under a secret name and are not secrets.
  'password: string', 'token: Token', 'secret = getSecret()', 'password = input()',
  'apiKey: process.env.SERVICE_KEY', '"password": "required|min:8"', 'max_tokens: 4096',
  'total_tokens: 1234567890', 'input_tokens: 12345678', 'token_count: 123456789',
  'tokenizer: "bert-base-uncased"', 'secret_name: "my-db-credentials"', 'secretKeyRef: {name: db}',
  'keyboard: "layout-us-intl-2"', 'monkey: "business-banana-1"', 'passwordless: "enabled-by-default"',
  'password: "{{ vault_db_pw }}"', 'password: null', 'password: "REDACTED"', 'password: "changeme"',
  'password: "************"', 'api_key: "sk-ant-abcd..."', 'password: "hello-world-app"',
  'secret: "myApplicationSecretName"', 'password: /etc/app/secrets/db_password',
  'token: https://example.com/oauth/token', 'secret: this.config.secretKey', 'token: data?.items.apiKey',
  'cli --password-stdin', 'cli --token-file ./token.txt', 'curl -u <user:password> https://api.test',
  'curl -u admin:$ADMIN_PASS https://api.test', 'password_hash: "bcrypt"',
  // Vendor formats: a prefix alone, a neighbour word, a wrong length.
  'break_aB3dE5gH7jK9mN1pQ2rS', 'task_aB3dE5gH7jK9mN1pQ2rS', 'ak_some_snake_case_name',
  'my-ak_aB3dE5gH7jK9mN1pQ2rS', 'AVNS_short', 'xAVNS_aB3dE5gH7jK9mN1pQ2r', 're_short_value',
  'sk-0123456789abcdef', 'task-0123456789abcdef0123456789abcdef', 'sba_short',
  '1234567:aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zAbCd', '123456789:aB3dE5gH7jK9mN1pQ2rS',
  'hvs.short', 'skp_sb_short', 'absec_short',
  '123456789:abcdefghijklmnopqrstuvwxyzabcdefghi',
  // A dotted accessor is code under the URL rule, a hyphenated name may end in a number.
  'token = config.auth.token', 'password = settings.db.password', 'secret = options.client.secret',
  'auth = request.headers.auth', 'apikey = app.cfg.apikey',
  'password: pg-main-replica-2', 'password: pg-main-replica-3', 'secret: redis-cache-eu-1',
  'token: kafka-broker-east-12', 'api_key: db-primary-standby-7',
]
