// The judgements classify.ts cannot derive from a regex: what a value IS, and
// which osm file a vendor belongs in. Data, so a reviewer can argue with a line.
//
// Value (plan R3): skipReport is upstream's REPORTING policy, not secret status.
// AWS secret access keys and Alibaba STS tokens are skipReport companions and
// are secrets. A client ID, account ID, username, host or publishable key is
// not, whatever its confidence.

import type { Family, Value } from './lib'

/** Rules whose value is not a secret, each with the reason a reviewer can check. */
export const NOT_SECRET: Record<string, [Exclude<Value, 'secret'>, string]> = {
  'adobe-client-secret-identifier': ['identifier', 'Adobe client ID, the public half of a client ID and secret pair'],
  'aikido-client-id': ['identifier', 'OAuth client ID'],
  'algolia-application-id': ['identifier', 'Algolia application ID, printed in every search URL'],
  'alibaba-access-key-id': ['identifier', 'AccessKey ID is the identifying half of the pair, like AWS AKIA'],
  'alibaba-sts-access-key-id': ['identifier', 'STS AccessKey ID is the identifying half of the pair'],
  'artifactory-jfrog-url': ['identifier', 'a host name'],
  'asana-client-id': ['identifier', 'OAuth client ID'],
  'auth0-client-id.1': ['identifier', 'OAuth client ID'],
  'auth0-domain.1': ['identifier', 'tenant domain'],
  'aws-access-token': ['identifier', 'AWS access key ID (AKIA…) names the key; the secret access key is the credential'],
  'azure-client-id': ['identifier', 'application (client) ID, a UUID'],
  'azure-storage-account-name': ['identifier', 'storage account name, part of every blob URL'],
  'azure-tenant-id': ['identifier', 'directory (tenant) ID, a UUID'],
  'bitbucket-client-id': ['identifier', 'OAuth consumer key'],
  'browserstack-username.1': ['identifier', 'a username'],
  'canva-client-id': ['identifier', 'OAuth client ID'],
  'clickhouse-cloud-key-id': ['identifier', 'key ID, the public half of a key ID and secret pair'],
  'upstash-developer-api-key.1': ['other', 'the expected value is the whole email:key pair; the email is not a secret, and the key is masked by the Basic Auth and header context rules'],
  'dropbox-api-token-identifier': ['identifier', 'Dropbox app key, the public half of an app key and app secret pair'],
  'cloudflare-account-id.1': ['identifier', 'account ID, shown in dashboard URLs'],
  'cloudinary-api-key': ['identifier', 'a 15-digit API key that signs nothing without the API secret; upstream marks it a companion'],
  'cloudinary-cloud-name': ['identifier', 'cloud name, part of every asset URL'],
  'configcat-sdk-key': ['public', 'SDK keys are read-only and ship inside client apps'],
  'configcat-sdk-key-extended': ['public', 'SDK keys are read-only and ship inside client apps'],
  'contentful-delivery-api-token-identifier': ['identifier', 'Contentful space ID'],
  'cypress-project-id': ['identifier', 'project ID, committed in cypress.config'],
  'discord-client-id': ['identifier', 'application ID, public'],
  'dockerhub-personal-access-token-identifier': ['identifier', 'a Docker Hub username'],
  'ebay-client-id': ['identifier', 'OAuth client ID (App ID)'],
  'generic-username': ['identifier', 'a username-like value'],
  'github-app-client-id': ['identifier', 'GitHub OAuth/App client ID, public'],
  'github-legacy-oauth-client-id': ['identifier', 'OAuth client ID, public'],
  'langfuse-public-key.1': ['public', 'Langfuse public key (pk-lf-), sent from browsers by design'],
  'lark-app-id': ['identifier', 'application ID'],
  'linkedin-client-id': ['identifier', 'OAuth client ID'],
  'looker-client-id': ['identifier', 'API client ID, the public half of a client ID and secret pair'],
  'mailgun-pub-key': ['public', 'public validation key, safe to embed in forms'],
  'mapbox-api-token': ['public', 'pk. tokens are public and ship in every web map'],
  'messagebird-client-id': ['identifier', 'client ID'],
  'miro-client-id': ['identifier', 'OAuth client ID'],
  'mongodb-atlas-service-account-id': ['identifier', 'service account client ID'],
  'mux-access-token-id.1': ['identifier', 'access token ID, the public half of an ID and secret pair'],
  'new-relic-browser-api-token': ['public', 'NRJS- browser tokens are embedded in page JavaScript'],
  'new-relic-user-api-id': ['identifier', 'user API ID, not the key'],
  'octopus-deploy-api-key-identifier': ['identifier', 'a hostname under octopus.app'],
  'ovh-application-key': ['identifier', 'application key, sent in the clear on every API request'],
  'ovh-consumer-key': ['identifier', 'consumer key, an authorisation handle; signing needs the application secret'],
  'paypal-client-id.1': ['identifier', 'OAuth client ID'],
  'planetscale-id': ['identifier', 'service token ID'],
  'plaid-client-id': ['identifier', 'client ID, the public half of a client ID and secret pair'],
  'plivo-auth-id': ['identifier', 'auth ID (MA…), the account identifier'],
  'polymarket-address': ['public', 'an on-chain wallet address'],
  'ramp-client-id': ['identifier', 'OAuth client ID'],
  'razorpay-key-id.1': ['identifier', 'key ID (rzp_), the public half of a key ID and secret pair'],
  'salesforce-instance-url.1': ['identifier', 'an instance host name'],
  'sendbird-access-id': ['identifier', 'application ID'],
  'snowflake-account-host.1': ['identifier', 'an account host name'],
  'sumologic-access-id': ['identifier', 'access ID, the public half of an ID and key pair'],
  'supabase-project-url': ['identifier', 'a project URL'],
  'tableau-personal-access-token-name.1': ['identifier', 'a token name, not its value'],
  'tableau-server-host.1': ['identifier', 'a server host name'],
  'upstash-redis-rest-url.1': ['identifier', 'a REST URL without its token'],
  'upstash-vector-rest-url.1': ['identifier', 'a REST URL without its token'],
  'wiz-client-id.1': ['identifier', 'OAuth client ID'],
  'zoho-client-id.1': ['identifier', 'OAuth client ID'],
  'zoom-client-id': ['identifier', 'OAuth client ID'],
}

/** Judgement calls on a value that IS a secret but where the rule needs a warning. */
export const SECRET_NOTES: Record<string, string> = {
  'aws-secret-access-key': 'skipReport upstream only because it reports with the key ID; the value is a secret (R3)',
  'alibaba-sts-security-token': 'skipReport upstream only because it reports with the key pair; the token is a secret (R3)',
  'exoscale-api-secret': 'skipReport upstream only because it reports with the key; the secret is a secret (R3)',
  'polymarket-api-secret': 'skipReport upstream only because it reports with the key; the secret is a secret (R3)',
  'polymarket-passphrase': 'skipReport upstream only because it reports with the key; the passphrase signs requests (R3)',
  'midtrans-production-server-client-key': 'matches Mid-server- (secret) and Mid-client- (public); a port must keep only Mid-server-',
  'segment-public-api-token.1': 'named "public API" but it is a bearer token for the workspace',
  'twitter-api-key': 'consumer key; weakest of the Twitter secrets, kept because the key pair is masked together',
}

/** Rules that need a file path upstream and have a sibling that does not. */
export const PATH_BOUND: Record<string, string> = {
  'coveralls-repo-token-coveralls-yml': 'needs the .coveralls.yml path; coveralls-repo-token covers the same token without it',
  'nx-cloud-access-token-nx-json': 'needs the nx.json path; nx-cloud-access-token covers the same token without it',
  'hashicorp-tf-password': 'needs a .tf path; without it this is a bare password assignment, which osm Secret Field already owns',
  'nuget-config-password': 'needs a NuGet.config path; the XML shape alone is Secret Field territory',
  'freemius-secret-key': 'needs a .php path; the sk_ value inside a PHP array is covered by its prefix',
  'kubernetes-secret-yaml': 'needs a .yaml path and reads a whole manifest; not expressible as a single value',
}

/** Vendor slug → family. A rule belongs to the longest slug its id starts with. */
const SLUGS: Record<Family, string[]> = {
  llm: 'anthropic assemblyai aws-amazon-bedrock cartesia cerebras cohere composio cursor daytona deepgram deepseek devin e2b elevenlabs fal firecrawl gcp-gemini-api greptile groq huggingface jina-ai kagi kimi labelbox langchain langfuse lighton llama-cloud mem0 minimax mistral nvidia ollama openai openrouter perplexity pinecone privateai replicate retell stability-ai tavily togetherai upstage vercel-ai-gateway voyageai weights-and-biases xai zai zhipu brave proof unkey'.split(' '),
  cloud: 'apify cisco-meraki databricks deno doppler prefect rootly aikido aiven alibaba artifactory authress aws azure civo clickhouse cloudflare cloudsmith cockroachlabs confluent couchbase datadog datastax defined-networking digitalocean docker-swarm dynatrace elastic-cloud endorlabs exoscale fastly flyio gcp grafana hashicorp-tf heroku honeycomb ibm-cloud infomaniak influxdb infracost infura jumpcloud mongodb-atlas neon netlify new-relic okta openshift opsgenie ovh pagerduty planetscale pulumi render runpod scaleway scalingo scalr sentry snowflake snyk sumologic supabase tailscale temporal-cloud upcloud upstash vault vercel vultr wiz zuplo abuseipdb virustotal datagov 1password age'.split(' '),
  devtools: 'atlassian bitbucket bitrise browserstack buildkite circleci clojars codecov coveralls crates-io cypress docker dockerhub droneci figma harness ionic launchdarkly configcat devcycle mergify ngrok npm nuget nx octopus polar postman pypi readme rubygems sidekiq sonar sourcegraph sslmate thunderstore travisci tuist val-town hashicorp'.split(' '),
  chat: 'beamer discord disqus facebook flickr gitter instantly intercom klaviyo lark mailchimp mailersend mailgun mattermost messagebird microsoft-teams nylas onesignal pinterest plivo postmark resend sendbird sendgrid sendinblue slack telegram telnyx tumblr twilio twitch twitter zoom lichess'.split(' '),
  saas: 'adafruit dropbox frameio adobe airtable algolia amplitude apollo asaas asana auth0 bitly bittrex box calendly canadian-digital-service-notify canva checkout clerk clickup cloudinary coinbase contentful databento duffel easypost ebay endor etsy finicity finnhub flutterwave freemius freshbooks fullstory gocardless gumroad highnote hubspot hunter intra42 kraken kucoin linear linkedin lob looker mapbox maptiler maxmind mercury midtrans miro monday mux notion nytimes onfido openweather paddle paypal persona plaid polymarket posthog rainforest ramp rapidapi razorpay salesforce samsara searchapi segment settlemint shippo shopify square squarespace stripe tableau typeform weatherstack woocommerce workato workos xendit yandex zendesk zoho cal redirect-pizza wakatime'.split(' '),
  core: 'curl generic gitea github gitlab jwt kubernetes mongodb-connection pkcs12 private gcp-service-account'.split(' '),
}

const FAMILY_ENTRIES = (Object.entries(SLUGS) as [Family, string[]][])
  .flatMap(([family, slugs]) => slugs.map((slug) => [slug, family] as const))
  .sort((a, b) => b[0].length - a[0].length)

/** The destination family by vendor, or undefined when no slug fits (classify.ts then fails loudly). */
export function familyBySlug(id: string): Family | undefined {
  const base = id.replace(/\.\d+$/, '')
  return FAMILY_ENTRIES.find(([slug]) => base === slug || base.startsWith(`${slug}-`))?.[1]
}

/** osm rule names that match by context for any vendor. Catching a test is not coverage of the vendor. */
export const GENERIC_OSM = new Set([
  'Secret Field',
  'Secret Flag',
  'Basic Auth Flag',
  'Environment Variable Secret',
  'Authorization Header',
  'Credential in URL',
  'URL Signature',
  'Connection String Password',
  'Password Hash',
])
