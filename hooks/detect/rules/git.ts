import { rule, type Rule } from '../rule'

/**
 * GitLab token variants beyond the personal access token in `builtinRules`.
 * GitHub is already covered there by `gh[pousr]_` and `github_pat_`.
 */
export const gitRules: Rule[] = [
  rule('GitLab Pipeline Trigger Token', 'critical', /glptt-[0-9a-f]{40}/g, 0, { source: 'betterleaks:gitlab-ptt' }),
  rule('GitLab Runner Registration Token', 'critical', /GR1348941[0-9a-zA-Z_\-]{20}/g, 0, { minEntropy: 3, source: 'betterleaks:gitlab-rrt' }),
  rule('GitLab Feed Token', 'high', /glft-[0-9a-zA-Z_\-]{20}/g, 0, { source: 'betterleaks:gitlab-feed-token' }),
  rule('GitLab Incoming Mail Token', 'high', /glimt-[0-9a-zA-Z_\-]{25}/g, 0, { source: 'betterleaks:gitlab-incoming-mail-token' }),
  rule('GitLab Kubernetes Agent Token', 'critical', /glagent-[0-9a-zA-Z_\-]{50}/g, 0, { source: 'betterleaks:gitlab-kubernetes-agent-token' }),
  rule('GitLab CI/CD Job Token', 'critical', /glcbt-[0-9a-zA-Z_\-]{20,}/g, 0, { source: 'betterleaks:gitlab-cicd-job-token' }),
  rule('GitLab Deploy Token', 'critical', /gldt-[0-9a-zA-Z_\-]{20}/g, 0, { source: 'betterleaks:gitlab-deploy-token' }),
  rule('GitLab SCIM Token', 'critical', /glsoat-[0-9a-zA-Z_\-]{20,}/g, 0, { source: 'betterleaks:gitlab-scim-token' }),
  rule('GitLab OIDC Application Secret', 'critical', /gloas-[0-9a-zA-Z_\-]{64}/g, 0, { source: 'betterleaks:gitlab-oauth-app-secret' }),
  // Routable tokens include a tN_ discriminator and a dot-separated suffix.
  // One rule per known discriminator, so the fake keeps `t1_` rather than
  // `t7_`; the `\d` rule is the fallback for any other digit.
  rule('GitLab Runner Authentication Token', 'critical', /glrt-t1_[0-9a-zA-Z_-]{27,300}\.[0-9a-z]{9}(?![\w-])/g),
  rule('GitLab Runner Authentication Token', 'critical', /glrt-t2_[0-9a-zA-Z_-]{27,300}\.[0-9a-z]{9}(?![\w-])/g),
  rule('GitLab Runner Authentication Token', 'critical', /glrt-t3_[0-9a-zA-Z_-]{27,300}\.[0-9a-z]{9}(?![\w-])/g),
  rule('GitLab Runner Authentication Token', 'critical', /glrt-t\d_[0-9a-zA-Z_-]{27,300}\.[0-9a-z]{9}(?![\w-])/g),
  rule('GitLab Runner Authentication Token', 'critical', /glrt-[0-9a-zA-Z_-]{20}(?![\w-])/g),
  // The address form carries the token in the `incoming+…` local part.
  rule('GitLab Feature Flag Client Token', 'critical', /glffct-[0-9a-zA-Z_\-]{20}/g, 0, { source: 'betterleaks:gitlab-feature-flag-client-token' }),
  rule('GitLab Incoming Mail Address Token', 'critical', /incoming\+(?:[A-Za-z0-9._\-]+-)?\d+-([A-Za-z0-9_\-]+)-(?:issue(?:-\d+)?|merge-request)@/g, 1, { source: 'betterleaks:gitlab-incoming-mail-address-token' }),
  rule('Gitea Access Token', 'critical', /(?i:(?:gitea[_.\-]?(?:token|key|secret|access))(?:[ \t\w.\-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(?=[^\s"'\x60,;]{0,256}?\d)(?=[^\s"'\x60,;]{0,256}?[A-Za-z])((?i:[a-f0-9]{40}))(?![\w-])/g, 1, { keywords: ['gitea'], minEntropy: 3.3, source: 'betterleaks:gitea-access-token' }),
  // Group 1 keeps the cookie name out of the mask.
  rule('GitLab Session Cookie', 'high', /_gitlab_session=([0-9a-z]{32})/g, 1, { source: 'betterleaks:gitlab-session-cookie' }),
]
