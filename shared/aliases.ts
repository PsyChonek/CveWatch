import { containsTerm, normalizeText } from './text'
import type { WatchRule } from './types'

// Names people use for their stack rarely match how CVE records name the
// product. When a user adds a term on the left, the editor suggests the rules
// on the right. Keep entries to aliases proven by real records.
export const aliasSuggestions: Record<string, WatchRule[]> = {
  'iis': [
    { type: 'product', vendor: 'microsoft', product: '.net framework' },
    { type: 'product', vendor: 'microsoft', product: 'windows server' },
    { type: 'keyword', value: 'internet information services' },
  ],
  'asp.net': [
    { type: 'product', vendor: 'microsoft', product: '.net framework' },
    { type: 'product', vendor: 'microsoft', product: 'asp.net core' },
    { type: 'product', vendor: 'microsoft', product: '.net', exclude: ['framework'] },
  ],
  // The runtime (".NET 10.0 runtime", ".NET 8.0 installed on Linux") and the Framework are
  // separate rules, so a stack runs one or both and keeps only the one it needs.
  '.net': [
    { type: 'product', vendor: 'microsoft', product: '.net framework' },
    { type: 'product', vendor: 'microsoft', product: '.net', exclude: ['framework'] },
    { type: 'repo', value: 'dotnet/core' },
  ],
  'keycloak': [
    { type: 'keyword', value: 'keycloak' },
    { type: 'keyword', value: 'red hat build of keycloak' },
    { type: 'keyword', value: 'red hat single sign-on' },
    { type: 'repo', value: 'keycloak/keycloak' },
    { type: 'package', ecosystem: 'maven', name: 'org.keycloak:keycloak-services' },
  ],
  'sql server': [
    { type: 'product', vendor: 'microsoft', product: 'sql server' },
  ],
  'exchange': [
    { type: 'product', vendor: 'microsoft', product: 'exchange server' },
  ],
  'windows server': [
    { type: 'product', vendor: 'microsoft', product: 'windows server' },
  ],
  'nginx': [
    { type: 'keyword', value: 'nginx' },
    { type: 'repo', value: 'nginx/nginx' },
  ],
  'kubernetes': [
    { type: 'keyword', value: 'kubernetes' },
    { type: 'repo', value: 'kubernetes/kubernetes' },
    { type: 'keyword', value: 'ingress-nginx' },
  ],
  'redis': [
    { type: 'keyword', value: 'redis' },
    { type: 'repo', value: 'redis/redis' },
  ],
  'postgresql': [
    { type: 'keyword', value: 'postgresql' },
  ],
  'openssl': [
    { type: 'keyword', value: 'openssl' },
    { type: 'repo', value: 'openssl/openssl' },
  ],
  'node.js': [
    { type: 'keyword', value: 'node.js' },
    { type: 'repo', value: 'nodejs/node' },
  ],
  'docker': [
    { type: 'keyword', value: 'docker' },
    { type: 'keyword', value: 'moby' },
    { type: 'keyword', value: 'containerd' },
    { type: 'keyword', value: 'runc' },
  ],
}

export function suggestionsFor(value: string): WatchRule[] {
  const key = value.trim().toLowerCase()
  return aliasSuggestions[key] ?? []
}

// Names that advisories use for one feature. A CVE says "identity brokering", a user
// lists "saml": without a shared group the verdict would call the CVE irrelevant. A
// missing alias makes a CVE look irrelevant, an extra one only keeps it as unsure, so
// when in doubt add the name. Entries are lower case with hyphens and slashes written
// as spaces, the way `featureName` normalizes both sides.
const featureAliasGroups: readonly (readonly string[])[] = [
  ['saml', 'saml2', 'saml sso', 'identity brokering', 'identity provider', 'idp', 'single sign on', 'sso', 'federation'],
  ['oidc', 'openid', 'openid connect', 'oauth', 'oauth2', 'oauth 2.0', 'oauth 2'],
  ['ldap', 'ldaps', 'active directory', 'ldap federation', 'user federation'],
  ['tls', 'ssl', 'mod ssl', 'https', 'starttls'],
  ['http 2', 'http2'],
  ['http 3', 'http3', 'quic'],
  ['websocket', 'websockets', 'web socket'],
  ['ssh', 'sshd', 'openssh', 'sftp'],
  ['ftp', 'ftps', 'sftp'],
  ['mod rewrite', 'rewrite module', 'url rewrite', 'rewrite rules'],
  ['webdav', 'mod dav', 'dav'],
  ['cgi', 'fastcgi', 'mod cgi'],
  ['mod proxy', 'reverse proxy', 'proxy module'],
  ['admin console', 'administration console', 'management console', 'management interface', 'admin interface', 'admin ui'],
]

// "single sign-on" and "mod_rewrite" read the same as "single sign on" and "mod rewrite".
export function featureName(value: string): string {
  return normalizeText(value).replace(/[-/]+/g, ' ').replace(/\s+/g, ' ').trim()
}

function featureGroups(name: string): Set<number> {
  const groups = new Set<number>()
  featureAliasGroups.forEach((aliases, index) => {
    if (aliases.some(alias => name === alias || containsTerm(name, alias))) groups.add(index)
  })
  return groups
}

// Whether two feature names mean the same thing: equal, one inside the other as whole
// terms ("saml identity provider login" and "saml"), or in one alias group.
export function sameFeature(a: string, b: string): boolean {
  const [x, y] = [featureName(a), featureName(b)]
  if (!x || !y) return false
  if (x === y || containsTerm(x, y) || containsTerm(y, x)) return true
  const groupsOfX = featureGroups(x)
  return [...featureGroups(y)].some(group => groupsOfX.has(group))
}

export function featureInList(feature: string, list: readonly string[]): boolean {
  return list.some(item => sameFeature(feature, item))
}
