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
    { type: 'product', vendor: 'microsoft', product: '.net' },
  ],
  '.net': [
    { type: 'product', vendor: 'microsoft', product: '.net framework' },
    { type: 'product', vendor: 'microsoft', product: '.net' },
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
