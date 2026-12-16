import { z } from 'zod'

// Named Vulnerabilities Dataset (PenTestIT.com), CC BY-SA 4.0. Names researchers and
// the press give to vulnerabilities, mapped to CVE ids. CVE records almost never
// carry them (NemesIIS is filed as a .NET Framework bug), so search would miss them.
export const namedVulnsUrl = 'https://raw.githubusercontent.com/mayur-esh/named-vulnerabilities/main/dist/named-vulnerabilities.json'
export const namedVulnsRepo = 'https://github.com/mayur-esh/named-vulnerabilities'
export const namedVulnsLicense = 'https://creativecommons.org/licenses/by-sa/4.0/'

// Links that name a technique (Zip Slip) or a credit, not this one vulnerability:
// showing "Zip Slip:" in front of every such CVE would mislead.
const skippedRelations = new Set(['instance_of_technique', 'mitigation_for_technique', 'researcher_credit_match'])

const datasetSchema = z.object({
  cve_entries: z.array(z.object({
    cve: z.string(),
    alias: z.string(),
    cve_link_relation: z.string().nullish(),
  })).max(50000),
})

export interface VulnName {
  cveId: string
  name: string
  key: string
}

// Lower-case letters and digits only, so "nemes iis" finds "NemesIIS".
export function nameKey(text: string): string {
  return text.toLowerCase().replace(/[^a-z0-9]/g, '')
}

// Rows for the vuln_names table. Names listed together ("SMBGhost / CoronaBlue")
// become one row each; malformed ids and oversized names are dropped.
export function parseNamedVulns(input: unknown): VulnName[] {
  const data = datasetSchema.parse(input)
  const seen = new Set<string>()
  const rows: VulnName[] = []
  for (const entry of data.cve_entries) {
    if (entry.cve_link_relation && skippedRelations.has(entry.cve_link_relation)) continue
    const cveId = entry.cve.trim().toUpperCase()
    if (!/^CVE-\d{4}-\d{4,7}$/.test(cveId)) continue
    for (const part of entry.alias.split(' / ')) {
      const name = part.trim()
      const key = nameKey(name)
      if (!key || name.length > 80 || seen.has(`${cveId}|${name}`)) continue
      seen.add(`${cveId}|${name}`)
      rows.push({ cveId, name, key })
    }
  }
  return rows
}
