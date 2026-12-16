// Names researchers and the press give to big vulnerabilities. CVE records almost
// never carry them (NemesIIS is filed as a .NET Framework bug), so search would miss
// them. Add a name only when public advisories tie it to these exact CVE ids.
export const vulnNicknames: Record<string, string[]> = {
  'NemesIIS': ['CVE-2026-142748'],
  'iis2bleed': ['CVE-2026-145705'],
  'React2Shell': ['CVE-2025-55182'],
  'ToolShell': ['CVE-2025-53770'],
  'CitrixBleed 2': ['CVE-2025-5777'],
  'regreSSHion': ['CVE-2024-6387'],
  'Citrix Bleed': ['CVE-2023-4966'],
  'Text4Shell': ['CVE-2022-42889'],
  'Follina': ['CVE-2022-30190'],
  'Spring4Shell': ['CVE-2022-22965'],
  'Dirty Pipe': ['CVE-2022-0847'],
  'Log4Shell': ['CVE-2021-44228', 'CVE-2021-45046'],
  'PrintNightmare': ['CVE-2021-34527'],
  'ProxyShell': ['CVE-2021-34473', 'CVE-2021-34523', 'CVE-2021-31207'],
  'ProxyLogon': ['CVE-2021-26855'],
  'Zerologon': ['CVE-2020-1472'],
  'BlueKeep': ['CVE-2019-0708'],
  'EternalBlue': ['CVE-2017-0144'],
  'Shellshock': ['CVE-2014-6271'],
  'Heartbleed': ['CVE-2014-0160'],
}

// "Nemes IIS", "log-4-shell" and "NEMESIIS" all mean the same name.
function normalize(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]/g, '')
}

const byName = new Map(Object.entries(vulnNicknames).map(([name, ids]) => [normalize(name), ids]))

// CVE ids for a search term that is a known nickname, otherwise none.
export function nicknameIds(query: string): string[] {
  const key = normalize(query)
  return key ? [...(byName.get(key) ?? [])] : []
}

// Nicknames of one CVE, for showing next to its id.
export function nicknamesFor(cveId: string): string[] {
  const id = cveId.toUpperCase()
  return Object.entries(vulnNicknames).filter(([, ids]) => ids.includes(id)).map(([name]) => name)
}
