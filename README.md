<div align="center">

<a href="https://cve.vazac.dev"><img src="docs/assets/hero.svg" width="100%" alt="CVEWatch: CVE alerts for the software you run. New CVE records scroll past, and the ones that match your stack become alerts in a chat channel."></a>

[![CI](https://github.com/PsyChonek/CveWatch/actions/workflows/ci.yml/badge.svg)](https://github.com/PsyChonek/CveWatch/actions/workflows/ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-2160cc)](LICENSE)
[![Release](https://img.shields.io/github/v/tag/PsyChonek/CveWatch?label=release&color=ffd23f)](https://github.com/PsyChonek/CveWatch/tags)
[![Nuxt 4](https://img.shields.io/badge/Nuxt-4-00DC82?logo=nuxt&logoColor=white)](https://nuxt.com)
[![PostgreSQL 17](https://img.shields.io/badge/PostgreSQL-17-4169E1?logo=postgresql&logoColor=white)](https://www.postgresql.org)

**[Open the app](https://cve.vazac.dev)** | [Browse CVEs](https://cve.vazac.dev/cve) | [Guide](https://cve.vazac.dev/guide) | [Self-host](#run-your-own) | [Docs](#docs)

</div>

List what you run and pick a channel. CVEWatch checks new and updated CVE records every five minutes and posts the ones that match to Slack, Discord, Microsoft Teams, Telegram or any HTTPS webhook. If CISA later reports a matched CVE as exploited, you hear about it again.

## Try it on your stack

No account needed: type a few products on [cve.vazac.dev](https://cve.vazac.dev) and see the last 30 days.

<img src="docs/assets/demo.gif" width="100%" alt="Typing Keycloak, Grafana and Redis on the home page and getting the matching CVEs of the last 30 days">

## Why use it

| Feature | What you get |
| --- | --- |
| **Finds the odd names** | The December 2026 IIS bug was filed under ".NET Framework". Add "IIS" and the editor suggests the other names. |
| **No wait for NVD** | Matching runs on the CVE record as soon as it is published. |
| **Less noise** | Filter by CVSS, EPSS, known exploitation, attack path and the exact versions you run. Unclear data still alerts. |
| **Goes to the right place** | Each channel has its own conditions and message text. Send alerts at once, daily or weekly. |
| **Made for teams** | Invite links, four roles, and a shared list of the products you run. |
| **Open to scripts and agents** | REST API, signed webhooks, an MCP server and a Claude Code skill. |

<img src="docs/assets/watch.gif" width="100%" alt="Adding IIS to a watch, accepting the suggested .NET Framework rule, and seeing the exploited CVE it would have caught">

More in [docs/features.md](docs/features.md).

## Take a look

<table>
<tr>
<td width="50%"><a href="https://cve.vazac.dev/cve/CVE-2026-142748"><picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/cve-light.png"><img src="docs/assets/cve-dark.png" alt="CVE page with CVSS, EPSS, KEV status and affected products"></picture></a><br><b>Every CVE on one page</b></td>
<td width="50%"><a href="https://cve.vazac.dev/kev"><picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/kev-light.png"><img src="docs/assets/kev-dark.png" alt="List of CVEs exploited in the wild with the date added and the due date"></picture></a><br><b>Exploited in the wild</b></td>
</tr>
<tr>
<td width="50%"><a href="https://cve.vazac.dev/stats"><picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/stats-light.png"><img src="docs/assets/stats-dark.png" alt="Chart of new CVEs per day by severity"></picture></a><br><b>Statistics</b></td>
<td width="50%"><a href="https://cve.vazac.dev/status"><picture><source media="(prefers-color-scheme: light)" srcset="docs/assets/status-light.png"><img src="docs/assets/status-dark.png" alt="Status page showing when each data source last updated"></picture></a><br><b>Source status</b></td>
</tr>
</table>

## Let your AI agent set it up

In Claude Code:

```
/plugin marketplace add PsyChonek/CveWatch
/plugin install cvewatch@cvewatch
```

Then ask it to "analyze my infra with CVEWatch". It reads your lockfiles, Dockerfiles and compose files locally, sends only package names, versions and exposure facts, and saves nothing before you approve. [How the skill works](docs/skill.md).

For the MCP server alone, create a token in the app and run:

```bash
claude mcp add --transport http cvewatch https://cve.vazac.dev/mcp --header "Authorization: Bearer cvw_..."
```

## How it works

```mermaid
flowchart LR
  feeds[CVE List, GitHub advisories,<br>CISA KEV, EPSS, releases] --> ingest[Ingest] --> db[(Postgres)]
  db --> match[Match<br>your watches] --> send[Group, retry,<br>digest] --> out[Slack, Discord, Teams,<br>Telegram, webhook]
```

One Nuxt app and one Postgres database. There is no queue or worker fleet to run.

<details>
<summary><b>Data sources and licenses</b></summary>
<br>

| Source | What it adds | Refresh |
| --- | --- | --- |
| [CVE List V5](https://github.com/CVEProject/cvelistV5) | Every published CVE record, CNA and ADP data | 5 min |
| [GitHub Advisory Database](https://github.com/advisories) (CC BY 4.0) | Package names and ecosystems | 10 min |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known exploitation, due dates, ransomware use | hourly |
| [FIRST EPSS](https://www.first.org/epss/) | Exploit probability | daily |
| GitHub release feeds | New releases of watched repositories | 10 min |
| [Named Vulnerabilities Dataset](https://github.com/mayur-esh/named-vulnerabilities), PenTestIT.com (CC BY-SA 4.0) | Names like Log4Shell or NemesIIS; aliases listed together are split into separate names | hourly |
| [Anthropic Claude](https://www.anthropic.com/) (optional, your API key) | A [relevance check](docs/relevance-check.md) from the public CVE text | once per CVE |

</details>

## Run your own

You need Docker and a TLS reverse proxy. Images cover `amd64` and `arm64`.

```bash
mkdir cvewatch && cd cvewatch
curl -fsSLO https://raw.githubusercontent.com/PsyChonek/CveWatch/main/deploy/compose.yaml
curl -fsSL https://raw.githubusercontent.com/PsyChonek/CveWatch/main/deploy/.env.example -o .env
```

Set your address and three secrets in `.env`, then run `docker compose up -d`. The steps are in [docs/self-hosting.md](docs/self-hosting.md).

## Docs

| Page | What it covers |
| --- | --- |
| [Features](docs/features.md) | Everything it does, in detail |
| [Self-hosting](docs/self-hosting.md) | Setup, secrets, admin page, limits |
| [Alert messages](docs/messages.md) | How messages are built, templates, weekly check-in |
| [Webhooks](docs/webhooks.md) | Payload and signature verification |
| [Relevance check](docs/relevance-check.md) | How alerts are judged against your setup |
| [Agent skill](docs/skill.md) | Stack analysis and CI sync |
| [REST API](https://cve.vazac.dev/api/v1/openapi.json) | OpenAPI 3.1 description |

## Contributing

Bug reports, [wrong or missed alerts](https://github.com/PsyChonek/CveWatch/issues/new/choose), translations and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers the dev setup and the CLA. Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

[AGPL-3.0](LICENSE) with additional terms in [NOTICE](NOTICE). You can use, change and self-host it, also commercially. If you run a modified version for others, offer them its source. Public instances keep the credit "Based on CVEWatch by Daniel Vazač" with a link here, and do not present themselves as the original service.

<div align="center">
<br>
Built and run by <a href="https://github.com/PsyChonek">Daniel Vazač</a>
</div>
