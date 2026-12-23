# Security policy

CVEWatch stores webhook URLs and chat ids that can post into its users' Slack,
Discord, Teams and Telegram channels, so a hole in it reaches further than one
site. Reports are welcome and get answered by the maintainer in person.

## Report a vulnerability

Report it privately, never in a public issue, pull request or discussion:

- **GitHub:** [Report a vulnerability](https://github.com/PsyChonek/CveWatch/security/advisories/new) (private security advisory). Preferred.
- **Email:** daniel.vazac@email.cz, subject starting with `[CVEWatch security]`.

Include what an attacker can do, the steps or a proof of concept, and the
version (`/health` shows it) or the URL on cve.vazac.dev.

## What happens next

| Step | Target |
| --- | --- |
| Acknowledgement | 3 working days |
| Assessment and a fix plan | 14 days |
| Fix released for critical and high severity | 30 days |

You get updates while it is open and credit in the advisory and release notes,
unless you prefer to stay anonymous. Please keep the details private until a fix
is released or 90 days have passed, whichever comes first.

## Scope

In scope:

- The code in this repository, including the deploy scripts in `deploy/`
- The hosted service at https://cve.vazac.dev

Especially interesting: reading or changing another user's watches, channels or
alerts, leaking stored webhook URLs or chat ids, server-side request forgery
through webhook or feed URLs, getting into `/app/admin`, and stored XSS through
CVE records.

Out of scope:

- Wrong data inside a CVE record. Report it to the CNA that published it.
- Denial of service, load or brute-force testing against cve.vazac.dev
- Automated scanner output without a demonstrated impact
- Missing headers or cookie flags without a concrete attack
- Social engineering and physical attacks

## Testing rules

Test against your own instance (`pnpm dev`, see CONTRIBUTING.md) wherever you can. On
cve.vazac.dev, use only accounts you own, do not touch other users' data, and
stop and report as soon as you can see data that is not yours. Research done in
good faith under these rules will not be met with legal action.

## Supported versions

Only the latest release gets security fixes. The hosted service always runs it.
