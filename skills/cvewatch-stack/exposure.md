# Exposure facts: evidence for each profile fact

The ids and types come from `profile_schema`. This page is the evidence guide, and the ids below are the ones in the server's vocabulary today. Use `profile_schema` if it differs.

The profile belongs to one watch, so derive it per service. Show the evidence to the user as file names and short notes, never as file contents, and never put the evidence into a tool call.

Why this matters: the verdict rules read these facts to decide whether an alert is relevant, unsure or not relevant. A fact that is missing is unknown and rules nothing out. Only an explicit "no" in the profile can mark a CVE not relevant, so the careful direction is to leave facts unset.

| Fact | Type | Set `true` when | Set `false` when | Ask first |
| --- | --- | --- | --- | --- |
| `internet_facing` | boolean | A reverse proxy vhost with a public server name forwards to the service; a Kubernetes Ingress, LoadBalancer or NodePort Service reaches it; a cloud security group allows `0.0.0.0/0` on its port; a compose port is published without a `127.0.0.1` bind and the host is public. | The service publishes no port, or only binds `127.0.0.1`, and no vhost or ingress forwards to it; a Kubernetes `ClusterIP` Service with no Ingress; a private subnet without public addressing. | `false` always. `true` when the only evidence is a published port, since a firewall may block it. |
| `auth.sso` | boolean | End-user login goes through SAML or OpenID Connect against an identity provider (Keycloak, Entra ID, Okta, Auth0, an `oauth2-proxy` in front). | Local accounts only, and the user says so. | `false` always. |
| `auth.vpn` | boolean | The service listens only on a VPN interface, or a vhost allows only a private range and denies the rest. | The service is reachable without a VPN and you saw the public vhost. | `false` when unsure. |
| `admin_sso_only` | boolean | Administrators can sign in only through single sign-on and no local admin password exists. | Leave it unset instead of `false`. | Always. `true` is a claim only the user can make. |
| `os` | list | The base image or host OS: `linux`, `windows`, `macos`, `bsd`, `other`. Alpine, Debian and Ubuntu images are `linux`; `mcr.microsoft.com/windows/*` is `windows`. | Not applicable. | No. |
| `modules` | list | You can enumerate every optional feature that is on (for example `nginx -V` build flags, Apache `LoadModule` lines, Keycloak enabled features, `php -m`). One short lowercase name each, such as `saml`, `ldap`, `mod_rewrite`, `graphql`. | Not applicable. | Always. An incomplete list makes a CVE that needs a feature you left out look not relevant. |
| `untrusted_shell_access` | boolean | People you do not fully trust can run commands on the host: shared hosting, CI runners that execute outside contributors' code, multi-tenant boxes, user shells. | Only trusted administrators have shell access. | Always, both ways. Files rarely show it. |
| `untrusted_users` | boolean | Public sign-up, customers or anonymous visitors use the service. | A staff-only tool behind SSO or a VPN. | `false` always. `true` when the service is clearly public. |

## How to ask

Collect every open question and send them in one message. For each one give the fact, your evidence, and the two or three plausible answers, so the user can reply in a line. Facts that stay unanswered stay unset. Say so in the final report.

Example: "For `shop-db`: I did not find a published port or an ingress, so I would set `internet_facing: false`. Is that right, and may I also set `untrusted_users: false` (only the app talks to it)? Anything you leave unanswered stays unset."

## What the triage modes do with these facts

`label` (the default) delivers every alert at once and only attaches the verdict, so a wrong fact cannot hide anything. `downgrade` moves "not relevant" alerts to the daily digest, and `suppress` does not deliver them. Tell the user this when you set facts, so they know the facts start to matter if they later raise the mode. CISA KEV entries and critical, network-reachable CVEs are always delivered, whatever the profile says.
