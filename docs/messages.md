# How alert messages are built

Every alert that reaches a chat channel has two parts:

1. **The headline.** CVEWatch always writes it: why the alert arrives now, the CVE id and the CVSS score with its severity, bold and linked to the CVE page. A template cannot change it. The start says what happened:
   - `New CVE`: a CVE published in the last 48 hours.
   - `Updated CVE`: an older CVE (up to 30 days) that alerts now because its record changed, for example a new score or more affected products, and the watch had not alerted it before.
   - `Actively exploited (CISA KEV)`: CISA just added the CVE to its catalog of exploited vulnerabilities.
   - `EPSS rise`: the CVE's EPSS crossed a minimum of the watch or of the channel's route.
   - `New release`: a release of a watched repository.
2. **The body.** Without a template this is the title or summary, then a list of facts: affected products, the publish date (when the alert is not about a new CVE), the KEV dates, EPSS, the relevance verdict when the watch has the check on, and which watch matched and how. A template replaces this body and nothing else.

## Several watches, one CVE

When several watches alert the same CVE for the same reason to one channel at the same time, the channel gets one message for it, with a `Watches` line that names each watch and how it matched. The message carries the strongest verdict of the watches; when they disagree, each watch in the list shows its own. Switch it off per channel on the Channels page ("One message per CVE") to get one message per watch again. Webhooks always get one item per watch.

A combined message uses a template only when every one of those watches uses the same template for the channel. When they differ (each watch has its own text), the channel's default text applies, or the built-in body when the channel has none. In a combined message `{{watch}}` lists every watch and `{{matchedBy}}` reads `Watch: how; Other watch: how`. A daily or weekly digest is per watch and is never combined.

Webhooks always get the full JSON payload ([webhooks.md](webhooks.md)). A template only adds a `text` field to each item.

## Which template applies

For one watch and one channel, the first of these that is set:

1. The watch's own text for that channel (the route's message text in the watch editor, `template` in a `channels` entry of the MCP tool `upsert_watch`, or in `routes` of the REST API).
2. The channel's default text (Channels page, "Default message text"; `template` in `list_channels`, set with `update_channel` or `PATCH /api/v1/channels/{id}`). Use it when several watches should share one text.
3. The built-in body.

Daily and weekly digests use the same template per channel as instant alerts.

## Writing a template

A template is up to 1000 characters of text with placeholders in double braces. No code runs: a template can only choose which facts appear, in what order, and which lines apply to which alerts.

Placeholders: `{{id}}`, `{{kind}}`, `{{event}}` (`new`, `updated`, `exploited`, `epss rise` or `release`), `{{published}}` (the publish date, `2026-12-08`), `{{title}}`, `{{description}}`, `{{url}}`, `{{link}}`, `{{score}}`, `{{severity}}`, `{{kev}}`, `{{epss}}`, `{{watch}}`, `{{matchedBy}}`, `{{products}}`, `{{verdict}}`, `{{verdict.reason}}`, `{{insight.summary}}`. Missing data reads as `n/a` or `unknown`. The verdict and the AI summary are empty for a watch with the relevance check off.

Sections keep a part of the text only for some alerts:

```
{{#kev}}Exploited in the wild, patch today.{{/kev}}{{^kev}}Patch in the next window.{{/kev}}
{{#critical}}Page the on-call engineer.{{/critical}}
```

`{{#flag}}...{{/flag}}` keeps its text when the flag holds, `{{^flag}}...{{/flag}}` when it does not. Flags: `kev`, `critical`, `high`, `medium`, `low` (the CVSS severity), `scored` (has a CVSS score), `release`, `relevant` (the verdict), `new` and `updated` (the event, see the headline above). Sections of different flags can nest; a section inside one of the same flag (`{{#kev}}...{{^kev}}...{{/kev}}...{{/kev}}`) cannot, so put them side by side instead. An unknown placeholder or flag, a section that is not closed or one nested inside the same flag is refused when you save.

## Formatting per channel

Write the body in the channel's own format. Everything a placeholder inserts is escaped, so CVE text can never add formatting, mentions or links.

| Channel | Bold | Italic | Notes |
| --- | --- | --- | --- |
| Slack | `*bold*` | `_italic_` | Slack mrkdwn, not Markdown: `**bold**` shows the asterisks. `<`, `>` and `&` in the template are escaped too, so `<url\|text>` links and `<!channel>` mentions do not work. Use `{{link}}`. |
| Discord, Teams | `**bold**` | `*italic*` | Markdown. Teams needs a blank line for a line break. |
| Telegram | none | none | Plain text. HTML in the template is shown as typed. |
| Webhook | none | none | The rendered text goes into `text` as plain text. |

`{{link}}` is the CVE id linked to its page, in the syntax of each channel: `<url|CVE-2026-1234>` on Slack, `[CVE-2026-1234](url)` on Discord and Teams, an HTML link on Telegram, and `CVE-2026-1234 (url)` in a webhook's `text`.

## Checking a template

The editor shows a preview as the channel would format it, on one of three sample alerts: a critical KEV entry, a high-severity CVE that is not on KEV, or a release. Switch the sample to see the sections that are off for the first one, such as `{{^kev}}` or `{{#high}}`. To see the real thing, press "Send a test with this text": it posts the chosen sample to the channel with the text as it is in the editor, saved or not. Agents can do the same with the MCP tool `send_test_message` and its `sample` argument (`kev`, `cve` or `release`). Both post a real message the channel's members will see.

## The weekly check-in

A channel with the weekly check-in on gets one message a week about the seven days before it. Its text is set per channel on the Channels page ("Check-in message") and uses the same template engine with its own placeholders. Pick a style to start from (Plain, Emoji, Compact or Report) and edit it; an empty text uses the Plain style. "Send a check-in now" posts the text in the editor with the channel's real numbers. Agents and scripts can set it too: MCP `update_channel` (`checkinTemplate`, and `template` for the default message text) and `send_test_checkin`, or `PATCH /api/v1/channels/{id}` with a write token.

Placeholders: `{{channel}}`, `{{from}}` and `{{to}}` (the week, `2026-12-14`), `{{alerts}}` and `{{alertsText}}` (`9` and `9 alerts`), `{{critical}}` and `{{high}}` (alerts of that CVSS severity sent to the channel), `{{records}}` (vulnerability records processed, all sources), `{{newKev}}` (entries CISA added to KEV), `{{watches}}` and `{{watchesText}}` (enabled watches that send to the channel), `{{stale}}` (sources that are behind, or `none`), `{{health}}` (`All sources healthy` or `Stale sources: ...`), `{{url}}` and `{{link}}` (a link to CVEWatch in the channel's syntax).

Flags: `quiet` (no alerts), `alerts` (some alerts), `critical`, `high` (at least one alert of that severity), `kev` (something was added to KEV), `healthy` and `stale` (the sources). A line that ends up empty because its section was off is dropped.

```
:shield: *Weekly check-in* {{from}} to {{to}}
{{#quiet}}:zzz: Nothing for us this week.{{/quiet}}{{#alerts}}:incoming_envelope: {{alertsText}}{{#critical}}, :rotating_light: {{critical}} critical{{/critical}}{{/alerts}}
{{#stale}}:warning: Stale sources: {{stale}}{{/stale}}
```

Slack shortcodes such as `:shield:` and the workspace's own emoji work in Slack only; the built-in styles use Unicode emoji, which every service shows.
