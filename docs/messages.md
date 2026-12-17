# How alert messages are built

Every alert that reaches a chat channel has two parts:

1. **The headline.** CveWatch always writes it: the kind of alert (`New CVE`, `Actively exploited (CISA KEV)` or `New release`), the CVE id and the CVSS score with its severity, bold and linked to the CVE page. A template cannot change it.
2. **The body.** Without a template this is the title or summary, then a list of facts: affected products, the KEV dates, EPSS, the relevance verdict when the watch has the check on, and which watch matched and how. A template replaces this body and nothing else.

Webhooks always get the full JSON payload ([webhooks.md](webhooks.md)). A template only adds a `text` field to each item.

## Which template applies

For one watch and one channel, the first of these that is set:

1. The watch's own text for that channel (the route's message text in the watch editor, `template` in a `channels` entry of the MCP tool `upsert_watch`, or in `routes` of the REST API).
2. The channel's default text (Channels page, "Default message text"; `template` in `list_channels`). Use it when several watches should share one text.
3. The built-in body.

The daily digest uses the same template per channel as instant alerts.

## Writing a template

A template is up to 1000 characters of text with placeholders in double braces. No code runs: a template can only choose which facts appear, in what order, and which lines apply to which alerts.

Placeholders: `{{id}}`, `{{kind}}`, `{{title}}`, `{{description}}`, `{{url}}`, `{{link}}`, `{{score}}`, `{{severity}}`, `{{kev}}`, `{{epss}}`, `{{watch}}`, `{{matchedBy}}`, `{{products}}`, `{{verdict}}`, `{{verdict.reason}}`, `{{insight.summary}}`. Missing data reads as `n/a` or `unknown`. The verdict and the AI summary are empty for a watch with the relevance check off.

Sections keep a part of the text only for some alerts:

```
{{#kev}}Exploited in the wild, patch today.{{/kev}}{{^kev}}Patch in the next window.{{/kev}}
{{#critical}}Page the on-call engineer.{{/critical}}
```

`{{#flag}}...{{/flag}}` keeps its text when the flag holds, `{{^flag}}...{{/flag}}` when it does not. Flags: `kev`, `critical`, `high`, `medium`, `low` (the CVSS severity), `scored` (has a CVSS score), `release`, `relevant` (the verdict). Sections of different flags can nest; a section inside one of the same flag (`{{#kev}}...{{^kev}}...{{/kev}}...{{/kev}}`) cannot, so put them side by side instead. An unknown placeholder or flag, a section that is not closed or one nested inside the same flag is refused when you save.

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
