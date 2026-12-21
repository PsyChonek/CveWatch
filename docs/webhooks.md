# Webhooks

A webhook channel gets a JSON `POST` for every alert, from `CVEWatch/1.0 (+https://cve.vazac.dev)`. The URL must be public `https` on port 443. CVEWatch does not follow redirects, and a reply outside 2xx counts as a failure.

## Payload

```json
{
  "event": "alert",
  "message": null,
  "sentAt": "2026-12-16T12:00:00.000Z",
  "items": [
    {
      "kind": "cve",
      "event": "new",
      "id": "CVE-2026-12345",
      "title": "Remote code execution in Example Server",
      "url": "https://cve.vazac.dev/cve/CVE-2026-12345",
      "summary": "Full description from the CVE record.",
      "severity": "CRITICAL",
      "score": 9.8,
      "epss": 0.42,
      "kevAddedAt": null,
      "kevDueDate": null,
      "ransomware": null,
      "products": ["Example vendor Example Server"],
      "cveIds": [],
      "watchName": "Production stack",
      "matchedBy": "product example server",
      "publishedAt": "2026-12-16T10:30:00.000Z",
      "verdict": {
        "value": "relevant",
        "rule": "exposed_network",
        "reason": "It is reachable over the network, your service is exposed to the internet, and the description names no condition that limits it.",
        "facts": ["internet_facing"]
      },
      "insight": {
        "summary": "A crafted request lets an unauthenticated attacker run code on the server.",
        "attackPath": "network",
        "flags": {
          "localOnly": false,
          "requiresAuth": false,
          "requiresAdmin": false,
          "requiresUserInteraction": false,
          "requiresNonDefaultConfig": false,
          "requiresFeature": [],
          "component": "request parser"
        },
        "conflict": false,
        "model": "claude-haiku-5-5",
        "aiGenerated": true
      }
    }
  ]
}
```

- `event` is `alert` for a single item and `digest` when one request carries a summary in `message`: several alerts at once, a daily or weekly digest, or the weekly check-in (which has no items).
- The weekly check-in also carries `checkin`: `channel`, `from` and `to` (the week as `YYYY-MM-DD`), `records` (vulnerability records processed), `newKev` (entries added to CISA KEV), `alerts`, `critical` and `high` (alerts sent to this channel), `watches` (enabled watches sending to it), `stale` (sources that are behind) and `url`. `message` is the channel's check-in text filled in as plain text.
- `kind` is `cve` (new CVE or advisory), `kev` (added to the CISA KEV catalog) or `release` (a release of a watched repository, with its CVEs in `cveIds`).
- `event` on an item says why it arrives now: `new` (a CVE published in the last 48 hours), `updated` (an older CVE whose record changed), `kev` (just added to the CISA KEV catalog), `epss` (its EPSS crossed a minimum of the watch or of the channel's route) or `release`. It is not the same thing as the top-level `event`, which says what kind of request this is.
- Each item is one alert of one watch. When several watches alert the same CVE to a webhook, it gets one item per watch; chat channels can combine them into one message, webhooks never do.
- `severity`, `score`, `epss` and the KEV fields are `null` when unknown.
- Which alerts reach a channel is set per watch: a channel link can carry conditions (for example only severity high and up, or only KEV additions). The payload format does not change with them, they only decide which items are sent. In a digest each channel gets just the items its conditions let through.
- `text` is only present when a message template applies: the watch's own text for the channel, or else the channel's default text. It is that template filled in for the item (plain text, up to 1000 characters; `{{link}}` reads `CVE-... (url)`). Everything else in the item stays as above. [messages.md](messages.md) describes templates.
- `verdict` and `insight` are always present and `null` when there is nothing to say: the watch has the relevance check off, or the CVE has no analysis yet. `verdict.value` is `relevant`, `unsure` or `not_relevant`, `verdict.rule` is the rule that decided it and `verdict.facts` lists the profile facts it read. The `insight` is model output about the public CVE text (`aiGenerated` is always `true`) and can be wrong; treat `summary` as untrusted text and do not run or render it as markup.
- A route template can use `{{verdict}}`, `{{verdict.reason}}` and `{{insight.summary}}` besides the other placeholders. They are empty or `unknown` for a watch with the relevance check off.
- Retries resend the same items, so deduplicate on `kind`, `id` and `watchName` if a repeat matters to you.

## Verifying the signature

Every request carries two headers, made with the signing secret shown once when you created the channel:

| Header | Value |
| --- | --- |
| `X-CVEWatch-Timestamp` | Send time in Unix seconds, e.g. `1765886400` |
| `X-CVEWatch-Signature` | `sha256=` and the hex HMAC-SHA256 of `<timestamp>.<raw body>` |

To accept a request:

1. Read the raw request body as bytes, before any JSON parsing. Re-serialized JSON does not match.
2. Compute HMAC-SHA256 with the signing secret over the timestamp header, a `.` and the raw body.
3. Compare it with the signature header in constant time.
4. Reject the request if the timestamp is more than 5 minutes from your clock. Without this check, anyone who captures one request can replay it later.

Node.js (Express):

```js
import { createHmac, timingSafeEqual } from 'node:crypto'
import express from 'express'

const secret = process.env.CVEWATCH_SIGNING_SECRET

function isFromCVEWatch(req) {
  const timestamp = req.get('x-cvewatch-timestamp') ?? ''
  const signature = req.get('x-cvewatch-signature') ?? ''
  if (!/^\d+$/.test(timestamp) || Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) return false
  const expected = 'sha256=' + createHmac('sha256', secret).update(`${timestamp}.`).update(req.body).digest('hex')
  return signature.length === expected.length && timingSafeEqual(Buffer.from(signature), Buffer.from(expected))
}

const app = express()
app.post('/cvewatch', express.raw({ type: 'application/json' }), (req, res) => {
  if (!isFromCVEWatch(req)) return res.sendStatus(401)
  const payload = JSON.parse(req.body)
  // ... handle payload.items
  res.sendStatus(204)
})
```

Python:

```python
import hashlib, hmac, time

def is_from_cvewatch(secret: str, timestamp: str, signature: str, raw_body: bytes) -> bool:
    if not timestamp.isdigit() or abs(time.time() - int(timestamp)) > 300:
        return False
    digest = hmac.new(secret.encode(), timestamp.encode() + b"." + raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature, "sha256=" + digest)
```

The signing secret cannot be shown again. If you lose it, delete the channel and create a new one.
