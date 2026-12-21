# REST instead of MCP

Use this when the `cvewatch` MCP server is not connected but `CVEWATCH_TOKEN` is set. The steps in SKILL.md stay the same. Only the calls change.

- Base URL: `${CVEWATCH_URL:-https://cve.vazac.dev}`.
- Header on every call: `Authorization: Bearer $CVEWATCH_TOKEN`. Let the shell expand the variable. Never write the token into a command, a file or your reply, and do not print the environment. Never use `curl -v` or `--trace`: they print the request headers, token included.
- The API description is public and needs no token: `GET /api/v1/openapi.json`. When a body is refused with a 400 or 422, read the schemas there instead of guessing.
- Send and read JSON. Use `--silent --show-error` with curl so progress output stays out of the way.

Example, in bash:

```bash
curl --silent --show-error \
  --header "Authorization: Bearer $CVEWATCH_TOKEN" \
  "${CVEWATCH_URL:-https://cve.vazac.dev}/api/v1/watches"
```

## Tool to request

| Tool | Request | Counted as |
| --- | --- | --- |
| `list_watches` | `GET /api/v1/watches` | read |
| `get_watch` | `GET /api/v1/watches/{id}`. The route takes the id only, so find the id of a key in the list. | read |
| `get_watch_alerts` | `GET /api/v1/watches/{id}/alerts` | read |
| `list_channels` | `GET /api/v1/channels` | read |
| `get_usage` | `GET /api/v1/account/usage` | per-minute only |
| `search_cves` | `GET /api/v1/cves?q=...` (also `severity`, `minCvss`, `within`, `vendor`, `product`, `page`) | read |
| `get_cve` | `GET /api/v1/cves/{id}` | read |
| `list_kev` | `GET /api/v1/kev` | read |
| `preview_watch` | `POST /api/v1/watches/preview` | heavy |
| `upsert_watch` | no single call: look up the key, then `POST /api/v1/watches` or `PUT /api/v1/watches/{id}` | write |
| `send_test_message` | no REST route: ask the user to press "Send a test with this text" under the message text in the web app | none |
| `delete_watch` | `DELETE /api/v1/watches/{id}` | write |
| `update_channel` | `PATCH /api/v1/channels/{id}` with only the fields to change | write |
| `send_test_checkin` | no REST route: ask the user to press "Send a check-in now" under the check-in message in the web app | none |
| `profile_schema` | no REST route: read `components.schemas.WatchInput.properties.profile` in `openapi.json` | none |

## Preview body

```json
{
  "rules": [{ "type": "package", "ecosystem": "npm", "name": "express", "versions": ["4.21.2"] }],
  "filters": {
    "minCvss": null, "includeUnscored": true, "kevOnly": false, "minEpss": null,
    "exclude": [], "notifyKev": true, "notifyReleases": true
  },
  "days": 30
}
```

Add `"routes": [...]` (the shape of a watch's `routes`) to see which channels each match reaches in `deliveredTo` and the counts per channel in `routing`. The same body within 15 minutes is answered from a cache and counts as a read.

Unlike the MCP tool, REST wants the seven filter keys above in full. `networkOnly`, `noPrivileges` and `noUserInteraction` default to `false` when left out, `kevBypass` and `includeUnscoredEpss` to `true`, `conditions` to `[]` and `match` to `all`. On a PUT a key left out takes that default, not the stored value, so take the values from the defaults or from the existing watch.

## Upsert by key

1. `GET /api/v1/watches` and find the item whose `key` equals the proposed key.
2. None found: `POST /api/v1/watches` with the full body below. A `201` returns the new watch. If a `409` comes back, another run created the key in between: list again and go to step 3.
3. Found: `PUT /api/v1/watches/{id}`. PUT replaces the watch, so start from the item you just listed and change only what the proposal changes.

Full body:

```json
{
  "key": "stack:shop-api",
  "name": "Shop api",
  "enabled": true,
  "rules": [{ "type": "keyword", "value": "nginx" }],
  "filters": {
    "minCvss": null, "includeUnscored": true, "kevOnly": false, "minEpss": null,
    "exclude": [], "notifyKev": true, "notifyReleases": true
  },
  "mode": "instant",
  "digestHour": 7,
  "digestDay": 1,
  "digestTimeZone": "UTC",
  "channelIds": [],
  "routes": [],
  "profile": { "internet_facing": true },
  "aiTriage": "label"
}
```

What PUT does with each field:

- `name`, `enabled`, `rules`, `filters`, `mode`, `digestHour`, `channelIds`, `routes`: replaced. Copy `filters`, `mode`, `digestHour`, `channelIds` and `routes` from the listed watch unless the proposal changes them. Dropping `channelIds` unlinks every channel.
- `mode` is `instant`, `daily` or `weekly`. A digest goes out at `digestHour` in `digestTimeZone` (an IANA name such as `Europe/Prague`), a weekly one on `digestDay` (1 is Monday, 7 is Sunday).
- `key`, `profile`, `aiTriage`, `digestDay`, `digestTimeZone`: kept when left out (a new watch gets Monday and UTC). When `profile` is sent it replaces the whole profile (`{}` forgets everything), so merge the new facts into the listed `profile` yourself and send the result. Leave `aiTriage` out on an existing watch. A new watch gets `label`.
- `routes` entries have the shape `{ "channelId": "...", "conditions": [], "match": "all", "template": null }`; `conditions` can hold `{ "match": "any", "conditions": [...] }` groups. Send back exactly what the list returned for channels that stay linked.

## Errors

| Status | Meaning | What to do |
| --- | --- | --- |
| 400, 422 | The body did not validate, a channel is not the user's, or the 50 watch cap is reached | Read the message, fix the body once, tell the user if it is the cap |
| 401 | Missing, revoked or expired token | Stop. The user creates a new token |
| 403 | A read token on a write call, a viewer's token on a write call, or a suspended account or team | Stop. Ask for a write token, or report |
| 404 | Not found or not the user's | Treat as "new" for a key lookup, otherwise report |
| 409 | The key belongs to another of the user's watches | Re-list and update that watch |
| 429 | A fair-use limit | Stop. The body has `data.resource`, `data.resetAt` and `data.retryAfterSeconds`, and the response has `Retry-After`. Report the limit and the reset time to the user. Do not retry in a loop |

Every response carries `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset` and `RateLimit-Resource` headers for the class of the call.
