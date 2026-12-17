# Analyze your stack with an AI agent

The CveWatch skill lets your own AI agent (Claude Code, or any agent that reads `SKILL.md` files) work out what a project or server runs and turn it into watches. The agent reads your files on your machine. CveWatch only receives what the agent sends through the API, and nothing is saved until you say yes.

## Install

In Claude Code:

```
/plugin marketplace add PsyChonek/CveWatch
/plugin install cvewatch@cvewatch
```

On Claude Code 2.1.275 or later one command does both: `/plugin install cvewatch --marketplace PsyChonek/CveWatch`.

The skill is then available as `/cvewatch:cvewatch-stack`, and Claude loads it by itself when you ask it to analyze your infra. Other agents: copy the folder `skills/cvewatch-stack/` into the folder your agent reads skills from. For Claude Code without the plugin that is `~/.claude/skills/cvewatch-stack/`.

## Connect

Create a token on the API tokens page of CveWatch. Read access is enough to analyze and preview. Saving watches needs read and write. Then pick one:

- **MCP (recommended).** The tokens page shows a ready command: `claude mcp add --transport http cvewatch https://cve.vazac.dev/mcp --header "Authorization: Bearer <your token>"`. Run it in your own terminal.
- **REST.** Set `CVEWATCH_TOKEN` in the shell the agent runs in. For a self-hosted CveWatch also set `CVEWATCH_URL`.

Do not paste the token into the chat. The skill never asks for it and never prints it.

## Use it

In your repository, ask: "Analyze my infra with CveWatch". The agent:

1. Reads lockfiles, Dockerfiles, compose and Kubernetes files (or the host you name) and lists what runs, with exact versions where the files have them.
2. Works out exposure facts: whether the service is internet facing, how users sign in, which operating system, who has shell access. It shows the evidence for each. Anything it cannot see stays unset, and it asks you in one message about the facts that could make alerts less likely to show up.
3. Proposes watches, one per service, with the key `stack:<repo>-<service>`. Direct runtime dependencies and core infrastructure go in. Development tools and transitive dependencies stay out unless you ask.
4. Previews the last 30 days for each watch, so you see what would have alerted and tune the noise before saving.
5. Shows a diff against the watches you already have, and saves only after your yes. Running it again updates the same watches through their keys.

New watches start in the `label` triage mode: every alert is delivered at once and the relevance verdict is attached for information. The skill never picks `downgrade` or `suppress` for you.

## What it sends and what it never sends

Sent: public package and product names, exact versions, the exposure facts above, and the watch key and name. The key and name contain the repository and service name, which you see in the proposal and can change.

Never sent: file contents, config snippets, secrets, tokens, hostnames, IP addresses, domains, file paths, usernames, and the names of private or internal packages.

Your AI agent still reads local files the way it does for any coding task, under your agent provider's terms. The skill limits what it forwards to CveWatch, not what the agent can read, so keep it away from folders you do not want it to open.

## Limits

Calls count against fair-use limits per account, and the free plan defaults are 30 previews and 100 writes a day, reset at 00:00 UTC. An account holds up to 50 watches, each with up to 100 rules. When a limit is hit, the agent stops and tells you which one and when it resets. `get_usage` shows your numbers.

## CI mode

To keep a watch in step with your lockfiles without running the agent each time, copy two files from [`examples/`](../examples) into your repository:

- `github-action-cvewatch-sync.yml` to `.github/workflows/cvewatch-sync.yml`
- `cvewatch-sync.mjs` to `.github/scripts/cvewatch-sync.mjs`

Store a write token as the repository secret `CVEWATCH_TOKEN` and commit a `.cvewatch.json` next to your lockfiles:

```json
{
  "key": "stack:shop-api",
  "name": "Shop api",
  "ignore": ["@acme/"],
  "extraRules": [{ "type": "keyword", "value": "nginx" }],
  "profile": { "internet_facing": true, "untrusted_users": true },
  "channels": ["<channel id from the web app>"]
}
```

The workflow runs when a lockfile or the config changes on `main`. It builds `package` rules from the direct dependencies of `package-lock.json`, `pnpm-lock.yaml`, `go.mod` or `requirements.txt`, then creates or updates the watch with that key. The agent skill can write the config for you. Run `node .github/scripts/cvewatch-sync.mjs --dry-run` to see the body without calling anything.
