# Connecting AI agents (MCP)

The panel contains an MCP server. Any client that supports the [Model Context Protocol](https://modelcontextprotocol.io), such as Claude Code or Cursor, can connect to it, read the state of your sites and, if you allow it, add and remove rules.

- Address: `https://<panel>:6969/mcp` (Streamable HTTP, JSON responses, no session)
- Protocol versions: 2025-06-18, 2025-03-26, 2024-11-05
- Sign-in: an API key of the panel, sent as `Authorization: Bearer gw_…`

## Setup

### 1. Create an API key

Open **Settings → API keys** and create a key. Choose the role by what the agent should do:

| Role | The agent can |
|---|---|
| Viewer | read everything listed under "Read tools" |
| Operator | also add, remove and undo rules, once changes by agents are turned on |
| Admin | also change the global mode, once changes by agents are turned on |

Start with viewer. Give each agent its own key: the audit log shows the key's name, and you can revoke one without touching the others. The key is shown only once.

If the panel restricts access by IP address, the machine the agent runs on must be on the allowed list.

### 2. Add the server to your client

Claude Code:

```sh
claude mcp add --transport http serverperimeter https://panel.example.com:6969/mcp \
  --header "Authorization: Bearer <your key>"
```

Clients with a JSON configuration:

```json
{
  "mcpServers": {
    "serverperimeter": {
      "type": "http",
      "url": "https://panel.example.com:6969/mcp",
      "headers": { "Authorization": "Bearer <your key>" }
    }
  }
}
```

Clients that can only start a local command use the bridge, a single Python file (3.8 or newer, no packages). Download it under **Settings → AI agents (MCP)** or take `tools/serverperimeter-mcp.py` from the installation:

```json
{
  "mcpServers": {
    "serverperimeter": {
      "command": "python3",
      "args": ["/path/to/serverperimeter-mcp.py"],
      "env": {
        "SERVERPERIMETER_URL": "https://panel.example.com:6969",
        "SERVERPERIMETER_KEY": "<your key>"
      }
    }
  }
}
```

Keep files that contain a key out of shared repositories.

### 3. Test

Ask the agent "What is the state of the panel?", or run:

```sh
curl -sS https://panel.example.com:6969/mcp \
  -H "Authorization: Bearer <your key>" -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

## Safety

- **Changes are off by default.** Until an admin turns on "Let agents make changes", the write tools are hidden and refused, also for operator and admin keys.
- **An agent has no extra rights.** Each tool calls the panel's own API with the agent's key. Role, site restriction, input checks, protected networks and the audit log work as they do for a person.
- **Every change needs a reason.** It is stored in the note of a new rule, prefixed with `mcp:`. For removals, undo, mode changes and rules that already existed it is stored in the audit log.
- **Every change can be tried first.** With `dry_run: true` a tool returns the estimated effect and changes nothing.
- **Rule duration is limited** to the maximum set by the admin (default 7 days). `block` and `allow` refuse longer durations; `apply_suggestion` shortens them. Rules that live until N days pass without requests can last longer than any fixed duration, so they count as longer.
- **Changes are limited per key**, by default to 20 in 10 minutes. Dry runs do not count. The counter is kept in memory and starts again when the panel restarts.
- **Undo covers rule changes only.** Agents cannot revert settings or mode changes through `undo`.
- **Browser sessions are not accepted** at `/mcp`, only API keys.

Request logs contain text written by visitors, attackers included. A path or user agent can contain sentences aimed at your agent. The tool descriptions tell the agent to treat such text as data, but no agent is immune: keep your client's confirmation prompt on for the write tools.

### Keys limited to some sites

A key can be limited to certain sites. Tools whose data covers the whole server then return an error or leave fields empty; the tools that work show only the key's own sites. Such a key can add only rules tied to one of its sites, for example a country block with `host`.

## Tools

Times are ISO 8601 in UTC, latency is in milliseconds, `*_pct` values run from 0 to 100. Results contain a one-line summary, the data as JSON text, and the same data in `structuredContent`.

### Read tools (viewer)

| Tool | Returns | Main arguments |
|---|---|---|
| `get_status` | request, block and error counts, global mode, rule and site counts | `minutes` 5, 15, 30, 60 |
| `list_sites` | health of the sites with traffic in the last 5 minutes | `status`, `limit` |
| `get_site` | health, traffic, anomalies and rules of one site | `host`, `minutes` |
| `list_anomalies` | sites and paths far above their usual request rate | `limit` |
| `list_suggestions` | pending rule suggestions with estimated effect | `limit` |
| `list_rules` | active rules | `kind`, `action`, `host`, `query`, `limit`, `offset` |
| `check_ip` | whether an IP is blocked, challenged or exempt, and by what | `ip`, `host`, `path`, `user_agent` |
| `get_ip_profile` | owner, country, score, signals, recent requests of an IP | `ip`, `minutes` |
| `list_top_ips` | IPs with the most requests, without those already covered by a rule | `minutes`, `limit` |
| `list_suspicious_ips` | IPs by threat score with reasons | `minutes`, `min_score`, `limit` |
| `search_requests` | request log lines, newest first, at most 100 | `ip`, `host`, `country`, `asn`, `path`, `status`, `decision`, `text`, `since_minutes`, `from`, `to` |
| `get_audit_log` | who changed what | `actor`, `action`, `query`, `hours`, `before`, `limit` |

### Write tools (operator)

All of them require `reason` and accept `dry_run`.

| Tool | Does | Arguments |
|---|---|---|
| `block` | blocks (`deny`) or challenges (`challenge`, default) a target | `kind` ip, net, asn, country, fp; `value`; `host`; `action`; `duration` |
| `unblock` | removes a rule | `rule_id` |
| `allow` | exempts an IP or network from every block | `kind` ip, net; `value`; `duration` |
| `apply_suggestion` | creates the rule from a suggestion | `suggestion_id` |
| `undo` | reverts a rule change from the audit log | `audit_id` |

`duration` is one of `1h`, `24h`, `7d`, `idle1d`, `idle7d`, `idle30d` (until that many days pass without a matching request) or `perm`. `host` works only with `kind: country` and `action: deny`. A fingerprint (`fp`) can only be denied.

The answer contains `rule_id` and, when the panel recorded the change in the audit log, `audit_id`. Pass `audit_id` to `undo` to revert it.

### Write tool (admin)

| Tool | Does | Arguments |
|---|---|---|
| `set_global_mode` | `normal`; `permit` turns all protection off; `deny` closes every site to everyone outside the admin allowlist | `mode` |

To go back, call it again with `previous_mode` from the answer. In `deny` mode the panel adds the address of the caller to the allowlist, as it does for a person.

### Resources and prompts

- `serverperimeter://guide`: how requests are decided, what a challenge does, rules for safe changes
- `serverperimeter://decision-order`: the current order of the exempting and blocking layers
- Prompt `triage_attack` (optional `host`): investigate a possible attack and propose a response
- Prompt `daily_review`: short report on the last 24 hours

## Examples

Try a block:

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"block","arguments":{
  "kind":"net","value":"203.0.113.0/24","action":"challenge","duration":"24h",
  "reason":"Login attempts from 14 addresses in this network","dry_run":true}}}
```

The answer contains `estimated_effect_60m`: matched requests and IPs, how many were already blocked, the share that looks like normal traffic, verified bots, and `warnings`. Send the same call without `dry_run` to apply it.

Things to ask an agent:

- "Is example.com under attack? Show me the evidence before you suggest anything."
- "Why is 203.0.113.7 blocked?"
- "Which rules did agents add this week, and why?"

## Troubleshooting

**Certificate errors.** The client does not trust the panel's certificate, usually because it is self-signed or issued for another name. In order of preference:

1. Use a certificate from a public authority and connect with the name it was issued for, not the IP address.
2. Use the bridge with `--ca /path/to/panel-cert.pem`. The name in `SERVERPERIMETER_URL` must still match the certificate.
3. Use the bridge with `--insecure`. The key is then sent without knowing who receives it, so do this only on a network you trust.

Add options to `args`, for example `["/path/to/serverperimeter-mcp.py", "--ca", "/path/to/panel-cert.pem"]`.

**401.** The key is wrong, revoked, or the header is missing. Some clients answer 401 by starting an OAuth sign-in; the panel does not offer one. Fix the header.

**403.** The message says why: the address is not on the panel's allowed list, agent access is turned off, or no API key was used.

**400 with "Unsupported MCP-Protocol-Version".** The client uses a version the panel does not know. The answer lists the supported ones.

**405 on GET.** Expected. The panel does not open a server-to-client stream, and clients continue without it.

**Write tools are missing.** The key needs the operator role and an admin has to turn on "Let agents make changes". Reconnect the client afterwards; the panel does not announce changes to the tool list.

**"Write limit reached".** Wait for the time shown, or raise the limit in the settings.

**The bridge prints nothing.** Its log goes to stderr, which most clients show in their MCP log. To check it by hand:

```sh
export SERVERPERIMETER_URL=https://panel.example.com:6969 SERVERPERIMETER_KEY='<your key>'
echo '{"jsonrpc":"2.0","id":1,"method":"ping"}' | python3 serverperimeter-mcp.py
```
