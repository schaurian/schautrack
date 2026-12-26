# Schautrack for AI assistants (MCP)

Every Schautrack server has an [MCP](https://modelcontextprotocol.io) endpoint at
`/api/mcp`. Connect Claude, or any other MCP client, and you can ask things like
"what did I eat today?", "log 300 kcal oatmeal" or "how is my weight trending?".

- **Transport:** Streamable HTTP, stateless, with plain JSON responses.
- **Auth:** the personal access tokens of the [REST API](api-v1.md), sent as
  `Authorization: Bearer stk_…`. OAuth is not offered, so a client must be able to
  send a static header. Session cookies are never accepted.
- **Self-hosted:** your instance already has the endpoint. Use your own host in
  the examples below.

## 1. Create a token

In Schautrack, open **Settings → API tokens**, create a token and copy it. You
see it only once. Grant only the scopes the assistant needs:

| To let the assistant… | Grant |
|---|---|
| read your days and entries | `entries:read` |
| log, edit and delete food | `entries:write` |
| read or log weight | `weight:read` / `weight:write` |
| read or tick off todos | `todos:read` / `todos:write` |
| see the weight plan | `plan:read` |
| search saved foods | `foods:read` (logging one needs `entries:write`) |

A `:write` scope includes the matching `:read`. A tool that needs a scope the
token lacks fails with a 403 that names the scope; nothing is changed. Revoke the
token in Settings to cut off the assistant at once.

## 2. Connect your client

Replace `https://schautrack.example.com` with your server and `stk_…` with your token.

**Claude Code**

```sh
claude mcp add --transport http schautrack https://schautrack.example.com/api/mcp \
  --header "Authorization: Bearer stk_…"
```

**Claude Desktop.** Desktop connects to remote servers with a header through
the [`mcp-remote`](https://www.npmjs.com/package/mcp-remote) bridge, which needs
Node.js. Add this to `claude_desktop_config.json` (Settings → Developer → Edit
Config) and restart Desktop:

```json
{
  "mcpServers": {
    "schautrack": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://schautrack.example.com/api/mcp",
               "--header", "Authorization:${SCHAUTRACK_AUTH}"],
      "env": { "SCHAUTRACK_AUTH": "Bearer stk_…" }
    }
  }
}
```

The header value goes in `env` with no space after the colon in `args`, so the
bridge works on Windows too, where arguments with spaces get split.

**VS Code** (`.vscode/mcp.json`):

```json
{
  "servers": {
    "schautrack": {
      "type": "http",
      "url": "https://schautrack.example.com/api/mcp",
      "headers": { "Authorization": "Bearer stk_…" }
    }
  }
}
```

**Cursor** (`~/.cursor/mcp.json`) and other clients that use the `mcpServers` format:

```json
{
  "mcpServers": {
    "schautrack": {
      "url": "https://schautrack.example.com/api/mcp",
      "headers": { "Authorization": "Bearer stk_…" }
    }
  }
}
```

**Try it with the MCP Inspector:** run `npx @modelcontextprotocol/inspector`
and choose transport *Streamable HTTP*. Enter the URL, and under
*Authentication* the header `Authorization` with the value `Bearer stk_…`.

## Tools

Dates are `YYYY-MM-DD` in the account's time zone, and a date you leave out
means today. Energy is in kcal, macros are in grams, and weight is in the
account's unit.

| Tool | What it does | Scope |
|---|---|---|
| `get_day` | A day's entries and totals against the goals | `entries:read` |
| `get_entry` | One entry by id | `entries:read` |
| `log_entry` | Log food: calories, name, optional macros | `entries:write` |
| `update_entry` | Change fields of an entry; `null` clears a name or macro | `entries:write` |
| `delete_entry` | Delete an entry | `entries:write` |
| `log_weight` | Record a day's weight, optionally body fat | `weight:write` |
| `get_weight_history` | Weight readings, optionally in a date range | `weight:read` |
| `get_todos` | The todos due on a day and whether each is done | `todos:read` |
| `set_todo_done` | Tick a todo off (or back on) for a day | `todos:write` |
| `get_goals` | Calorie and macro goals, weight unit, time zone | any token |
| `get_plan` | The weight plan: trend, BMI, goal and calorie budget | `plan:read` |
| `search_saved_foods` | Find saved foods by name | `foods:read` |
| `track_saved_food` | Log a saved food, optionally several units | `entries:write` |

`log_entry` and `track_saved_food` take an optional `idempotency_key`. A call
retried with the same key logs once, as with the REST API's `Idempotency-Key`.

## How it works

The endpoint is a thin adapter over `/api/v1` (`internal/handler/mcp.go`). Each
tool call becomes an in-process request to the real v1 route table and carries
the caller's own bearer token. Token checks, scopes, validation, idempotency and
the per-token rate limit (`RATE_LIMIT_API_TOKEN`) are therefore the same as for
REST. The endpoint shares the per-IP limit of `/api/v1` (`RATE_LIMIT_API`).
Token management is deliberately absent: a token cannot mint tokens.
