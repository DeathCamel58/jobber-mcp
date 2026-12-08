# Jobber MCP Server

An MCP server that exposes [Jobber's](https://getjobber.com) GraphQL API as MCP tools. Supports multiple users via OAuth, where each user authenticates with their own Jobber account.

## Architecture

```
MCP Client  <-->  MCP Server (OAuth AS + RS)  <-->  Jobber GraphQL API
```

The server acts as both an OAuth Authorization Server (for MCP clients) and a Resource Server. It proxies OAuth authentication to Jobber and stores tokens in SQLite.

By default each person who connects signs in to Jobber as themselves, and every tool call they make runs as that Jobber user, so they can only do what their Jobber user is permitted to do (see [Per-user authentication](#per-user-authentication-default)).

## Setup

### Prerequisites

- Python 3.12+
- A [Jobber Developer](https://developer.getjobber.com/) app with OAuth credentials
- A publicly accessible URL (e.g., via ngrok) for the OAuth callback

### Installation

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

### Configuration

Create a `.env` file:

```
JOBBER_CLIENT_ID=your-jobber-client-id
JOBBER_CLIENT_SECRET=your-jobber-client-secret
MCP_SERVER_URL=https://your-public-url.example.com
MCP_SERVER_PORT=8000
```

| Variable | Description | Default |
|---|---|---|
| `JOBBER_CLIENT_ID` | Jobber OAuth app client ID | *required* |
| `JOBBER_CLIENT_SECRET` | Jobber OAuth app client secret | *required* |
| `MCP_SERVER_URL` | Public URL of this server (used for OAuth callbacks and metadata) | `http://localhost:8000` |
| `MCP_SERVER_PORT` | Port to listen on | `8000` |
| `JOBBER_ALLOWED_ACCOUNT_ID` | Only let people signed in to this Jobber account connect (see below) | *unset (any account)* |
| `MCP_REFRESH_TOKEN_DAYS` | Maximum age of a connection before the person must sign in to Jobber again, counted from the original sign-in (`0` = never) | `30` |
| `AUDIT_RETENTION_DAYS` | Days to keep audit-trail rows (`0` keeps them forever) | `365` |
| `JOBBER_SHARED_AUTH` | Share one Jobber login across all users (`true`/`false`) | `false` |

Set your Jobber app's redirect URI to `{MCP_SERVER_URL}/jobber/callback`.

#### Per-user authentication (default)

With `JOBBER_SHARED_AUTH` unset or `false`, connecting the connector sends each person through Jobber's login page. The resulting Jobber tokens belong to that person's connection and are used only for their tool calls, so Jobber applies *their* user's permissions (a restricted Jobber user stays restricted through the connector). Each connection has its own `grant_id` that stays the same as the short-lived MCP tokens rotate, and the Jobber tokens for that connection are refreshed independently of everyone else's.

- **Restrict to your company's Jobber account.** Set `JOBBER_ALLOWED_ACCOUNT_ID` to your Jobber account ID; anyone who signs in to a different Jobber account is rejected at the callback. Without it, anyone who can reach the server and has *any* Jobber login can connect (they would only ever see their own account's data). The sign-in is logged as `Jobber sign-in: user '…' (…) in account '…' (<account id>)`, so the first connection tells you the ID to use.
- **Offboarding.** Deactivating the person in Jobber ends their access: the next Jobber token refresh is rejected, which clears their connection. Disconnecting the connector in Claude also revokes it immediately.
- **If a person's Jobber session dies** (revoked, password reset, etc.), only their connection is revoked; Claude then runs the Jobber login again on its own. A temporary Jobber outage never disconnects anyone.

#### Connection lifetime

A connection lasts `MCP_REFRESH_TOKEN_DAYS` (default 30) from the Jobber sign-in. Refreshing the short-lived MCP tokens does not extend it, so everyone signs in to Jobber again about once a month (Claude does this by itself; the person just clicks through). When it expires, the connection and its Jobber tokens are deleted. Lowering the setting takes effect for existing connections at their next refresh.

#### Reliability

- Jobber's cost-based throttling is retried (up to 3 times, waiting for the bucket to refill, never more than 10s per wait); HTTP 429 honours `Retry-After`.
- Requests to Jobber time out after 30s. A timeout is reported as "may or may not have completed, check Jobber before retrying" because a create may have gone through.
- A non-JSON reply from Jobber (e.g. a 502 page) comes back as a tool error rather than crashing the call.
- `jobber_mcp.db` is created owner-only (`0600`) and tightened if it already exists.

#### Audit trail

Every tool call is recorded with the Jobber user behind it: who, which tool, read or write, the arguments, the outcome and how long it took. Entries go to the `audit_log` table in `jobber_mcp.db` and to the journal (logger `jobber_mcp.audit`).

```bash
# journal
journalctl -u jobber-mcp | grep 'jobber_mcp.audit\|tool='

# everything that changed data, newest first
sqlite3 -header -column jobber_mcp.db "
  SELECT datetime(ts,'unixepoch','localtime') AS at, jobber_user_name AS user, tool, outcome, error, args_json
  FROM audit_log WHERE kind = 'write' ORDER BY ts DESC LIMIT 50"

# one person's activity
sqlite3 -header -column jobber_mcp.db "
  SELECT datetime(ts,'unixepoch','localtime') AS at, tool, kind, outcome FROM audit_log
  WHERE jobber_user_name = 'Jane Doe' ORDER BY ts DESC LIMIT 50"
```

- `kind` is `write` for the `create_*` tools and for any `execute_graphql` document that is not a plain query (including anything that cannot be parsed); everything else is `read`.
- `outcome` is `ok`, `error` (GraphQL/transport errors, including "reconnect the connector") or `user_errors` (Jobber refused a mutation with validation messages).
- Rows keep their own copy of the user's name, so history survives a person being disconnected or removed. Arguments are truncated to 1000 characters. They can contain client names, emails and phone numbers, so keep `jobber_mcp.db` private (`chmod 600`).
- Calls on a connection that never signed in to Jobber (shared mode, after the first person) are recorded without a user; the `connection` column (first 8 characters of the grant id) still separates connections.
- Auditing never blocks or fails a tool call. If an entry cannot be written, an error is logged and the call proceeds.

#### Shared authentication

With `JOBBER_SHARED_AUTH=true` (single-tenant; everyone acts as one Jobber user, with that user's permissions), the first person to connect signs in to Jobber and every later connection reuses that one Jobber session without a Jobber login prompt. Jobber rotates refresh tokens on every refresh, so the server keeps exactly one copy of the shared tokens (the `shared_jobber_tokens` row in `jobber_mcp.db`) and serialises all refreshes through it.

If Jobber rejects a refresh (the app was disconnected in Jobber, the client secret changed, or the stored refresh token was spent elsewhere), the server clears that row and tool calls return a "please reconnect" error. The next person to connect the connector is sent through Jobber's login page again, which restores the shared session for everyone.

#### Moving from shared to per-user

Remove `JOBBER_SHARED_AUTH` (or set it to `false`), optionally add `JOBBER_ALLOWED_ACCOUNT_ID`, and restart. The database upgrades itself on startup. Existing connections made before the change cannot be tied to a Jobber user, so each person is asked to sign in to Jobber again the next time their client refreshes (reconnecting the connector may take two attempts: the first clears the stale connection).

### Running

```bash
python jobber_mcp/server.py
```

## Available Tools

| Tool | Description |
|---|---|
| `whoami` | Which Jobber user and account this connection acts as, their role/permission preset, and the areas where their permissions are limited |
| `check_my_permissions` | What the signed-in user can and cannot do in an area (e.g. "invoices"), and which owner/admins can change it. Use for "why can't I do X?" |
| `get_account` | Get current Jobber account info |
| `list_clients` / `get_client` / `create_client` / `update_client` | Manage clients (update: names, company, add email/phone, tags, billing address) |
| `list_properties` / `get_property` / `create_property` / `update_property` | Service addresses (updates keep any address fields you don't change) |
| `list_jobs` / `get_job` / `create_job` | Manage jobs |
| `list_visits` / `get_visit` | The schedule: filter by status, date range, assignee or job |
| `list_invoices` / `get_invoice` / `create_invoice` | Manage invoices |
| `list_quotes` / `get_quote` / `create_quote` / `update_quote` | Manage quotes (update: title, message) |
| `list_requests` / `get_request` / `create_request` / `update_request` | Manage service requests |
| `list_products_and_services` | The catalogue used on quotes and invoices |
| `execute_graphql` | Run raw GraphQL queries and mutations |

Every create/update tool is recorded as a write in the [audit trail](#audit-trail).

### Permissions: "why can't I do that?"

Every call runs as the signed-in person's own Jobber user, so Jobber refuses anything that user isn't permitted to do. Two tools help people understand that:

- `whoami` shows the user, their role (owner, admin, permission preset such as `MANAGER` or `DISPATCHER`) and which permission areas have limits.
- `check_my_permissions` takes an area in plain words and returns, for each matching Jobber permission, what the user `can` and `cannot` do (`read`, `list`, `create`, `write`, `delete`, `manage`, ...), plus the account owner/admins who can change it. It reports exactly what Jobber says and does not guess at what an action needs.

When a Jobber response looks like a permission refusal, the result also carries a `permission_hint` pointing at these tools. The original error is left untouched. Detection is a heuristic over Jobber's error text and codes (so it can miss an unusual wording, and only ever adds the hint); `whoami` and `check_my_permissions` work regardless.

## Connecting from Claude

1. Start the server and ensure it's publicly accessible
2. In Claude, go to Settings > Connectors > Add Connector
3. Enter your server's public URL
4. Click Connect — you'll be redirected to Jobber to authorize
5. After authorization, the tools will be available in your conversations
