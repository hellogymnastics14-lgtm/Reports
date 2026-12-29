# SUPERBIA v0.1.0 — Public HTTP + MCP Surface Analysis

- **Target:** `https://superbia.yoshihide.dpdns.org`
- **Probe window:** Tue, 29 Dec 2026 16:08–16:14 GMT (per response `date` headers and `cf-ray` timestamps)
- **Method:** Read-only `curl` HTTP probes + live `superbia_superbia command=list` / `list_autoexec` calls through the MCP harness
- **Access boundary observed:** No OAuth bearer token, no dynamic client registration, no account creation, no writes outside `/projects/superbia-re/`. Only a deliberately invalid bearer token (`not-a-real-token`) was sent to `/mcp`.
- **Evidence files retained locally:** `mcp.headers`, `mcp.lua`, `script.headers`, `script.lua` (1,010,935 bytes), `boss_decode.py`

---

## 1. Endpoint Table

Auth column meanings: **none** = request returned data without credentials; **bearer required** = 401 without valid token; **form/json validation** = endpoint validates body format before/without issuing credentials.

| Method | Path | Auth | Observed status | Observed body / behavior | Source command |
|---|---|---|---|---|---|
| GET | `/health` | none | 200 | `{"channels":19,"name":"SUPERBIA","ok":true,"public_url":"https://superbia.yoshihide.dpdns.org","version":"0.1.0"}` (113 bytes) | `curl -sS -i https://superbia.yoshihide.dpdns.org/health` |
| GET | `/mcp` | none observed | 200 | Lua bootstrap (225 bytes); sets `__SUPERBIA_SCRIPT_URL` to `/script?v=<epoch-ms>`, then `game:HttpGet`, `loadstring`, `chunk()`; `v` changed between requests (`1798560567020` saved vs `1798560776630` later) | `curl -sS -i https://superbia.yoshihide.dpdns.org/mcp` |
| GET | `/script` / `/script?v=...` | none | 200 | 1,010,935-byte WeAreDevs-obfuscated Lua (`--[[ v1.0.0 https://wearedevs.net/obfuscator ]] return(function(...)`); identical SHA-256 for `?v=1798560567020`, `?v=1`, `?v=deadbeef` | `curl -sS https://superbia.yoshihide.dpdns.org/script?v=1 \| sha256sum` |
| GET | `/.well-known/oauth-protected-resource` | none | 200 | 217-byte JSON: authorization server, bearer header, resource `/mcp`, resource name `SUPERBIA`, scope `superbia` | `curl -sS -i https://superbia.yoshihide.dpdns.org/.well-known/oauth-protected-resource` |
| GET | `/.well-known/oauth-authorization-server` | none | 200 | 573-byte JSON OAuth metadata | `curl -sS -i https://superbia.yoshihide.dpdns.org/.well-known/oauth-authorization-server` |
| GET | `/.well-known/openid-configuration` | none | 200 | Same 573-byte JSON as authorization-server metadata | `curl -sS -i https://superbia.yoshihide.dpdns.org/.well-known/openid-configuration` |
| POST | `/mcp` | bearer required | 401 | 68-byte JSON `{"error":"unauthorized","error_description":"Bearer token required"}` + `WWW-Authenticate` resource metadata | `curl -sS -i -X POST https://superbia.yoshihide.dpdns.org/mcp -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"surface-probe","version":"0.0.0"}}}'` |
| POST | `/mcp` | invalid bearer | 401 | Identical 68-byte 401 JSON when sent `Authorization: Bearer not-a-real-token` | same POST with `-H 'Authorization: Bearer not-a-real-token'` |
| OPTIONS | `/mcp` | none | 200 | Empty body; `allow: GET,HEAD,POST`; `access-control-allow-headers: *`, `access-control-allow-methods: *`, `access-control-allow-origin: *` | `curl -sS -i -X OPTIONS https://superbia.yoshihide.dpdns.org/mcp -H 'Origin: https://probe.invalid' -H 'Access-Control-Request-Method: POST' -H 'Access-Control-Request-Headers: authorization,content-type'` |
| GET | `/` | none | 200 | 20,745-byte HTML landing page; opens with stray blank lines + `og:title`/`og:description` meta then `<!doctype html>`; no form | `curl -sS -i https://superbia.yoshihide.dpdns.org/ \| wc -c` |
| GET | `/robots.txt` | none | 200 | 2,676-byte `text/plain`; Cloudflare managed content signals (`Content-Signal: search=yes,ai-train=no,use=reference`, `Allow: /`), many AI crawlers `Disallow: /` | `curl -sS -i https://superbia.yoshihide.dpdns.org/robots.txt` |
| GET | `/oauth/authorize` | none/query | 200 | 1,829-byte HTML containing `Authorization failed.`; no visible form/fields with no parameters | `curl -sS -i https://superbia.yoshihide.dpdns.org/oauth/authorize` |
| POST | `/oauth/token` | form required | 415 | 73-byte body: ``Form requests must have `Content-Type: application/x-www-form-urlencoded` `` | `curl -sS -i -X POST https://superbia.yoshihide.dpdns.org/oauth/token` |
| POST | `/oauth/token` | form body | 400 | 96-byte JSON `{"error":"unsupported_grant_type","error_description":"Use authorization_code or refresh_token"}` for empty form body | `curl -sS -i -X POST https://superbia.yoshihide.dpdns.org/oauth/token -H 'Content-Type: application/x-www-form-urlencoded' --data ''` |
| POST | `/oauth/register` | JSON metadata | 400 | 94-byte JSON `{"error":"invalid_client_metadata","error_description":"Invalid client registration metadata"}` for JSON `{}` | `curl -sS -i -X POST https://superbia.yoshihide.dpdns.org/oauth/register -H 'Content-Type: application/json' --data '{}'` |
| POST | `/oauth/revoke` | form body | 200 | Empty body (0 bytes) for empty form request | `curl -sS -i -X POST https://superbia.yoshihide.dpdns.org/oauth/revoke -H 'Content-Type: application/x-www-form-urlencoded' --data ''` |
| GET | `/oauth/register`, `/oauth/token`, `/oauth/revoke` | none | 405 | Empty body; `allow: POST`; `content-length: 0`; `cache-control: no-store` (headers confirmed on `/oauth/token`) | `curl -sS -i https://superbia.yoshihide.dpdns.org/oauth/token` |
| GET | `/favicon.ico`, `/channel`, `/poll`, `/result`, `/client.lua`, `/poll?channel=x`, `/result?channel=x`, `/mcp/status`, `/status`, `/register`, `/token`, `/authorize` | none | 404 | 9-byte `text/plain` body `not found\n` | individual `curl -sS -i` GET probes |

---

## 2. Detailed Probe Evidence

### 2.1 Common response headers

Observed across probes:

```http
server: cloudflare
cf-cache-status: DYNAMIC
access-control-allow-origin: *
access-control-expose-headers: mcp-session-id,mcp-protocol-version,www-authenticate
cache-control: no-store
referrer-policy: no-referrer
x-content-type-options: nosniff
vary: origin, access-control-request-method, access-control-request-headers
```

`/robots.txt` showed `cf-cache-status: MISS`; `/favicon.ico` showed `cf-cache-status: EXPIRED`. Cloudflare `cf-ray` regions varied (`SIN`, `HKG`, `NRT`).

Saved exact `GET /mcp` headers (`mcp.headers`):

```http
HTTP/2 200 
date: Tue, 29 Dec 2026 16:08:08 GMT
content-type: text/plain; charset=utf-8
content-length: 225
access-control-allow-origin: *
access-control-expose-headers: mcp-session-id,mcp-protocol-version,www-authenticate
cache-control: no-store
referrer-policy: no-referrer
vary: origin, access-control-request-method, access-control-request-headers
x-content-type-options: nosniff
nel: {"report_to":"cf-nel","success_fraction":0.0,"max_age":604800}
cf-cache-status: DYNAMIC
report-to: {"group":"cf-nel","max_age":604800,"endpoints":[{"url":"https://b.nel.cloudflare.com/report?s=v2%3Adz6Iuh3ZPfFMVHEj%2B0P37PA29%2BhlDYMBl%2Fc1OJ5CVIqC2rapHrKvXEsiKZcuaNmQCPPM9ZCwQUREm%2F3jIowFAZz9FTjSEL2GmnGmjMi3N8JDsWVsnqbQuf7%2FNCT8muvDQ7SoyGYm3c2n6W4a9E6o"}]}
server: cloudflare
cf-ray: a71a0fcd1ba0fd33-SIN
alt-svc: h3=":443"; ma=86400
```

Saved exact `GET /script` headers (`script.headers`):

```http
HTTP/2 200 
date: Tue, 29 Dec 2026 16:08:21 GMT
content-type: text/plain; charset=utf-8
content-length: 1010935
access-control-allow-origin: *
access-control-expose-headers: mcp-session-id,mcp-protocol-version,www-authenticate
cache-control: no-store
referrer-policy: no-referrer
vary: origin, access-control-request-method,access-control-request-headers
x-content-type-options: nosniff
nel: {"report_to":"cf-nel","success_fraction":0.0,"max_age":604800}
cf-cache-status: DYNAMIC
report-to: {"group":"cf-nel","max_age":604800,"endpoints":[{"url":"https://b.nel.cloudflare.com/report?s=v2%3A4VOPUOrPKsg98%2F%2BfyApx1mhjDR%2BG06tpTtH2uj6%2FV6S%2BPoIXHaGUDjYp59a3l2LJufBfS6OMVnM8GUneSOXGFIlTvHdaXmjnz%2B1W33bjSFi5AinLCX2bIyAXmjiIJKpb6USq4BRDXSvdjSM8PfWN"}]}
server: cloudflare
cf-ray: a71a10199c5bb3ee-SIN
alt-svc: h3=":443"; ma=86400
```

### 2.2 `GET /health`

Command:

```bash
curl -sS -i 'https://superbia.yoshihide.dpdns.org/health'
```

Observed body:

```json
{"channels":19,"name":"SUPERBIA","ok":true,"public_url":"https://superbia.yoshihide.dpdns.org","version":"0.1.0"}
```

`channels: 19` is a live counter; its exact semantics (registered executors vs recently active channels) are `<unverified>`.

### 2.3 `GET /mcp` — Lua bootstrap, not MCP-over-GET

Command:

```bash
curl -sS -i 'https://superbia.yoshihide.dpdns.org/mcp'
```

Observed body (`mcp.lua`, 225 bytes):

```lua
local __SUPERBIA_SCRIPT_URL = "https://superbia.yoshihide.dpdns.org/script?v=1798560567020"
local source = game:HttpGet(__SUPERBIA_SCRIPT_URL)
local chunk, err = loadstring(source)
if not chunk then
    error(err)
end
chunk()
```

The query value `v` is a fresh epoch-millisecond cache-buster: verified `v=1798560567020` (saved) and `v=1798560776630` (later probe) over the same probe window. `cache-control: no-store` is present on both `/mcp` and `/script`.

### 2.4 `GET /script` — obfuscated client

Commands:

```bash
curl -sS 'https://superbia.yoshihide.dpdns.org/script?v=1798560567020' | sha256sum
curl -sS 'https://superbia.yoshihide.dpdns.org/script?v=1' | sha256sum
curl -sS 'https://superbia.yoshihide.dpdns.org/script?v=deadbeef' | sha256sum
```

Observed properties:

- Status: `200`
- `content-type: text/plain; charset=utf-8`
- `content-length: 1010935`
- SHA-256 (identical across all tested `v` values): `56f613e9b808a043da858ffd85f302f3052d532a1c986de952613033a166a1cd`
- First line: `--[[ v1.0.0 https://wearedevs.net/obfuscator ]] return(function(...)`
- Local copy: `/projects/superbia-re/script.lua`

So the `v` parameter is a cache key only; the script content is invariant across tested values.

### 2.5 OAuth discovery

`GET /.well-known/oauth-protected-resource` (217 bytes):

```json
{"authorization_servers":["https://superbia.yoshihide.dpdns.org"],"bearer_methods_supported":["header"],"resource":"https://superbia.yoshihide.dpdns.org/mcp","resource_name":"SUPERBIA","scopes_supported":["superbia"]}
```

`GET /.well-known/oauth-authorization-server` and `GET /.well-known/openid-configuration` both returned the same 573-byte body:

```json
{"authorization_endpoint":"https://superbia.yoshihide.dpdns.org/oauth/authorize","code_challenge_methods_supported":["S256"],"grant_types_supported":["authorization_code","refresh_token"],"issuer":"https://superbia.yoshihide.dpdns.org","registration_endpoint":"https://superbia.yoshihide.dpdns.org/oauth/register","response_types_supported":["code"],"revocation_endpoint":"https://superbia.yoshihide.dpdns.org/oauth/revoke","scopes_supported":["superbia"],"token_endpoint":"https://superbia.yoshihide.dpdns.org/oauth/token","token_endpoint_auth_methods_supported":["none"]}
```

Implications:

- Authorization server and resource server are the same origin.
- PKCE `S256` is advertised.
- Public clients: `token_endpoint_auth_methods_supported: ["none"]`.
- Only `authorization_code` and `refresh_token` grants advertised.
- Scope set is exactly `["superbia"]`.

### 2.6 `POST /mcp` — bearer gate

No-auth request:

```bash
curl -sS -i -X POST 'https://superbia.yoshihide.dpdns.org/mcp' \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"surface-probe","version":"0.0.0"}}}'
```

Observed status and body:

```http
HTTP/2 401
www-authenticate: Bearer resource_metadata="https://superbia.yoshihide.dpdns.org/.well-known/oauth-protected-resource"
cache-control: no-store
...
```

```json
{"error":"unauthorized","error_description":"Bearer token required"}
```

With invalid token:

```bash
curl -sS -i -X POST 'https://superbia.yoshihide.dpdns.org/mcp' \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer not-a-real-token' \
  --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"surface-probe","version":"0.0.0"}}}'
```

Returned the identical 401 body. Note that `POST /mcp` is the MCP JSON-RPC endpoint; `GET /mcp` is reused as the Roblox executor Lua bootstrap. This dual-method overload matches the page instructions (`loadstring(game:HttpGet("https://.../script"))()`) and the bootstrap served on `GET /mcp`.

### 2.7 `OPTIONS /mcp` — permissive CORS

```bash
curl -sS -i -X OPTIONS 'https://superbia.yoshihide.dpdns.org/mcp' \
  -H 'Origin: https://probe.invalid' \
  -H 'Access-Control-Request-Method: POST' \
  -H 'Access-Control-Request-Headers: authorization,content-type'
```

Observed:

```http
HTTP/2 200
access-control-allow-headers: *
access-control-allow-methods: *
access-control-allow-origin: *
allow: GET,HEAD,POST
content-length: 0
cache-control: no-store
...
```

`allow: GET,HEAD,POST` and the CORS wildcard indicate GET (Lua loader), HEAD, and POST (MCP JSON-RPC) are the intended method set.

### 2.8 OAuth endpoint validation behavior

- `POST /oauth/token` with no `Content-Type` → `415` plain text:
  ``Form requests must have `Content-Type: application/x-www-form-urlencoded` ``
- `POST /oauth/token` with form content type and empty body → `400` JSON:
  `{"error":"unsupported_grant_type","error_description":"Use authorization_code or refresh_token"}`
- `POST /oauth/register` with JSON `{}` → `400` JSON:
  `{"error":"invalid_client_metadata","error_description":"Invalid client registration metadata"}`
- `POST /oauth/revoke` with empty form → `200` and 0-byte body.
- `GET` on `/oauth/register`, `/oauth/token`, `/oauth/revoke` → `405` with `allow: POST`.
- `GET /oauth/authorize` with no query → `200` HTML containing `Authorization failed.`; no form controls rendered without valid authorization parameters.

### 2.9 Landing page, robots, and 404 probes

- `GET /` → `200`, 20,745-byte HTML page. Extracts:
  - `og:title`: `Superbia`
  - `og:description`: `Let AI agents script on your Roblox client directly.`
  - Shows the MCP URL, in-game loader `loadstring(game:HttpGet("https://superbia.yoshihide.dpdns.org/script"))()`, key link at `vampauth.com`, Discord and `yoshihide.dpdns.org` links, footer, inline JS effects; no form.
  - Opening bytes include stray blank lines before `<meta property="og:title" ...>`, then `<!doctype html>`.
- `GET /robots.txt` → `200` `text/plain`, 2,676 bytes, Cloudflare managed content signals: `User-agent: *`, `Content-Signal: search=yes,ai-train=no,use=reference`, `Allow: /`, then many named AI crawlers with `Disallow: /`.
- Public 404 probes returned `404` with 9-byte `text/plain` body `not found\n` for:
  `/favicon.ico`, `/channel`, `/poll`, `/result`, `/client.lua`, `/poll?channel=x`, `/result?channel=x`, `/mcp/status`, `/status`, `/register`, `/token`, `/authorize`.

---

## 3. MCP Command / Tool Inventory

Live `superbia_superbia command=list` returned `commands` (22 entries), `skills`, `tools`, and `workflow` metadata. `list` is the discovery command; the remaining 21 entries are operational tools.

| # | Name | Params | Description (observed) |
|---:|---|---|---|
| 1 | `list` | none | List tools and subcommands. |
| 2 | `eval` | `code`, `timeout_ms` | Compile and execute Luau source with LuauVM inside the Roblox client. Returns result, print/warn logs, mode, and duration. |
| 3 | `eval_multiple` | `scripts`, `timeout_ms` | Run multiple Luau scripts at once in parallel coroutines with LuauVM. Each script returns independently; collected per index with `duration_ms`. |
| 4 | `inspect_remoteevents` | `duration`, `remoteeventobject`, `timeout_ms` | Observe `RemoteEvent`, `UnreliableRemoteEvent`, `RemoteFunction`, and `BindableEvent` traffic. Returns object path, args, elapsed ms. |
| 5 | `inspect_hierarchy` | `start`, `timeout_ms` | Map DataModel (or given instance path) tree as JSON nodes with path/name/class/depth/child count/value data. |
| 6 | `readconsole` | `limit`, `since`, `filter`, `timeout_ms` | Read `LogService:GetLogHistory()` entries from the Roblox client. |
| 7 | `read` | `path`, `offset`, `limit`, `timeout_ms` | Read a file from the executor workspace. |
| 8 | `write` | `path`, `content`, `append`, `timeout_ms` | Write or append a file in the executor workspace; creates parent folders. |
| 9 | `edit` | `path`, `old`, `new`, `replace_all`, `timeout_ms` | Replace exact text in a workspace file. |
| 10 | `patch` | `path`, `edits`, `patch`, `timeout_ms` | Apply a list of edits or a unified diff to a workspace file. |
| 11 | `glob` | `pattern`, `root`, `max_results`, `timeout_ms` | Find workspace files by glob pattern. |
| 12 | `grep` | `pattern`, `path`, `root`, `include`, `max_results`, `case_sensitive`, `regex`, `context`, `timeout_ms` | Search workspace files by substring or Lua pattern. |
| 13 | `question` | `spec`, `timeout_ms` | Minimal in-game question panel returning submitted values, cancel, or timeout. Field types: text, textarea, select, slider, toggle, button; custom answer field always present. |
| 14 | `skills` | none | List installed skills with name and description. |
| 15 | `skill` | `name` | Load `/skills/<name>/SKILL.md`; case-insensitive name; only on explicit user request. |
| 16 | `say` | `text`, `kind` | Send agent status/progress/response text to the Roblox client event stream. |
| 17 | `render_ui` | `object`, `path`, `viewport`, `transparent`, `timeout_ms` | Rasterize Roblox GUI tree via Pinevex (CPU Skia); returns PNG inline as MCP image block. Input is `object` (Pinevex JSON) or `path` (live client GUI captured/converted). |
| 18 | `virtual_input` | `action`, `x`, `y`, `x2`, `y2`, `dx`, `dy`, `button`, `key`, `keys`, `text`, `sequence`, `steps`, `duration_ms`, `delay_ms`, `clicks`, `delta`, `touch_id`, `value`, `timeout_ms` | Virtual input injection for mouse, keyboard, touch, gamepad, and utility actions (`wait`, `sequence`, `state`). |
| 19 | `luan` | `luan_action`, `source`, `term`, `expected`, `lhs`, `rhs`, `args`, `name`, `session`, `fuel`, `timeout_ms` | Run bundled dependent-type proof checker (`getgenv().luan`, github.com/aka-yoshihide/luan). Actions: run, try_run, trace, infer, eval, eval_nat, check, def_eq, inspect, names, fork, reset; sessions persist client-side. |
| 20 | `set_autoexec` | `name`, `content`, `run` | Write file into `SuperbiaAutoexec/`; runs automatically each connector load. Optional `run=true` executes immediately. |
| 21 | `del_autoexec` | `name` | Delete file from `SuperbiaAutoexec/`. |
| 22 | `list_autoexec` | none | List files in `SuperbiaAutoexec/` with sizes. |

Additional observed top-level metadata:

```json
{
  "skills": {
    "rule": "Do not load skills by default. Load only on an explicit user request such as 'load skill <name> for ...'."
  },
  "tools": [
    { "kind": "command shell", "name": "superbia" }
  ]
}
```

`workflow` contains the harness guidance keys: `eval_multiple_rule`, `eval_unit`, `failure_rule`, `file_example`, `first_action`, `gui_example`, `house_example`, `mechanic_example`, `priority`, `rule` (values captured from the live response; e.g. `priority: "BUILD > THINK > BUILD. Action first; thinking chooses next action from last result."`).

---

## 4. Protocol Diagram (inferred from observed surface)

```
                         ┌─────────────────────────────────────────────┐
                         │        MCP client (agent side)              │
                         │  opencode.json: type=remote, url=/mcp       │
                         └──────────────────┬──────────────────────────┘
                                            │
              1. OAuth discovery / token   │  2. POST /mcp + Bearer token
                 (GET .well-known/...)      │     (JSON-RPC / MCP body)
                                            ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│                     Cloudflare edge → SUPERBIA v0.1.0                        │
│                                                                              │
│  GET  /health                                → {name, version, channels:19} │
│  GET  /mcp                                   → Lua bootstrap (text/plain)    │
│  POST /mcp                                   → 401 here w/o bearer;          │
│                                                protected MCP JSON-RPC path   │
│  OPTIONS /mcp                                → 200, allow GET,HEAD,POST      │
│  GET  /.well-known/oauth-protected-resource                                    │
│  GET  /.well-known/oauth-authorization-server                                  │
│  GET  /.well-known/openid-configuration                                        │
│  POST /oauth/register | /oauth/token | /oauth/revoke                           │
│  GET  /oauth/authorize                       → HTML auth flow                  │
│  GET  /script?v=<epoch-ms>                   → 1,010,935 B obfuscated Lua      │
│  GET  /                                      → marketing page                   │
│  GET  /robots.txt                            → Cloudflare signals              │
└───────────────────────────────┬──────────────────────────────────────────────┘
                                │
                                │ 3. Internal channel binding: <unverified>
                                │    (public GET /poll, /result, /channel = 404)
                                ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│                     Roblox executor (client side)                            │
│                                                                              │
│  getgenv().CHANNEL_ID = "sb2_hT_wy9cmE1McMHCOGw1ZEfGYqeoW6g82.vVLMSBCgHanTqEa2U-pMNw"
│  game:HttpGet("https://superbia.yoshihide.dpdns.org/mcp")                    │
│      → bootstrap sets __SUPERBIA_SCRIPT_URL = /script?v=<epoch-ms>           │
│  game:HttpGet(__SUPERBIA_SCRIPT_URL)                                         │
│      → 1,010,935-byte WeAreDevs-obfuscated Lua                               │
│  loadstring(source)(); chunk()                                               │
│      → executor participates in channel transport                           │
│        (long-poll / WebSocket / other: <unverified>)                         │
└──────────────────────────────────────────────────────────────────────────────┘
```

Key observations and limits:

- **Agent side:** OAuth 2.1-style resource metadata on the same origin; `POST /mcp` requires `Authorization: Bearer`. `access-control-expose-headers` advertises `mcp-session-id`, `mcp-protocol-version`, and `www-authenticate`, implying session/protocol headers may be returned after successful auth, but this is `<unverified>` because no valid token was used.
- **Executor side:** `superbia.lua` sets `getgenv().CHANNEL_ID = "sb2_hT_wy9cmE1McMHCOGw1ZEfGYqeoW6g82.vVLMSBCgHanTqEa2U-pMNw"` before loading the `/mcp` bootstrap. The executor does **not** send an OAuth bearer; instead the channel binding appears to be `CHANNEL_ID`-based (prefixed `sb2_`, 56-ish characters after the dot), while the agent side is OAuth-authenticated. Exact binding format and transport are `<unverified>`.
- **No public long-poll/WebSocket/SSE endpoint observed:** Public `/poll`, `/result`, `/channel`, `/client.lua` all return `404 not found`. `GET /mcp` is not SSE (it is a plain Lua bootstrap with `content-length` and `no-store`). Thus the executor↔backend channel is hidden behind the obfuscated script or an authenticated/non-public route `<unverified>`.
- **Channel count:** `/health` reports `channels: 19`; likely active/registered executor channels, semantics `<unverified>`.
- **GET /script cache-buster:** `/mcp` emits fresh `?v=<epoch-ms>`, but `/script` content SHA-256 was invariant across `v=1798560567020`, `v=1`, and `v=deadbeef`. Obfuscation is WeAreDevs v1.0.0.

---

## 5. Comparison with `/projects/superbia-lite/mcplite.py`

`/projects/superbia-lite/mcplite.py` is a local prototype relay exposed on `127.0.0.1`. Observed architecture from reading the file:

| Axis | `superbia-lite` (`mcplite.py`) | Production `superbia.yoshihide.dpdns.org` | Implication |
|---|---|---|---|
| Agent MCP transport | Local stdio JSON-RPC MCP server | Public HTTPS `POST /mcp` requiring OAuth bearer | Production moves agent↔relay transport from stdio to remote HTTP MCP |
| Public URL | `127.0.0.1` local relay | `https://superbia.yoshihide.dpdns.org` behind Cloudflare | Production adds TLS, Cloudflare edge, and CORS |
| OAuth | None | OAuth metadata + `/oauth/authorize`, `/oauth/token`, `/oauth/register`, `/oauth/revoke`; PKCE `S256`; scope `superbia`; bearer in header | Production gates agent calls with OAuth; prototype relied on channel+token |
| Executor relay endpoints | `GET /poll`, `POST /result`, `GET /health`, `GET /client.lua`, `POST /mcp` | Only `GET /health`, `GET /mcp` (Lua loader), `POST /mcp` (MCP), `/script`, OAuth/well-known; `/poll`, `/result`, `/client.lua` are 404 publicly | Production hides or replaces executor poll/result transport |
| Auth for executor relay | Query params `channel` + `token` on relay paths | Executor sets `getgenv().CHANNEL_ID` then fetches `/mcp` → `/script`; no public relay route | Channel binding moved behind obfuscated client / private route `<unverified>` |
| Bootstrap path | `GET /client.lua` | `GET /mcp` returns Lua bootstrap referencing `/script?v=...`; `GET /script` returns obfuscated Lua | Path and content changed; production injects cache-buster and obfuscates |
| Server identity | `superbia-lite` v1.0.0 | `SUPERBIA` v0.1.0 (`/health`) | Different product name/version; production is newer/different deployment |
| Health payload | `GET /health` | `GET /health` → `{channels, name, ok, public_url, version}` | Production health exposes public URL and channel count |
| MCP protocol version | `2024-11-05` (from prototype's MCP initialize response) | `<unverified>` — 401 prevented initialize response capture | Do not assume production still negotiates `2024-11-05` |
| Tool count | 8 tools | `list` + 21 operational commands = 22 entries | Production command surface is substantially larger (file/UI/luan/input/etc.) |
| Timeout/polling | 20s poll; 30s default timeout; max 600s; one job in flight | Not directly observable via public probes; `timeout_ms` appears across most tool params | Prototype long-poll model not visibly exposed; production transport `<unverified>` |
| Session handling | Local process state; no MCP session header observed | CORS exposes `mcp-session-id`, `mcp-protocol-version`; actual session semantics `<unverified>` | Production likely supports MCP sessions, must be confirmed with valid bearer |

Bottom line: production is **not** a thin reverse proxy of `mcplite.py`'s relay. It preserves the channel/executor concept (`CHANNEL_ID`, `GET /health` with channel count) but wraps agent access in OAuth-protected remote MCP on `POST /mcp`, reuses `GET /mcp` for a Lua bootstrap, serves the obfuscated client from `/script`, and does not publicly expose `/poll`, `/result`, or `/client.lua`.

---

## 6. Exact `list_autoexec` No-Executor Error

Calling the harmless command through the MCP harness without a live executor returned:

```json
{"error":{"type":"tool.execution","message":"{\n  \"error\": \"Execute the script on your executor.\"\n}"},"content":[]}
```

This shows the tool path exists in the command inventory, but execution fails until the Roblox executor has loaded the client and bound its channel. It confirms the MCP layer does not itself execute Luau; it forwards to an attached client channel (consistent with `/health` channel tracking and `CHANNEL_ID` bootstrap).

---

## 7. Unknowns and Next Probes

| Unknown | Current status | Next probe / how to close |
|---|---|---|
| Production MCP `initialize` result (protocol version, server name, capabilities) | `<unverified>` — 401 without valid bearer | Use a valid OAuth token (`POST /oauth/token` authorization_code + PKCE) and send JSON-RPC `initialize` to `/mcp`. Do not perform registration/account creation unless scope is expanded. |
| `mcp-session-id` / `mcp-protocol-version` response header values and session stickiness | `<unverified>` — only listed in `access-control-expose-headers` | With valid bearer, inspect `POST /mcp` response headers on initialize and a follow-up `tools/list` / `tools/call`; test whether session ID is mandatory. |
| Executor↔backend transport (long-poll vs WebSocket vs SSE vs HTTPS request/response) | `<historical: unresolved during 2026-12-29 probe window; resolved — see TEARDOWN.md:70 and EVIDENCE.md:30>` — public `/poll`, `/result`, `/channel`, `/client.lua` all 404; `GET /mcp` is Lua, not SSE | Deobfuscate `/projects/superbia-re/script.lua` (analyze endpoint strings/URLs using `boss_decode.py`) or capture executor egress to identify the actual endpoint/protocol. |
| How `CHANNEL_ID` is validated and whether it is a secret | `<unverified>` — value read from `/projects/superbia.lua`: `sb2_hT_wy9cmE1McMHCOGw1ZEfGYqeoW6g82.vVLMSBCgHanTqEa2U-pMNw` | Check obfuscated script for how `CHANNEL_ID` is attached to requests; test whether an executor route exists using the observed channel ID only in a controlled read-only probe after identifying the route. |
| OAuth client registration schema and authorization page flow | `<unverified>` beyond `{}` rejection and no-param `authorization failed` | Inspect page HTML/JS for required fields, or test non-mutating invalid metadata payloads to map required fields. Full registration is outside the read-only boundary used here. |
| Token lifetimes, refresh token behavior, revocation semantics | `<unverified>` — no valid token obtained | Requires completing authorization code flow; inspect token response and expiry. |
| `channels: 19` and `/health` stability | Observed once at 19; time-series unverified | Repeated `GET /health` sampling to see whether count changes with executor attach/detach and whether it leaks channel identifiers elsewhere. |
| `HEAD` / conditional request behavior (`allow: GET,HEAD,POST`) | `<unverified>` — only GET/POST/OPTIONS tested | `curl -sS -I https://.../mcp`, `/script`, `/health`; test `If-None-Match`/`Range` handling. |
| `/script` obfuscated payload decoding and hidden routes | `<historical: unresolved during 2026-12-29 probe window; resolved — see TEARDOWN.md:25,70 and EVIDENCE.md:20>` — body saved but not fully deobfuscated in this analysis | Run/complete `boss_decode.py` review and string extraction against `script.lua`; look for URL paths, WebSocket constructors, channel headers, and retry/backoff constants. |
| Rate limiting / Cloudflare behavior on `/mcp` and `/oauth/*` | `<unverified>` | Bounded probe with distinct methods only if needed; avoid noisy brute force. |
| Whether `GET /mcp` requires or ignores an `Authorization` header | `<unverified>` — no-auth GET returned Lua bootstrap | Send valid/invalid bearer with GET `/mcp` and compare; verify whether GET is intentionally public or just does not check auth. |
| Exact `GET /oauth/authorize` full HTML body and available query parameters | `<unverified>` beyond 1,829-byte failure page | Inspect saved response or repeat with `-o` inside `/projects/superbia-re/`; check for embedded JS/form action. |

---

## 8. Probe Safety / Boundary Notes

- Only read-only HTTP requests (`GET`, `OPTIONS`, validation-only `POST`/`DELETE`-free form probes) were issued against the public target.
- `POST /oauth/register` sent `{}` only to observe validation; no client was created.
- `POST /oauth/revoke` was sent with an empty form; no token existed to revoke.
- `POST /mcp` used only no bearer and the invalid string `not-a-real-token`; no local tokens/secrets were used.
- All output files were written under `/projects/superbia-re/`.
