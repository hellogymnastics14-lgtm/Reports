# SUPERBIA — Runtime Attachment Analysis (unit-runtime)

Date: 2026-12-30
Status: **EXECUTOR DETACHED** — Jack confirmed offline; no live Roblox executor attached.
Scope: read-only attachment check only. No live Roblox state or device state modified. No attempts to attach or execute the client.

## 1. Verdict

The SUPERBIA MCP backend is up and serving `command=list`, but **no Roblox executor client is registered on the `phone` slot**. Therefore **no runtime internals could be captured**. Every live-client value below is marked `<unknown, executor detached>`.

| Surface | State | Basis |
|---|---|---|
| SUPERBIA MCP backend | **UP** (answers `command=list`) | `superbia_superbia command=list` returned full command/skill/workflow manifest |
| Roblox executor connection | **DETACHED** | `rbxdump_agent_status` → `attached: false`; parent session `superbia_superbia eval`/`glob` → `{"error":"Execute the script on your executor."}` |
| Arceus X `phone` slot | **STALE** — agent 3.1.0, executor Arceus X, last hello timed out | `last_error: "timeout after 15s waiting for hello task 59.abd47364"` |
| Termux MCP | **UNREACHABLE** — connection closed | `termux_termux_api_health` error |
| ADB host control | **UNAVAILABLE** — `adb` binary not installed | `rea_list_adb_devices` → `capability_unavailable` (`ENOENT`) |
| Host OS | Android (Termux/proot-style root), PID 1 `/system/bin/init second_stage` | `ps aux` |

## 2. Observed blocker strings (exact)

### 2.1 From the parent session (reported, not re-run by unit-runtime)
```json
{"error":"Execute the script on your executor."}
```
Observed on `superbia_superbia` `eval` and `glob` (and per mission brief on `list_autoexec`). This string is emitted by the SUPERBIA MCP server when no executor client is polling/connected for the active channel; it is **not** a Lua error.

### 2.2 `rbxdump_agent_status` — observed by unit-runtime
```
attached: false
slot: phone
last_seen_ms: 1798558584330
idle_seconds: 6028.42
pending_waiters: 0
busy: null
last_place:
  placeId: 123974602339071
  gameName: Ugc
  placeVersion: 1250
  executor: Arceus X
  jobId: cbd96755-57de-4658-a0b4-f23b5a464424
  creator: The Local Maze
last_agent:
  agent_version: 3.1.0
  executor: Arceus X
  slot: phone
last_error: "timeout after 15s waiting for hello task 59.abd47364"
attached_window_s: 45
download_root: /storage/emulated/0/Download3
latest_dump: /storage/emulated/0/Download3/RbDump/72845937010155_Ugc
server: {name: rbxdump, version: 3.1.0, mcp_protocol: 2024-11-05}
```
Notes:
- Parent's earlier check recorded `idle 2655 s`; this unit's check recorded `idle_seconds: 6028.42` (~100.5 min). The slot is not advancing, so detachment is persistent, not a transient poll gap.
- `last_error` is a hello-task timeout, i.e. the executor-side agent stopped answering the rbxdump heartbeat, consistent with Jack closing/backgrounding the phone/Roblox session.
- The stale `last_place` (`Ugc`, placeId `123974602339071`, Arceus X) is historical metadata from the last session, not a live attachment.

## 3. Tool calls executed by unit-runtime (exact outputs)

| # | Tool call | Result |
|---|---|---|
| 1 | `superbia_superbia {command: "list"}` | **Success.** Returned 23 commands: `list, eval, eval_multiple, inspect_remoteevents, inspect_hierarchy, readconsole, read, write, edit, patch, glob, grep, question, skills, skill, say, render_ui, virtual_input, luan, set_autoexec, del_autoexec, list_autoexec`; `skills.rule`; `workflow` block; `tools: [{kind:"command shell", name:"superbia"}]`. Backend process alive; command manifest served without a connected executor. |
| 2 | `termux_termux_api_health {}` | **Failed.** `{"error":{"type":"tool.execution","message":"MCP tool \"termux_api_health\" on server \"termux\" failed: Connection closed"},"content":[]}` |
| 3 | `rea_list_adb_devices {}` | **Failed.** `{"error":{"code":"capability_unavailable","category":"unsupported_provider","message":"The selected adb binary was not found: adb.","retryable":false,"retry_class":"never","remediation":{...set REA_ADB_PATH...},"details":{"provider_id":"adb","operation":"list_adb_devices","reason":"The selected adb binary was not found: adb","diagnostics":{"selected_binary":"adb","path_source":"path","filesystem_error":"ENOENT"}}}}` |
| 4 | `shell: ps aux 2>/dev/null \| head -40; echo ---; ls -la /projects 2>/dev/null \| head -40; echo ---; ls /data/data 2>/dev/null \| head -40` | **Success (bounded read-only).** Host is Android: PID 1 `/system/bin/init second_stage`, kernel threads present. `/data/data` contains only `com.termux` and `fake` (no Roblox/Arceus X data visible from this shell UID). `/projects` contains `superbia.lua` (256 B), `superbia-lite/`, `superbia-re/`, etc. |
| 5 | `rbxdump_agent_status {}` | **Success.** Exact JSON captured in §2.2: `attached: false`, slot `phone`, Arceus X agent 3.1.0, `idle_seconds: 6028.42`, `last_error: "timeout after 15s waiting for hello task 59.abd47364"`, last place `Ugc` / `123974602339071`. |
| 6 | `shell: ls -la /projects/superbia-re; cat /projects/superbia.lua; ls -la /projects/superbia-lite/*` + `cat mcp.lua EVIDENCE.md; head -80 TEARDOWN.md` | **Success.** Confirmed loader contents and prior static findings (loader SHA/CHANNEL_ID/URL; bootstrap `/mcp` → `/script?v=...`; WebSocket channel, 18 client handlers per static deobfuscation, etc.). |

### Tested-failed vs not-tested

- **Tested and failed (this unit):** `termux_termux_api_health` (connection closed), `rea_list_adb_devices` (`adb` missing), `rbxdump_agent_status` (authoritative: detached).
- **Tested and succeeded (this unit):** `superbia_superbia command=list` (backend only, not executor), bounded host `/projects` + `/data/data` listing, read-only file reads under `/projects/superbia-re/`.
- **Not tested by this unit (deliberately skipped):** `superbia_superbia eval`, `glob`, `list_autoexec`, `readconsole`, and any live Roblox state read. Skipped per Jack's offline confirmation and mission rule not to spam evals when detached. Parent session already recorded the exact `{"error":"Execute the script on your executor."}` response for `eval`/`glob`.
- **Not attempted (per instruction):** further device/executor probes, installing `adb`, restarting Termux MCP, or launching Arceus X.
- **Caveat:** `/data/data` visibility from this shell is limited to names; presence/absence of an executor APK in `/storage/emulated/0` was not probed further.

## 4. What is known statically (NOT runtime capture)

Recorded only to anchor the re-attachment step; these come from files and prior static deobfuscation, not from a live executor:

- Loader `/projects/superbia.lua`:
  ```lua
  getgenv().CHANNEL_ID = "sb2_hT_wy9cmE1McMHCOGw1ZEfGYqeoW6g82.vVLMSBCgHanTqEa2U-pMNw"
  loadstring(game:HttpGet("https://superbia.yoshihide.dpdns.org/mcp"))()
  ```
- `GET /mcp` returns a 225 B Lua bootstrap: `__SUPERBIA_SCRIPT_URL = "https://superbia.yoshihide.dpdns.org/script?v=1798560567020"` → `HttpGet` → `loadstring` → `chunk()`.
- `GET /script` returns the 1,010,935 B WeAreDevs v1.0.0 blob (SHA-256 `56f613e9b808a043da858ffd85f302f3052d532a1c986de952613033a166a1cd`).
- Prior static deobfuscation (`unpromised_out.lua`, `TEARDOWN.md`): channel is read from `getgenv()` once then deleted; client opens WebSocket `wss://superbia.yoshihide.dpdns.org/ws_<hash>?channel=<urlenc>&hwid=<urlenc>&k=<urlenc>&v=2`; client handler table has 18 entries (`eval` … `list_autoexec`). These remain static artifacts.
- `CHANNEL_ID` shape: `sb2_<b64url-like id>.<b64url-like secret>`; exact runtime token/URL construction and whether the same channel is re-used on reconnect is `<unknown, executor detached>`.

## 5. Live runtime internals — ALL UNKNOWN

| Target | Status | Notes |
|---|---|---|
| `getgenv()` key inventory on live client | `<unknown, executor detached>` | Only non-live prototype keys known (e.g. `getgenv().MCPLITE_*` in `/projects/superbia-lite/client.lua`, `getgenv().CHANNEL_ID` from loader). |
| Loaded Superbia globals / functions (`getgenv().luan`, any supervisor/state table) | `<unknown, executor detached>` | Static deobfuscation shows `getgenv().luan` loaded from `/luan`; not confirmed in a live process. |
| HTTP/WebSocket poll URL, channel, token shape at runtime | `<unknown, executor detached>` | Static URL template known from `unpromised_out.lua:8948`; live channel/token values not captured. |
| Registered MCP command handlers in live client | `<unknown, executor detached>` | Static handler list known (18 entries); live table identity/closure state not captured. |
| Decoded VM constants / `/vm` runtime state | `<unknown, executor detached>` | `/vm` artifact (`probe_vm.body`) is downloaded; live loaded VM instance not inspected. |
| `SuperbiaAutoexec/` contents, `superbia.dat` state | `<unknown, executor detached>` | Not readable without executor filesystem. |
| Live Roblox place/user identity | `<unknown, executor detached>` | Last `rbxdump` place snapshot is stale (`Ugc`, placeId `123974602339071`, placeVersion 1250). |

## 6. Re-attachment recipe (exact)

Preconditions: Jack on the Android device with Roblox open and Arceus X available; SUPERBIA backend reachable (`https://superbia.yoshihide.dpdns.org/health`). The Arceus X `phone` slot uses agent `3.1.0`; rbxdump counts the slot attached for `attached_window_s = 45` s after a hello.

1. **Open Roblox** on the phone and launch/attach the Arceus X executor to the Roblox process (confirm the executor UI is injected; if a key/channel popup from PandaAuth appears, use the existing key flow or channel popup).
2. **Paste and execute `/projects/superbia.lua` verbatim** in the executor:
   ```lua
   getgenv().CHANNEL_ID = "sb2_hT_wy9cmE1McMHCOGw1ZEfGYqeoW6g82.vVLMSBCgHanTqEa2U-pMNw"
   loadstring(game:HttpGet("https://superbia.yoshihide.dpdns.org/mcp"))()
   ```
   Do not wrap it in a function; `CHANNEL_ID` is consumed once at startup and deleted from `getgenv()` afterward.
3. **Wait for the WebSocket handshake** (client connects to `wss://superbia.yoshihide.dpdns.org/ws_...?...`; in-game status should show connected). The executor channel must match the channel bound to the active MCP/OAuth session; if the session was re-issued, the loader's `CHANNEL_ID` may be stale — the client's channel popup / PandaAuth key flow supplies the current one.
4. **Confirm attachment from the agent side** (read-only):
   - `rbxdump_agent_status {}` → expect `attached: true`, slot `phone`, fresh `idle_seconds`, current `last_place`.
   - `superbia_superbia {command: "list_autoexec"}` (or `readconsole {limit: 5}`) → expect real data, **not** `{"error":"Execute the script on your executor."}`.
   - If the MCP tool still returns the detached string, the client is connected to a different channel or not polling; re-check the channel ID match.
5. **Only after attachment is confirmed**, run live probes one semantic unit per `eval`, each followed by a verification `eval` (per SUPERBIA workflow rules; all read-only, no writes to Roblox/device):
   - P1: `local t={} for k in pairs(getgenv()) do t[#t+1]=tostring(k) end table.sort(t) return t` → enumerate `getgenv()` keys.
   - P1-verify: re-run a presence check on the returned key names and assert `type` of each; e.g. `return {channel_is_nil = getgenv().CHANNEL_ID == nil, luan = type(getgenv().luan)}`.
   - P2: inspect the Superbia supervisor/state table discovered in P1 (function names, upvalue count) using `debug.getupvalue`/`debug.getinfo` read-only, then verify with a follow-up read of the same fields.
   - P3: locate the client command-handler table (search discovered globals for a table containing 18 string keys including `eval` and `list_autoexec`), list keys, verify list on second eval.
   - P4: capture HTTP/WebSocket URL/channel/token shape (if reachable via discovered upvalues); verify by reading the same upvalue again and comparing.
   - P5: inspect loaded `/vm` interpreter state/constants (`getgenv().luan` or VM global if exposed); verify with a second read. Prefer static `probe_vm.body`/`unpromised_out.lua` for constant recovery where possible to keep live probes minimal.
   - Any eval failure → repair that single piece first; do not expand scope.
6. **After-capture cleanup:** none — all steps read-only; do not fire remotes, alter properties, or write client files unless separately authorized.

## 7. Artifacts referenced

- `/projects/superbia.lua` (loader, 256 B)
- `/projects/superbia-re/mcp.lua`, `mcp.headers`, `script.lua`, `script.headers`
- `/projects/superbia-re/EVIDENCE.md`, `TEARDOWN.md`, `analysis_surface.md`, `unpromised_out.lua`, `probe_vm.body`
- `/projects/superbia-lite/client.lua`, `mcplite.py` (plaintext prototype; non-live)
