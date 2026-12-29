# SUPERBIA — Boss Evidence Ledger (working)

## Target
- Remote MCP service: `https://superbia.yoshihide.dpdns.org` (Cloudflare, `SUPERBIA` v0.1.0)
- Local loader: `/projects/superbia.lua` (256 B)
- Local prototype: `/projects/superbia-lite/client.lua` (544 lines), `mcplite.py` (505 lines)
- Mirrored payload: `/projects/superbia-re/script.lua` (1,010,935 B, SHA-256 `56f613e9b808a043da858ffd85f302f3052d532a1c986de952613033a166a1cd`)

## Confirmed (boss probes)
| Location | Claim | Evidence | Status |
|---|---|---|---|
| `/projects/superbia.lua:3-4` | Loader sets `getgenv().CHANNEL_ID = "sb2_hT_wy9cmE1McMHCOGw1ZEfGYqeoW6g82.vVLMSBCgHanTqEa2U-pMNw"` then fetches `/mcp` via `game:HttpGet` and `loadstring` | file read | confirmed |
| `GET /mcp` | 225-byte Lua bootstrap: `__SUPERBIA_SCRIPT_URL = "/script?v=<epoch-ms>"`, `game:HttpGet`, `loadstring`, `chunk()` | `mcp.lua`, `mcp.headers` | confirmed |
| `GET /script?v=...` | 1,010,935-byte single-line WeAreDevs Obfuscator v1.0.0 payload; `v` is cache-buster only | `script.lua`, `script.headers`, surface sha256 check | confirmed |
| `GET /health` | `{"channels":19,"name":"SUPERBIA","ok":true,"public_url":"https://superbia.yoshihide.dpdns.org","version":"0.1.0"}` | curl | confirmed |
| `GET /.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server` | OAuth 2.1 PKCE S256, dynamic registration, public clients, scope `superbia` | curl | confirmed |
| `POST /mcp` | 401 `Bearer token required` without valid token; `WWW-Authenticate` points to protected-resource metadata | curl | confirmed |
| `GET /` | Landing page: "Let AI agents script on your Roblox client directly. On the go."; loader snippet; key flow `https://vampauth.com/1B023FBD28214729/flow`; Discord `https://discord.gg/M9pREazdWX`; author `yoshihide.dpdns.org` | `index.html` | confirmed |
| `script.lua:1` | WAD v1.0.0 header `--[[ v1.0.0 https://wearedevs.net/obfuscator ]]` | file read | confirmed |
| `script.lua:67911-...` | Outer decoder: permutes 4448-entry string table `b`, then decodes every entry from custom base-85 (`Z`, 85-char shuffled alphabet, 5 digits + 1 separator -> 4-byte big-endian integer), producing 7,889 32-bit words (min 22,405, max 4,294,958,514); `boss_decode.py` and `deob.py` agree on all 4,448 entries | `boss_decode.py` + `deob.py` executed (`reference: json_match=True json_mismatch_count=0`) | confirmed |
| `script.lua:~68432-70184` | Second decoder (runtime string decoder): `\163` prefix + custom base-64 (`g`, 64-char shuffled alphabet `1vHNhmd7bwCpyUVlZ3JrL8TaK5eAsjF2o0YSG49gc6uDIEqXfQPRnxB+kizOtM/W`, `=` padding -> 3 bytes/4 chars) | `boss_decode.py` | confirmed |
| `script.lua` tail | VM constructor `return(function(z,b,Z,o,g,E,L,l,B,s,U,n,X,p,j,m,q,R,i,A,r,I,S,w,h,D,C) ... end)(newproxy,getfenv..._ENV,setmetatable,unpack,select,getmetatable,{...})`, entry `(q(10862125,{}))(o(L))` | file read + constant fold | confirmed |
| `superbia_superbia` eval/glob | `{"error":"Execute the script on your executor."}` — no live Roblox executor attached | MCP tool calls | confirmed |
| `rbxdump_agent_status` | Arceus X agent `phone` detached 2655 s; last place `Ugc` (placeId 123974602339071) | tool output | confirmed |

## Resolved after initial ledger (see TEARDOWN.md)
| Location | Claim | Evidence | Status |
|---|---|---|---|
| `unpromised_out.lua:8888-8892` | 18 in-client command handlers; MCP adds skills/skill/say + render_ui alias | `unpromised_hex.txt:1-2` (`kind=WEAREDEVS ... [DEOBF ok=true]`), `analysis_surface.md:263-305` | confirmed |
| `unpromised_out.lua:8926-8950` | Executor↔backend transport is WebSocket `ws_url?channel=&hwid=&k=&v=2`; public long-poll routes 404 | `unpromised_out.lua`, `probe_config.body`, `analysis_surface.md:34` | confirmed |
| `unpromised_out.lua:8831-8906,3210,4287` | WS ops hello/ping/pong/agent/tool/request/response/question_update | `unpromised_out.lua` | confirmed |
| `unpromised_out.lua:815-850,651,699-733` | PandaAuth pv4 key system, HWID chain, `superbia.dat` SB2 format | `pandauth_lib.lua`, `unpromised_out.lua` | confirmed |
| `probe_vm.body`, `probe_luan.body`, `probe_boost.body`, `probe_config.body`, `probe_skills.body` | `/config`, `/vm` (direct-threaded Luau bytecode VM), `/luan` (aka-yoshihide type checker), `/boost` (Platoboost module), `/skills` (Crescendo only) | retained HTTP bodies/headers | confirmed |
| `rea_evidence.json` | 43 REA evidence records incl. entropy 5.3234, APK inventory, libtrampoline hardening/deps | exported REA bundle | confirmed |
| `ghidra_headless2.log:67` | Ghidra 12.2.0 native decompiler missing for `linux_arm_64` | log | confirmed |

## Unverified / blocked
- Live WebSocket handshake, OAuth token issuance, `CHANNEL_ID` server-side issuance, `mcp-session-id` behavior — Jack offline / OAuth bearer required.
- PandaAuth pv4 lib plaintext (Luaq v3), `/boost` consumer, `/vm` per-opcode handler table.
- Stand-alone Ghidra headless C decompilation (`os/linux_arm_64/decompile` missing) — resolved via REA wired Ghidra provider (`rea_ghidra_evidence.json`, `libtrampoline_ghidra_decompiled.c`).
