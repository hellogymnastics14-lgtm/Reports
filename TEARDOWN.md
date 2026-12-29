# SUPERBIA — Reverse-Engineering Teardown

## 0. Target & Bench

| Item | Value | Evidence |
|---|---|---|
| Service | `https://superbia.yoshihide.dpdns.org`, `SUPERBIA` v0.1.0, Cloudflare (`server: cloudflare`, `cf-cache-status: DYNAMIC`) | `GET /health` → `{"channels":19,"name":"SUPERBIA","ok":true,"public_url":"https://superbia.yoshihide.dpdns.org","version":"0.1.0"}` |
| Local loader | `/projects/superbia.lua` (256 B) sets `getgenv().CHANNEL_ID="sb2_hT_wy9cmE1McMHCOGw1ZEfGYqeoW6g82.vVLMSBCgHanTqEa2U-pMNw"`, then `loadstring(game:HttpGet(".../mcp"))()` | file read |
| Bootstrap | `GET /mcp` → 225 B Lua: `__SUPERBIA_SCRIPT_URL="/script?v=<epoch-ms>"`, `game:HttpGet`, `loadstring`, `chunk()` | `mcp.lua`, `mcp.headers` |
| Obfuscated client | `GET /script?v=...` → 1,010,935 B, SHA-256 `56f613e9b808a043da858ffd85f302f3052d532a1c986de952613033a166a1cd`; header `--[[ v1.0.0 https://wearedevs.net/obfuscator ]]` | `script.lua`, `script.headers`, `analysis_surface.md:152` |
| Deobfuscated client | 230,852 B / 9,576 lines, `unpromised_out.lua` | `UnPromised` static devirtualizer (`kind=WEAREDEVS wrap=1 pool=false cff=2820 vm=nil enc=cff`, `[DEOBF ok=true]`) |
| Server modules | `/config` 381 B JSON; `/vm` 123,844 B Luau direct-threaded bytecode VM; `/luan` 41,870 B aka-yoshihide dependent-type checker (MIT); `/boost` 19,292 B generated JSON+crypto module | `probe_config.body`, `probe_vm.body`, `probe_luan.body`, `probe_boost.body` |
| Key system lib | `https://secure.pandauth.com/pv4/lib` → 278,635 B, `-- this file is protected using Luaq Obfuscator v3 [https://luaq.lol/]` | `pandauth_lib.lua`, `pandauth.headers` |
| Local prototype | `/projects/superbia-lite/client.lua` (544 lines) + `mcplite.py` (505 lines) — plaintext ancestor using `GET /poll`, `POST /result`, `channel`+`token` query auth | file read, `analysis_surface.md:365-384` |
| Executor substrate | Arceus X Android APK `/storage/emulated/0/Download3/arceus_stock.apk` SHA-256 `a71372ffa0c873666e0a274ac129c9d87a4d32d76ab3a1995fbf959e79786963`; `lib/arm64-v8a/libtrampoline.so` 5,104 B SHA-256 `50506346d08f40a483df80025b62246298816ebf344ec3ccdb854a14582bdd35` | REA `inspect_artifact` evidence `ev_c5afddfdf1afcfd9a81aa9691eb3efbce986f12df6be5e2488b78fb819627ce9` (APK), `ev_98c5e7412d1942a1a301308a37e2e9bedf63087a4bb13a46e5a09de8f29b3b07` (so inventory page); full bundle `rea_evidence.json` |

Bench state: Jack offline → Roblox executor detached (`superbia_superbia eval` → `{"error":"Execute the script on your executor."}`; `rbxdump_agent_status` → `attached:false`, Arceus X `phone` slot idle 2655 s). All client-side reconstruction below is from static deobfuscation of the shipped artifact, not live execution. Ghidra 12.2 is wired into REA (`rea_binary_session` → `ghidra` `status:"available"`), enabling full C decompilation of the native substrate (`rea_ghidra_evidence.json`, `libtrampoline_ghidra_decompiled.c`).

---

## 1. Protections

1. **WeAreDevs Obfuscator v1.0.0 = Prometheus pre-v0.3 fork** (`--[[ v1.0.0 https://wearedevs.net/obfuscator ]]`). WeAreDevs states "obfuscation process is handled securely using Prometheus Lua Obfuscator" and "we have not modified its source code" (retained: `wearedevs_obfuscator.html`); UnPromised classifies it as upstream pre-v0.3 Prometheus with watermark (`https://github.com/hutaoshusband/UnPromised` README, `https://github.com/prometheus-lua/Prometheus`).
2. **WrapInFunction + CFF + constant-array + string encryption.** UnPromised layer report on `script.lua`: `kind=WEAREDEVS wrap=1 pool=false cff=2820 vm=nil enc=cff` (retained: `unpromised_hex.txt:1-2`). Bytecode is stored in 4,448 shuffled base-85 chunks; boss decoder (`boss_decode.py`, verified against Luau VM permutation) recovered both alphabets:
   - `Z` (85-char shuffled base-85 alphabet, full): ``42BP1T]N9c!R3rZ8J#se?-G._`=,%5q*)i7UE&gF'"(OX>;LtDYQ/bap[<jS^:Kf6@hunWVIoH$kld+\C0MAm`` — decodes 4,448 entries into 7,889 32-bit words (min 22,405, max 4,294,958,514; derived from raw decoded bytes, retained in `boss_keys.json` and `boss_decode.log`; `boss_decode.py` and `deob.py` now agree on all 4,448 entries with `json_match=True json_mismatch_count=0`), permutation triplets `[[1,4448],[1,3703],[3704,4448]]`, constant offset `29148`.
   - `g` (64-char shuffled base-64 alphabet) `1vHNhmd7bwCpyUVlZ3JrL8TaK5eAsjF2o0YSG49gc6uDIEqXfQPRnxB+kizOtM/W` — runtime `\163` + `=` padded decoder (4 chars → 3 bytes).
   - Numeric constants are expressed as folded arithmetic (`391046634%7667581`, `-845393-(-845395)` etc.), impeding naive string search.
3. **No high-entropy packed sections.** REA `inspect_byte_entropy` on `script.lua`: `file_entropy=5.3234` bits/byte, 16 × 65536-B blocks, `run_count=0` (no runs ≥7.2 or ≤1.0) — consistent with printable obfuscated Lua source, not an encrypted native payload (`ev_167f7d7f427df7e52fa1854156e52ca3d79cbd76cd6296e24b82f4af89fd22f2`).
4. **Secondary key-system obfuscation.** PandaAuth pv4 lib is Luaq Obfuscator v3 (`pandauth_lib.lua:1-2`).
5. **Agent-side auth.** OAuth 2.1 / RFC 9728 protected resource: `POST /mcp` returns 401 `{"error":"unauthorized","error_description":"Bearer token required"}` with `WWW-Authenticate: Bearer resource_metadata="https://superbia.yoshihide.dpdns.org/.well-known/oauth-protected-resource"`; PKCE `S256`, dynamic registration, public clients, scope `superbia`.
6. **Client-side key/HWID gate and tamper-evident state.** `pandauth` `configure({serviceId="superbia"})` + `validate(key)`; `superbia.dat` stores `"SB2:" .. hex(rand) .. ":" .. hex(xor(payload, keystream)) .. ":" .. mac` (`unpromised_out.lua:651`, parsed/verified at `705-720`, written at `724-733`).

---

## 2. Entry & Execution Chain

```
Jack's Roblox client (Arceus X / LuauVM)
  └─ paste /projects/superbia.lua:
       getgenv().CHANNEL_ID = "sb2_hT_..."
       loadstring(game:HttpGet("https://superbia.yoshihide.dpdns.org/mcp"))()
  ├─ GET /mcp            → 225 B bootstrap → GET /script?v=<epoch-ms>
  ├─ GET /script         → 1,010,935 B WeAreDevs v1.0.0 (Prometheus pre-v0.3) blob
  ├─ GET /config         → {http_url, mcp_url, vm_url, ws_url, luan_url, boost_url}
  ├─ boot tail: HWID (gethwid → "cid:"..GetClientId → "uid:"..UserId) → injected channel
  │    → keyGui + channelPopup UI → spawn luan-ensure + autoexec loader (unpromised_out.lua:9568-9573)
  ├─ on-demand: GET /vm (lazy on eval path, _c92 at :2061) → Luau direct-threaded closure interpreter
  │             GET /luan (spawned luan-ensure, :4389-4438) → getgenv().luan
  │             GET /script (PandaAuth, on key-validation paths :8268/:8494/:8746)
  │             → https://secure.pandauth.com/pv4/lib (278,635 B, Luaq v3)
  │               configure({serviceId="superbia"}), getKeyUrl(), validate(key)
  ├─ superbia.dat: SB2:<rand-hex>:<payload-hex>:<mac> (key\0channel XOR keyed by HWID)
  └─ WebSocket (v=2): wss://superbia.yoshihide.dpdns.org/ws_c53ec3a5dee931c9761f637c2a3d58630aa92975e95946f89e9fa7633ec35b16
       ?channel=<urlenc>&hwid=<urlenc>&k=<urlenc(key)>&v=2
       (server also advertises /boost: 19,292 B Platoboost module; consumer not in client)

MCP agent (opencode → POST /mcp with OAuth Bearer, JSON-RPC tools/call)
  └─ server relays to client over WS: {"op":"request","id":<id>,"command":<cmd>,"args":{...}}
  └─ client replies over WS: {"op":"response","id":<id>,"ok":true/false,"result"/"error":...}
  └─ server returns MCP tool result to agent
```

Config fallback is hardcoded in the client at `unpromised_out.lua:61`; only `ws_url` is byte-identical to live `GET /config` (`probe_config.body:1`), while `luan_url`/`boost_url` are absent from the fallback (`/luan` falls back to `http_url.."/luan"` at `unpromised_out.lua:4406`).

---

## 3. Findings (numbered, evidenced)

1. **Dual-purpose `/mcp` endpoint.** `GET /mcp` returns executor bootstrap Lua (including with `Accept: application/json, text/event-stream`, retained: `probe_mcp_accept.body`); `POST /mcp` is the OAuth-protected MCP JSON-RPC endpoint. `OPTIONS /mcp` → `allow: GET,HEAD,POST`, `access-control-allow-origin: *`, `access-control-allow-headers: *`, exposes `mcp-session-id,mcp-protocol-version,www-authenticate`. Evidence: `mcp.lua`, `analysis_surface.md:23-25,115-135,180-236`.
2. **WebSocket is the actual agent↔executor channel; long-poll endpoints are gone.** Public `/poll`, `/result`, `/channel`, `/client.lua` all 404 (`not found\n`). Deobfuscated client builds `ws_url .. "?channel=" .. urlenc(channel) .. "&hwid=" .. urlenc(hwid) .. "&k=" .. urlenc(key) .. "&v=2"` (`unpromised_out.lua:8926-8950`, `WebSocket.connect` at `8948`). This closes the main unknown from `analysis_surface.md:359,406`.
3. **Channel ID semantics.** `CHANNEL_ID` is read from `getgenv()` once at startup then deleted from the global (`unpromised_out.lua:492-508`); also entered via in-game channel popup validated by `_c53` (`unpromised_out.lua:3913-3942`, `472-488`, `8245-8260`). MCP UI instructs: "Get the channel ID by connecting to MCP on your AI app. Copy it, then paste it into the channel field." (`unpromised_out.lua:3942`). **Inferred:** the ID originates on the MCP/AI-app side and the executor binds to it; the exact server-side issuance mechanism is `<unknown, OAuth bearer required>`.
4. **WebSocket message protocol** (`unpromised_out.lua:8831-8906`):
   - `{"op":"hello"}` → `connected=true`, reconnectAttempt=0, `_c109("Connected!")`
   - `{"op":"ping"}` → `{"op":"pong","ts":os.time()}`
   - `{"op":"agent","text":"..."}` → in-game status text
   - `{"op":"tool"}` → ignored
   - `{"op":"request","id":...,"command":...,"args":{...}}` → `task.spawn` dispatch, reply `{"op":"response","id":...,"ok":bool,"result"|"error":...}`
   - Outgoing client→server ops: `{"op":"pong","ts":os.time()}` (`8836-8849`), `{"op":"response","id":...,"ok":...,"result"/"error":...}` (`8901`), `{"op":"ping","ts":os.time()}` (`4287`), `{"op":"question_update","values":...}` (`3210`).
5. **In-client command table — 18 entries** (`unpromised_out.lua:8888-8892`):
   `eval`, `eval_multiple`, `inspect_remoteevents`, `inspect_hierarchy`, `readconsole`, `read`, `write`, `edit`, `patch`, `glob`, `grep`, `question`, `virtual_input`, `ui_snapshot`, `luan`, `set_autoexec`, `del_autoexec`, `list_autoexec`.
   MCP `command=list` exposes 22 commands (`list` + 21 operational tools; `analysis_surface.md:263-305`; `analysis_runtime.md:62` enumerates the same 22 but mislabels the count as 23): adds `skills`, `skill`, `say`, and renames `ui_snapshot` → `render_ui`. `skills`/`skill`/`say`/`list` have no handler in the client → server-side MCP or `op:"agent"` path.
6. **Remote code loading by design.** Client fetches `/vm` (via cached lazy `_c92()` at `unpromised_out.lua:2061`, `1874-1895`), `/luan` (`4389-4438`), and PandaAuth (`https://secure.pandauth.com/pv4/lib` at `815-850`) via `game:HttpGet` and `loadstring`. `/vm` (`probe_vm.body`, 123,844 B) is an unobfuscated `--!optimize 2 --!strict` direct-threaded closure interpreter exporting `{NewSettings, Load, LoadSource}` with register layout `[1] upvalues, [2] varargs, [3] vararg count, [4] open upvalues, [5] top, registers from [6]`; bytecode compiled from source via a caller-supplied `Compile` callback. `/luan` loads into `getgenv().luan` and maintains `__SUPERBIA_LUAN_SESSIONS` (`unpromised_out.lua:6435-6451`). Autoexec files under `SuperbiaAutoexec/` are loaded with `loadstring` on every connector load (`unpromised_out.lua:6958-7107`, `loadstring` at `7002`). Separately, `/config` advertises `boost_url` → `/boost` (`probe_boost.body`, 19,292 B): a generated "Platoboost" key-verification module exporting `{verifyKey, copyLink, cacheLink, digest, encode, decode, setOnMessage}` plus JSON/cryptography helpers, intended to be pasted atop user scripts; `grep boost` has **zero hits** in `unpromised_out.lua`, `probe_vm.body`, `probe_luan.body` — its consumer is `<unknown>`.
7. **Key system + HWID binding.** `pandauth` pv4 (`serviceId="superbia"`) `configure`/`validate`/`getKeyUrl`; key URL leads to `https://vampauth.com/1B023FBD28214729/flow` (homepage link, `index.html`). HWID preference: `gethwid()` → `RbxAnalyticsService:GetClientId()` (`cid:`) → `uid:<UserId>` (`unpromised_out.lua:336-372`). Saved state `superbia.dat` uses `SB2:<rand-hex>:<xor-encrypted key\0channel hex>:<mac>` with XOR stream encryption keyed by HWID (`unpromised_out.lua:651,699-733,763-805`).
8. **Skills system — Crescendo body recovered.** Skills are prompt-injection packages telling an AI how to approach Roblox tasks: Treble (default exploits), Alto (token efficiency), Tacet (non-exploit scripting), Crescendo (workspace persistence + mid-response questions), Lacrimosa (coming soon); invoked as `superbia:/skill <name>` or natural language (Jack-supplied docs). Live `superbia_superbia command=skills` returned `{"count":1,"skills":[{"description":"orchestrated super-engineer to handle complex requests.","name":"Crescendo"}]}` (retained: `skills_tool.json`), matching `GET /skills` → 105 B (retained: `probe_skills.body`, `probe_skills.headers`). `superbia_superbia command=skill name=Crescendo` returned the **full SKILL.md** (retained verbatim: `skills/Crescendo/SKILL.md`, 440 lines / 30,869 B, SHA-256 `867a6b146fabb1beadffc59029976375417531b17ccf353cf397ba1886e83286`), served from server-side `/data/data/com.termux/files/home/SuperbiaLC/skills/Crescendo/SKILL.md`. Structure: YAML frontmatter, `[1.1.0]`, `<identity>`, `<authorization_and_scope>`, `<confidentiality>` (anti-disclosure + progress-file/Library/`[CRESCENDO]` prefix rules), full `<luan>` 0.1.0 API reference, `<priorities>`, `<terminology>`, `<library_of_progress>`, `<eval_channel>`, `<blueprint>` (B0-B10), `<workflow>` (STAGE 0-5), `<token_economy>`, `<perfection_budget>`, `<approach_diversity>`, `<standards>`, `<worked_example>`. `command=skill name=Treble` → `{"error":"Skill \`Treble\` not found. Available: Crescendo"}`; public `/skills/Crescendo`, `/skills/Treble/SKILL.md`, `/skill?name=Treble` → 404 `not found\n`. `grep -ni skill unpromised_out.lua` = 0 hits, confirming server-side resolution. **Only Crescendo is deployed on this instance; Treble/Alto/Tacet/Lacrimosa are not present.**
9. **REA + Ghidra substrate check (Ghidra wired into REA).** After Jack wired Ghidra 12.2 into REA (`binary_session` refresh → `ghidra` candidate `status:"available"`, retained: `rea_binary_session_post_wire.json`; supersedes historical pre-wiring `rea_binary_session.json`), `rea_open_binary(provider_id="ghidra")` on `libtrampoline.so` produced 26 procedures, 42 strings, 26 segments (`binary_overview` `ev_6edda9720ae18d9dc08ae7ea5bda87ebff5414ff50b8e84bdf2ac32a20acab71`, image base `0x100000`, `.text` `0x1047a8-0x1049c0`), and `rea_batch_decompile` decompiled all 5 local functions (`ev_b2e9fd588a826861ad9bb4fc764efe5392933f70255cde060da15fdd49c3dee3`, retained: `libtrampoline_ghidra_decompiled.c`, bundle `rea_ghidra_evidence.json`). Result: `libtrampoline.so` is a **Crashpad trampoline**, not a hook/loader: `FUN_00104898` parses `usage: %s <path>`, calls `dlopen(argv[1], 0x101)` (`RTLD_LAZY|RTLD_GLOBAL`), resolves `dlsym(handle, "CrashpadHandlerMain")` and tail-calls it with `(argc-1, argv+1)`; errors log via `__android_log_print(7, "crashpad_trampoline", ...)`; `FUN_00104828` registers `__cxa_atexit(0x104814, ...)`; stack canary check via `__stack_chk_fail` at `0x1049bc`; `entry` calls `__libc_init`. Stand-alone Ghidra headless (`/opt/ghidra/ghidra_12.2_PUBLIC` + JDK25 `/opt/jdk25`) also exported 19 function/symbol entries (`libtrampoline_ghidra.json`), though its own `os/linux_arm_64/decompile` native component is missing (`ghidra_headless2.log:67`) — REA's wired Ghidra provider decompilation works regardless. REA `inspect_artifact` + `inspect_byte_entropy` + `inspect_binary_hardening` + `inspect_elf_dependencies` succeeded; full pre-Ghidra bundle `rea_evidence.json` (43 records). Key IDs: `ev_c5afddfdf1afcfd9a81aa9691eb3efbce986f12df6be5e2488b78fb819627ce9` (APK inventory, 2,271 files), `ev_167f7d7f427df7e52fa1854156e52ca3d79cbd76cd6296e24b82f4af89fd22f2` (entropy 5.3234), `ev_56e7a3b4c9d8972b86515ab65ea6be20d1109dbedba438d650c1e3e1030127ff` (hardening: PIE/NX/RELRO/stack-protector enabled, stripped, AArch64 BTI/PAC disabled), `ev_a21f2a9d197824abea0c7fbdc51f7004004f09dffbb88ab4505983a22d0a3198` (3 DT_NEEDED, 7 imports, `/system/bin/linker64`). `libtrampoline.so` is an Arceus X / Crashpad library, **not** Superbia code; no native Superbia binary exists on this host — the target is remote service + Lua source, so Ghidra has no Superbia-native target.

---

## 4. Reproduction / Verification Commands

```bash
cd /projects/superbia-re

# Mirror the shipped artifacts (one full URL per file)
B='https://superbia.yoshihide.dpdns.org'
curl -sS -o script.lua      "$B/script?v=1798560567020"
curl -sS -o probe_config.body "$B/config"
curl -sS -o probe_vm.body     "$B/vm"
curl -sS -o probe_luan.body   "$B/luan"
curl -sS -o probe_boost.body  "$B/boost"
curl -sS -o probe_mcp_accept.body -H 'Accept: application/json, text/event-stream' "$B/mcp"
curl -sS -o probe_skills.body "$B/skills"
sha256sum script.lua   # 56f613e9b808a043da858ffd85f302f3052d532a1c986de952613033a166a1cd

# Static decode of the 4,448-entry base85 constant/key table
python3 boss_decode.py

# Full static deobfuscation (UnPromised, pure Lua under locally built Luau CLI)
# Regenerate run_deob.lua from the current script.lua first (it embeds the payload inline):
python3 run_unpromised.py
cd tools/unpromised
../build/luau run_deob.lua > ../../unpromised_hex.txt
cd ../..
python3 - <<'PY'
import re
chunks=[m.group(1) for l in open('unpromised_hex.txt') if l.startswith('[HEX] ') for m in [re.match(r'\[HEX\] ([0-9a-f]+)',l)] if m]
open('unpromised_out.lua','wb').write(b''.join(bytes.fromhex(c) for c in chunks))
PY
grep -n 'ws_url\|ws_\|pandauth' unpromised_out.lua

# Ghidra headless (substrate library; C decompilation blocked on linux_arm_64)
JAVA_HOME=/opt/jdk25 GHIDRA_INSTALL_DIR=/opt/ghidra/ghidra_12.2_PUBLIC \
  /opt/ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless /projects/superbia-re/ghidra_proj trampoline \
  -import libtrampoline.so -postScript ExportFunctionInfoScript.java \
  'JSON (Simple - name and entry only)' /projects/superbia-re/libtrampoline_ghidra.json -deleteProject

# REA MCP tool calls (retained evidence in rea_evidence.json and rea_ghidra_evidence.json):
# rea_inspect_artifact({"path":"/storage/emulated/0/Download3/arceus_stock.apk","detail":"summary"})
# rea_inspect_byte_entropy({"path":"/projects/superbia-re/script.lua","block_size":65536,"detail":"summary"})
# rea_inspect_binary_hardening({"path":"/projects/superbia-re/libtrampoline.so"})
# rea_inspect_elf_dependencies({"path":"/projects/superbia-re/libtrampoline.so","detail":"summary"})
# rea_open_binary({"path":"/projects/superbia-re/libtrampoline.so","provider_id":"ghidra"})
# rea_binary_overview({})
# rea_batch_decompile({"addresses":["0x1047a8","0x104828","0x104844","0x104898","0x1049c0"],"detail":"complete"})
```

---

## 4.1 Port into local rbxdump MCP (completed)

Ported the recovered skill subsystem into `/storage/emulated/0/Opencode rbxdump V2/server.py` (backup `server.py.bak_skills`, SHA-256 `49377deae4b5dd49c9493d67f94b414d9d3196917e3b59fe8522d05ca0887c3d`):
- `skills/Crescendo/SKILL.md` copied verbatim (30,869 B, SHA-256 `867a6b146fabb1beadffc59029976375417531b17ccf353cf397ba1886e83286`).
- Added MCP tools `skills` (catalog + default-off rule) and `skill` (case-insensitive exact load, `^[A-Za-z0-9_-]+$` name validation, 512 KiB read cap, 256-skill cap, 8 KiB header-only list reads, UTF-8 + resolved-path realpath containment, closed-frontmatter parsing, oversize/bad-UTF-8 surfacing, duplicate-name skip), plus `MCP_INSTRUCTIONS` line. Existing 22 tools unchanged; total 24 tools.
- Tests updated: `tests/test_rbxdump.py` count assertions 22→24 plus skills/hardening test cases; `python3 -m unittest tests.test_rbxdump` → `Ran 36 tests — OK`.
- Daemon restarted via `/usr/local/bin/rbxdump-restart`: `/health` → `tools:24`, `attached:false`.
- Live MCP `tools/call` verification: `skills {}` → `count=1, Crescendo`; `skill {name:"crescendo"}` → 30,869 B, identical SHA-256; `skill {name:"Treble"}` → `{"error":"Skill \`Treble\` not found. Available: Crescendo"}`; `skill {name:"../etc/passwd"}` → `-32000 invalid skill name`.

---

## 5. Unknowns & Next Probes

| Unknown | Status | Next probe |
|---|---|---|
| Server-side MCP `initialize` result, session headers, `skills`/`skill`/`say` implementation | `<unknown, OAuth bearer required>` | Complete OAuth PKCE S256 flow at `/oauth/authorize` → `/oauth/token`, then `POST /mcp` with Bearer |
| Treble / Alto / Tacet / Lacrimosa skill bodies | `<not deployed on this instance>` — `command=skill name=Treble` → `Skill 'Treble' not found. Available: Crescendo` | They may exist on other Superbia deployments; obtain from that instance's `command=skill` |
| `/vm` opcode-to-handler mapping & `/boost` crypto API internals | `<partially verified>` — exports/register layout observed above; per-opcode handler table not enumerated | Read `probe_vm.body` / `probe_boost.body` (see `analysis_vm.md` if produced) |
| PandaAuth pv4 lib plaintext (`secure.pandauth.com/pv4/lib`, Luaq v3) | `<unknown, secondary obfuscator>` | Apply Luaq v3 deobfuscator to `pandauth_lib.lua`; capture `/oauth/...` ↔ vampauth flow |
| Live WebSocket handshake, channel issuance, executor runtime state | `<blocked, Jack offline>` | Paste `/projects/superbia.lua` into Arceus X when online, capture `wss://.../ws_*` frames, rerun `superbia_superbia` probes |
| Ghidra C decompilation via stand-alone headless (`os/linux_arm_64/decompile` missing) | `<resolved via REA Ghidra provider>` — 5 local functions decompiled (`ev_b2e9fd58...`); headless native component still absent (`ghidra_headless2.log:67`) | Install Ghidra native decompiler for linux_arm_64 if stand-alone headless C output is needed |
