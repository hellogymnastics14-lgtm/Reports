# analysis_static.md — Superbia static analysis and recovered surface

## Scope and evidence

- Target: `/projects/superbia-re/script.lua`, the Superbia client bootstrap delivered through `/script?v=<epoch-ms>`.
- This document is static evidence only: byte/offset/line reads, decoder validation, and inspection of recovered text. It does not claim live Roblox execution.
- Companion documents:
  - `/projects/superbia-re/analysis_vm.md` — VM architecture, bytecode format, loader path, exports, line citations.
  - `/projects/superbia-re/analysis_surface.md` — HTTP/MCP/OAuth surface evidence (read-only prior context).
  - `/projects/superbia-re/analysis_runtime.md` — live-runtime access state and re-attachment procedure (read-only prior context).
  - `/projects/superbia-re/TEARDOWN.md`, `EVIDENCE.md` — prior evidence notes (read-only context).
- `pandauth_lib.lua` is documented only through its outer protection layers; this analysis does not attempt full Pandauth deobfuscation.

## 1. Artifact inventory

| Artifact | Bytes | Lines/newlines | SHA-256 |
|---|---:|---:|---|
| `script.lua` | 1,010,935 | 1 line, 0 newlines | `56f613e9b808a043da858ffd85f302f3052d532a1c986de952613033a166a1cd` |
| `deob.py` | 108,024 | 2,989 lines | `d340675a355f77b74793daba52cd2507d608d6290301f4f1b37cd324db8b5b0a` |
| `strings.txt` | 132,686 | 4,459 lines | `9ddd91dff58c9764888fdb1bdf896f267d363edba7dd51a5b9ec3454dda0936b` |
| `deob_out.lua` | 846,141 | 14,074 lines | `f73dc361c2cc8082dfeb703fdb4b46742d3c750ca6d40a2f90fae8b26ab7b3c9` |
| `unpromised_out.lua` | 230,852 | 9,576 lines | `212a97bff758b302697a91feb71e3bb794509ea71afc51f976a9808e90fde939` |
| `probe_vm.body` | 123,844 | 4,794 lines | `6c924fa28fdcd8ca55eeee77509c1f604f9559e923f00a67f2c75fedd3d19b57` |
| `probe_boost.body` | 19,292 | 360 lines | `579f1646197545f4d21204106e2d255591138df8197ada69ad77ac556aed867e` |
| `pandauth_lib.lua` | 278,635 | 3 lines | `7af38078ce541c8c751b921e80c44ada62499776499c0d76c8794503499e5835` |
| `probe_config.body` | 381 | 0 newlines | `4cb067bc7aca8590f3ac85f69ccbf54118535ac94a5f75be2cb3b20a274ee9b3` |
| `mcp.lua` | 225 | 6 lines | `fb2f63a5411f9b6b6e3135f034a07f0899d84d4c6628e45f6b866173331a630f` |

- No git repository exists; generated artifacts and analysis documents are uncommitted.
- `libtrampoline.so` found locally is an Arceus X / Crashpad trampoline, not Superbia code; no native Superbia binary exists locally.

## 2. `script.lua`: outer structure and byte evidence

`script.lua` is a single minified line:

- 1,010,935 bytes;
- 0 newline bytes;
- 0 non-ASCII bytes;
- 455,999 tokens;
- 4,448 string literals in the outer `b` table;
- 3 permutation rows applied to produce the table used by `b[e + 29148]`;
- banner: `v1.0.0 https://wearedevs.net/obfuscator`.

### 2.1 Stage map (end-exclusive byte offsets)

| Stage | Byte range | Evidence / purpose |
|---|---:|---|
| Outer wrapper | `0..1010935` | `end)(newproxy,... )end)(...)` tail at `1010809..1010935`; outer AST has exactly 5 statements. |
| `b` string table | `68..67905` | 4,448 raw literal entries before permutation. |
| Accessor | `67905..68366` | `b[e + 29148]` accessor wrapper and table indexing setup. |
| Decoder setup | `68366..71456` | Custom base64/base85 decoder closures and constants. |
| Decoder helper `L` | `71456` | Decoder helper definition boundary. |
| Decoder loop | `71456..73127` | Iterates the table, calls the selected decoder, fills the decoded table. |
| VM block | `73127..1010809` | Serialized VM closure/source; `decode_all()` requires one Call expression with 7 args, a 27-string-parameter non-vararg VM Function with body `("Assign","Return")`, ending at `vm_end=1010809`. |
| Tail | `1010809..1010935` | Returns final closure; terminates outer wrapper. |

- The outer five-statement AST constraint is enforced by `deob.py` before returning a decoded table.
- `decode_all()` is side-effect-free and the CLI is guarded by `if __name__ == "__main__"`.

## 3. Decoded strings and decoder validation

### 3.1 Decoder configuration recovered from `script.lua`

- Custom base64 marker: `\xa3`.
- Custom base85 marker: `(`.
- Base85 parameters:
  - `sub_start 2`
  - `c_init 1`
  - `rem_plus 1`
  - `target 5`
  - `cap 5`
  - `b_zero 0`
  - `guard 1`
  - loop variable `b`, loop `0..4`, step `1`
  - fill `84`, base `85`, masks `256`
  - divisors `16777216`, `65536`, `256`
  - emit lengths `{5:4, 4:3, 3:2, 2:1}`.
- The decoder implementation in `deob.py` retains both custom base64 and base85 decoders, the table accessor extraction, permutation handling, and the synthetic 26-case base64 self-test.

### 3.2 Decoded output counts

`python3 /projects/superbia-re/deob.py` produces:

- `entries=4448 bytes=37470`
- `base85=4448 base64=0 raw=0`
- `valid_utf8=980`
- `invalid_utf8=3468`
- `ascii_only=930`
- `printable_ascii_len_ge_3=753`

The decoded table is not predominantly human-readable text; it is 4,448 binary blobs, with only 930 entries entirely ASCII and 753 printable ASCII entries of length at least 3.

### 3.3 Entry 0 and the former `boss_decode.py` off-by-one (fixed)

- Raw base85 input for entry 0: `b'(.@(s7'`.
- Correct digits: `[23, 65, 42, 18, 34]`.
- Correct result: `B=1,240,837,514` = `0x49F5AD8A` = bytes `b'I\xf5\xad\x8a'`.
- `boss_decode.py` previously dropped the fifth digit with `range(0, 4)`; fixed to `range(0, 5)` at `boss_decode.py:256`. Its entry-0 result is now the correct `B=1,240,837,514` above. `B=14,598,088` / `0x00DEBFC8` survives only as `deob.py`'s synthetic buggy replica (`deob.py:2277-2283`).
- The pre-fix buggy clone reproduced the old `boss_strings.*`; after regeneration those files match the correct decoder.
- Cross-validation against replicated `/tmp/probe.py` logic:
  - `probe_check: match=True entries=4448 Z=85 g=64 mismatches=0`
  - `base64_selftest: passed=True cases=26`
- Comparison with the regenerated `boss_strings.*` reference (buggy replica shown for contrast):
  - `reference: json_match=True json_mismatch_count=0 correct_equal=4448 correct_diff=0`
  - `reference_txt: match=True our_lines=4454 ref_lines=4454 mismatched_lines=0`
  - `buggy_replica: json_match=False json_diff=4446 txt_match=False txt_lines=4461`
- Conclusion: `boss_decode.py` and `deob.py` now agree on all 4,448 entries (`json_match=True`, `json_mismatch_count=0`, `correct_equal=4448`); regenerated `boss_strings.json` / `boss_strings.txt` match the correct decoder and serve as the reference oracle (`deob.py` validation requires it).

### 3.4 Generated deliverables

- `strings.txt`:
  - 132,686 bytes, 4,459 lines, SHA-256 `9ddd91dff58c9764888fdb1bdf896f267d363edba7dd51a5b9ec3454dda0936b`;
  - starts with `#` metadata followed by `idx+29148<TAB>...` rows matching the `boss_strings.txt` layout;
  - valid UTF-8, using Python bytes `repr` for invalid byte sequences.
- `deob_out.lua`:
  - 846,141 bytes, 14,074 lines, SHA-256 `f73dc361c2cc8082dfeb703fdb4b46742d3c750ca6d40a2f90fae8b26ab7b3c9`;
  - contains headers, stage map, folded constants, decoded table with 1-based `[n] = "..."` keys matching post-permutation `b`, safe `\ddd` escapes and mapping comments;
  - includes a VM recovery marker and recipe;
  - embeds raw `unpromised_out.lua` between `-- BEGIN unpromised_out.lua` and `-- END unpromised_out.lua`, wrapped inside `if false then ... end` outside the markers;
  - validated with `/projects/superbia-re/tools/build/luau deob_out.lua`: exit 0, empty stdout/stderr.

## 4. Recovered client: `unpromised_out.lua`

`unpromised_out.lua` is 230,852 bytes across 9,576 lines, SHA-256 `212a97bff758b302697a91feb71e3bb794509ea71afc51f976a9808e90fde939`. Line numbers below are 1-based in that file.

### 4.1 Base URL, config loading, and HTTP

- Base service URL is set at `17`.
- `HttpGet` helper is defined at `18-40`.
- `/config` is fetched at `44`.
- If config fetch/decoding fails, fallback config is constructed at `61`:
  - `http_url`
  - `mcp_url`
  - `vm_url`
  - `ws_url = "wss://superbia.yoshihide.dpdns.org/ws_c53ec3a5dee931c9761f637c2a3d58630aa92975e95946f89e9fa7633ec35b16"`.
- Fallback config at `61` does **not** include `luan_url` or `boost_url`.
- `luan_url` is read from `_c30` at `4398`; if missing, the code falls back to `http_url or _c31` plus `/luan` at `4401-4406`.
- Environment proxy `u7` (`getgenv()` or `_G` fallback) is defined at `63-86`.
- Logging helpers are at `87-118`.

### 4.2 Filesystem and internal state

- Workspace path traversal guard is at `738-769`.
- `superbia.dat` write path is at `733`; read path is at `776-779`.
- Autoexec name validation is at `6950-6987`:
  - trims/normalizes the supplied name;
  - rejects empty names, names longer than 128 characters, `.` and `..`, path separators, and `..` substrings;
  - errors with `"autoexec name must be 1..128 characters"` at `6958`.
- Autoexec directory is `SuperbiaAutoexec` at `6988`.
- Run/list/write/delete handlers for autoexec are at `6990-7165`.

### 4.3 Pandauth fetch and validation

- Pandauth library URL: `https://secure.pandauth.com/pv4/lib` at `815`.
- Loaded through `loadstring` with chunk name `=panda-pv4` at `820`.
- The loaded module is validated for `configure` and `validate` functions at `836-849`.
- Configured with `serviceId="superbia"` at `845`.
- The fetched `pandauth_lib.lua` artifact corresponds to this loader path; its own protection layers are summarized in section 6.

### 4.4 VM loading and fallback path

- VM load/fallback code occupies `1865-2099`.
- The recovered VM source is loaded via `LoadSource` at `2065`.
- A bundled `luauvm` path is checked at `2074`.
- Executor-direct fallbacks appear at `2081`, `2093`, and `2098`.
- The VM module's detailed structure is in `/projects/superbia-re/analysis_vm.md`; its exports are exactly `NewSettings`, `Load`, `LoadSource` (`probe_vm.body:4790-4794`).

### 4.5 Commands, typing string, and remote control

- Ping command/constant appears at `4287`.
- `_c30.luan_url` lookup and fallback are at `4398` and `4401-4406`.
- Typing helper/string appears at `8694`.
- A key URL fetch is performed at `8745-8763`.
- Hello/ping/agent/request handlers are at `8827-8913`.
- The client dispatch table at `8892` contains 18 handlers:
  - `eval`
  - `eval_multiple`
  - `inspect_remoteevents`
  - `inspect_hierarchy`
  - `readconsole`
  - `read`
  - `write`
  - `edit`
  - `patch`
  - `glob`
  - `grep`
  - `question`
  - `virtual_input`
  - `ui_snapshot`
  - `luan`
  - `set_autoexec`
  - `del_autoexec`
  - `list_autoexec`
- WebSocket URL/connect code is at `8929-8950`.
- `OnMessage` is at `8965`; `OnClose` is at `8976`.

### 4.6 Client command surface and trust-relevant behavior

The client exposes remote code execution and filesystem mutation by design:

- Direct code execution through `eval`, `eval_multiple`, and `luan`.
- Arbitrary client-visible workspace file read/write/edit/patch through `read`, `write`, `edit`, `patch`.
- Directory discovery through `glob` and `grep`.
- Roblox state inspection through `inspect_remoteevents` and `inspect_hierarchy`, plus `virtual_input` and `ui_snapshot`.
- Persistent autoexec management through `set_autoexec`, `del_autoexec`, `list_autoexec`.
- Incoming commands are dispatched from the WebSocket message handler (`8929-8990`).

This is a client-side remote-control surface; the static evidence establishes that the client implements these handlers and dispatches them, not that any particular server or connection is authorized.

## 5. Boost module: `probe_boost.body`

`probe_boost.body` is 19,292 bytes, 360 lines, SHA-256 `579f1646197545f4d21204106e2d255591138df8197ada69ad77ac556aed867e`. Its first line declares `-- SUPERBIA Boost module. Generated by the SUPERBIA server.`

### 5.1 Inline libraries and normalization

- Inline JSON and SHA-256 implementations, plus response normalization, occupy `4-58`.
- The module `host` is set at `63`.

### 5.2 Configuration

At `13-16` the module configures:

- `service = 38836`
- `secret = "6c1dcc62-5976-4a7b-bff1-4279f7438f70"`
- `useNonce = true`

### 5.3 HTTP endpoints

- `/public/start` at `71`.
- `/public/redeem/{service}` at `149`.
- `/public/whitelist/{service}` at `216`.
- `/public/flag/{service}` at `268`.

### 5.4 Nonce and integrity checks

- Initial nonce/integrity validation is at `156-175`.
- Whitelist nonce/integrity validation is at `218-235`.
- Flag nonce/integrity validation is at `270-284`.
- The nonce integrity hash checks against `"true" .. "-" .. nonce .. "-" .. secret`.

### 5.5 Exports

The module returns `verifyKey`, `copyLink`, `cacheLink`, `digest`, `encode`, `decode`, and `setOnMessage` at `351-359`.

### 5.6 Relationship to the lifted client

- `probe_config.body` is a 381-byte JSON document with six URLs: `boost_url` (`/boost`), `http_url`, `luan_url` (`/luan`), `mcp_url` (`/mcp`), `vm_url` (`/vm`), and `ws_url` (`/ws_c53ec...b16`).
- `unpromised_out.lua` fallback config at line `61` omits `boost_url`.
- The lifted client source never references `boost` or `boost_url`.
- Therefore, whether `boost_url` is dead configuration or consumed outside the lifted modules is unresolved; see section 10.

## 6. Pandauth library: `pandauth_lib.lua` protection layers

`pandauth_lib.lua` is 278,635 bytes across 3 lines, SHA-256 `7af38078ce541c8c751b921e80c44ada62499776499c0d76c8794503499e5835`.

Static outer evidence only:

- Line 1 contains the Luaq Obfuscator v3 header.
- Line 2 is empty.
- Line 3 is minified and begins `return({[49]=string.char,O={{p=[=[...`.
- The tail references `LUAQ~` and `=LUAQ_VM`.

Observed protection layers:

1. **Minified output and symbol/string table indirection** — the chunk is compressed into one dense line using table-driven string construction and indexed constants.
2. **Luaq string/constant protection** — `string.char` table entries and encoded literal sections hide the source strings from plain text extraction.
3. **Luaq VM layer** — tail markers `LUAQ~` / `=LUAQ_VM` indicate the protected payload is executed through Luaq's VM rather than recovered as plain Lua.

This document stops at layer identification. It does not reconstruct or fully deobfuscate the Pandauth VM body. Runtime behavior of Pandauth beyond the client's checks for `configure`/`validate` and `serviceId="superbia"` is untested.

## 7. VM module: `probe_vm.body`

Full static analysis is in `/projects/superbia-re/analysis_vm.md`. Summary for the static surface:

- 123,844 bytes, 4,794 lines, SHA-256 `6c924fa28fdcd8ca55eeee77509c1f604f9559e923f00a67f2c75fedd3d19b57`.
- Direct-threaded closure interpreter for serialized Luau bytecode: each decoded instruction becomes a handler closure with operands captured as upvalues; pure jumps are threaded; backward/call/loop edges are trampolined.
- Register base is 5 (`RegisterBase = 5`), with `[1]` upvalues, `[2]` varargs, `[3]` return kind/vararg count, `[4]` open upvalues, `[5]` free-list link, and `[6+]` VM registers.
- `ChainLimit = 64`.
- `MakeFactory` spans `250-833`; opcode makers span `835-3930`.
- `Deserialize` spans `3932-4224` and supports constant kinds `0-11`.
- `Decode` spans `4244-4700`; `ResolveCells` spans `4703-4738`.
- `Load` spans `4740-4777`; `LoadSource` spans `4779-4788`.
- Public exports at `4790-4794` are exactly `{ NewSettings, Load, LoadSource }`.
- Static-verified: direct-threaded execution model, bytecode parser, constant kinds, decode dispatch, upvalue cell resolution, stack pooling, loader order, exports.
- Untested: live execution in Roblox, recursion at the 64-frame chain limit, coroutine and `pcall` interop, error position formatting, `Close()` timing on live loops, and host-compiler bytecode compatibility.

## 8. Protocol and HTTP/MCP surface

The following surface evidence comes from the read-only `analysis_surface.md` and the recovered config/client lines.

### 8.1 Service URLs

- `http_url`
- `mcp_url` — `/mcp`
- `vm_url` — `/vm`
- `luan_url` — `/luan`
- `boost_url` — `/boost`
- `ws_url` — `/ws_c53ec3a5dee931c9761f637c2a3d58630aa92975e95946f89e9fa7633ec35b16`

### 8.2 Public HTTP surface observed

- `/health`
- `/mcp` GET/POST, including OAuth handling
- `/script?v=<epoch-ms>` — bootstrap script delivery
- OAuth metadata and endpoints: `/oauth/authorize`, `/oauth/token`, `/oauth/register`, `/oauth/revoke`
- WebSocket channel at the `ws_url` path
- Public `/poll`, `/result`, `/channel`, and `/client.lua` return 404 in the recorded surface checks
- `/mcp` uses permissive CORS

### 8.3 Command counts

- Server-side MCP `command=list` exposes 22 commands.
- Recovered client dispatch table at `unpromised_out.lua:8892` implements 18 commands.
- `analysis_runtime.md:62` labels the MCP list as 23; the observed server list is 22 and the client dispatch list is 18. The observed counts are authoritative here.

### 8.4 Bootstrap entry point

`mcp.lua` is a 225-byte, 6-line bootstrap:

- defines `__SUPERBIA_SCRIPT_URL="https://superbia.yoshihide.dpdns.org/script?v=1798560567020"`;
- calls `game:HttpGet`;
- compiles with `loadstring` and errors if compilation fails;
- executes `chunk()`.

This matches the recovered client's base URL and `/script?v=<epoch-ms>` route.

## 9. Tested claims

### Tested-pass

- `python3 /projects/superbia-re/deob.py` exits 0 and completes `validation: OK`.
- `probe_check.match=True` across 4,448 entries, with 0 mismatches.
- Synthetic base64 self-test passes 26/26 cases.
- Correct decode matches regenerated `boss_strings.json`/`boss_strings.txt` exactly (`json_match=True`, `txt_match=True`, 0 mismatches); the synthetic buggy replica differs on 4,446 entries, confirming the former off-by-one in the pre-fix reference generation.
- `./tools/build/luau deob_out.lua` exits 0 with empty stdout/stderr.
- `strings.txt` and `deob_out.lua` encoding/content checks pass, including UTF-8/ASCII classification counts.
- Static line and byte evidence listed above was read from the named artifacts.
- Artifact SHA-256 identities match the inventory table.

### Tested-fail

- Live executor `eval`/`glob` returned `{"error":"Execute the script on your executor."}`.
- The stale `phone` slot (`3.1.0` Arceus X) failed with `last_error: "timeout after 15s waiting for hello task 59.abd47364"`.
- Termux health connection was closed.
- `rea_list_adb_devices` failed with missing `adb` (`ENOENT`).
- Pre-fix (historical, resolved): only 2 of 4,448 entries coincided with the buggy `boss_strings.*` and 4,461 then-current reference lines differed; fixed by the `boss_decode.py` range(0, 5) change.

### Untested

- Live Roblox runtime execution and gameplay semantics of the recovered client/server behavior.
- Live VM execution, recursion past `ChainLimit`, coroutine/pcall behavior, error positions, and `Close()` timing.
- Exact consumption of `boost_url` by any component outside the lifted modules.
- Full deobfuscation of `pandauth_lib.lua`; only outer protection layers were inspected.
- Authorization or server-side trust decisions; only client-side surface was recovered.
- Exact prompts behind earlier dynamic harness errors.

## 10. Unknowns and next probes

1. **`boost_url` consumption**: `probe_config.body` includes `boost_url`, but `unpromised_out.lua:61` omits it and the lifted client never references `boost` or `boost_url`. Next probe: inspect the live server `/config` response and any un-lifted bootstrap or server module that consumes `/boost`; otherwise classify `boost_url` as dead config.
2. **Live executor re-attachment**: attach an executor with a responsive Superbia agent slot, then run a minimal VM `LoadSource`/`Load` round trip and the client `command=list` path. Re-attachment steps are documented in `analysis_runtime.md`.
3. **VM live semantics**: exercise recursion beyond 64 chained handlers, a backward loop interrupted by `Close()`, an `ipairs` loop, nested import resolution, and an error through a VM-to-VM call.
4. **Pandauth behavior**: observe `configure`/`validate` calls and `serviceId="superbia"` outcomes at runtime without attempting full VM recovery; compare against the static layer markers.
5. **Client/server command parity**: reconcile the 18 client handlers with the 22 server MCP commands and identify the four server commands not present in the lifted client dispatch table.
6. **Error-prompt provenance**: the exact inputs/prompts producing earlier dynamic harness errors remain unresolved because the live executor was unavailable.
7. **Server-side trust model**: the recovered client shows remote eval/file/UI controls; server-side validation and transport authentication are outside the static client artifact and require runtime or server evidence.

## 11. Final static conclusion

The 1,010,935-byte WeAreDevs-obfuscated `script.lua` contains a custom base85-decoded 4,448-entry table, a 27-parameter VM closure block at byte offsets `73127..1010809`, and a recovered 9,576-line client (`unpromised_out.lua`). The client pulls configuration, Pandauth, a direct-threaded Luau bytecode VM, and a Boost module, then dispatches 18 remote control commands over a WebSocket path, including `eval`, filesystem operations, UI inspection, and autoexec persistence. The VM is statically mapped in `analysis_vm.md`; its live behavior remains untested. The Pandauth library is Luaq Obfuscator v3 with minified/string-table and VM protection layers and was not fully deobfuscated.
