# SUPERBIA Reverse-Engineering Reports

Findings, teardowns, and reproducible tooling from the reverse engineering of
`https://superbia.yoshihide.dpdns.org` (SUPERBIA v0.1.0) and its Roblox
executor client, plus the port of the recovered skills subsystem into local
rbxdump MCP.

## Reports

| File | Scope |
|---|---|
| `TEARDOWN.md` | Primary teardown: target/bench, protections, entry chain, 9 evidenced findings, reproduction commands, unknowns, rbxdump skills port |
| `EVIDENCE.md` | Evidence ledger with confirmed / unresolved / blocked claims |
| `analysis_surface.md` | Public HTTP + OAuth 2.1 / RFC 9728 + MCP endpoint table, 21 operational tool inventory, protocol diagram |
| `analysis_static.md` | Byte-offset stage map, base85/base64 alphabet recovery, decoder validation, recovered surface |
| `analysis_vm.md` | `/vm` direct-threaded Luau bytecode VM architecture |
| `analysis_runtime.md` | Live executor detachment state and re-attachment recipe |

## Key findings (short)

- `/mcp` GET serves a 225-byte Lua bootstrap; POST is OAuth 2.1 protected MCP JSON-RPC.
- `/script` serves a 1,010,935-byte WeAreDevs v1.0.0 (Prometheus pre-v0.3) obfuscated client, statically lifted to 230,852 B / 9,576 lines.
- True agent↔executor transport is WebSocket `wss://.../ws_<64-hex>?channel=&hwid=&k=&v=2` with `op: hello/ping/pong/agent/tool/request/response/question_update`; public `/poll`, `/result`, `/channel`, `/client.lua` are 404.
- Config endpoints: `/config`, `/vm` (direct-threaded bytecode VM), `/luan` (dependent-type checker), `/boost` (Platoboost module); key system at `https://secure.pandauth.com/pv4/lib` (Luaq v3).
- Skills: only `Crescendo` is deployed on this instance (`GET /skills`, `command=skills`, full `SKILL.md` recovered verbatim in `skills/Crescendo/SKILL.md`); `Treble`/`Alto`/`Tacet`/`Lacrimosa` are not deployed here.
- REA + Ghidra 12.2 wired: native substrate `libtrampoline.so` decompiled as a Crashpad trampoline (`dlopen`/`dlsym "CrashpadHandlerMain"`), not Superbia code.

## Supporting artifacts

- `skills/Crescendo/SKILL.md` — recovered Superbia skill body (440 lines / 30,869 B, SHA-256 `867a6b146fabb1beadffc59029976375417531b17ccf353cf397ba1886e83286`).
- `evidence/` — HTTP captures, Ghidra decompilation, skills catalog, decoder run log.
- `tools/boss_decode.py`, `tools/deob.py` — independent decoders agreeing on all 4,448 base-85 constant-table entries (`json_match=True`, `json_mismatch_count=0`).

All claims are grounded in file:line / command output / runtime tool output; anything unverified is marked `<unknown>` with the next probe.
