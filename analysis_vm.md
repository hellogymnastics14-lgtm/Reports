# analysis_vm.md — Superbia VM architecture and loader

## Scope and evidence

- Artifact: `/projects/superbia-re/probe_vm.body`, 123,844 bytes, 4,794 lines, SHA-256 `6c924fa28fdcd8ca55eeee77509c1f604f9559e923f00a67f2c75fedd3d19b57`.
- Evidence basis: direct line-by-line static read of `probe_vm.body`; all line citations below are 1-based lines in that file.
- Status: architecture, bytecode parsing, decode/load path, and exported API are **static-verified**. Live execution of the VM in Roblox (recursion depth, coroutine interop, error unwinding, `Close()` timing) is **untested**.
- The VM is a direct-threaded closure interpreter for serialized Luau bytecode. Its own header states the design at `probe_vm.body:4-31`.

## 1. Architecture

### 1.1 Execution model

- Each bytecode instruction is decoded once into a handler closure with operands captured as upvalues, so an instruction executes as one host call rather than through an opcode switch tree (`4-9`).
- No-op inputs (`AUX` words, `CAPTURE` words, FASTCALL hints, and other removed opcodes) do not survive decoding; constants and resolved imports are captured directly (`10-11`).
- Pure jumps are threaded away: edges into them lead directly to their destination (`10-11`).
- Handlers are direct-threaded: a handler finishes by calling its successor (`return OnNext(Stack)`) instead of returning to a central dispatch loop (`12-13`).
- Edges that could grow the host call stack without bound return their successor to the Entry loop instead (`13-14`):
  - backward edges;
  - edges into calls;
  - edges into the `FORGLOOP` of a plain `FORGPREP`;
  - edges past `ChainLimit`.
- The source states that recursion therefore costs two host frames per level, and every maker emits both a chained copy and a trampolined copy of its handler (`14-15`).
- Every VM closure is a host function, so VM-to-VM calls are ordinary host calls; the source states that recursion, coroutines, and `pcall` behave natively (`16`).
- `ChainLimit` is 64 (`probe_vm.body:136-137`).
- Errors propagate unwrapped with host positions; there are no hooks, no error wrapper, and no per-instruction bookkeeping (`28`).
- `Close()` relinks every backward edge to a handler that ends the function, stopping loops at their next iteration without a per-iteration check; a generic-for loop still calls its iterator once more first (`29-30`).

### 1.2 Register file and return protocol

The layout is explicit in the source invariant block (`probe_vm.body:23-24`):

| Slot | Meaning |
|---|---|
| `[1]` | Upvalues |
| `[2]` | Varargs |
| `[3]` | Vararg count; also return kind/result count at function return |
| `[4]` | Open upvalues |
| `[5]` | Top / factory free-list link during pooling |
| `[6+]` | VM registers; `RegisterBase = 5` at `131`, with register operands offset from it |

Return protocol (`probe_vm.body:24`):

- kind `0`: no results;
- kind `1`: one value at `[1]`;
- kind `2`: two values at `[1]` and `[2]`;
- kind `3`: range `[1]..[2]`.

A handler receives the register file and returns the next handler, or `nil` to end the function (`19`). Handlers are constructed back to front so every forward successor already exists and is captured as a constant; trampolined edges use a patchable successor linked by `Decode` once every handler of the proto exists (`20-22`).

### 1.3 Upvalues and iterator helpers

- `CloseUpvalue` copies the current register value into the closed cell and detaches the cell from the stack (`probe_vm.body:177-181`).
- `Capture` returns the shared open-upvalue cell for a register slot, creating `{ Stack, Slot, false }` in `Stack[4]` when absent (`184-204`).
- `IpairsStep` performs an inline `next`-style step for an `ipairs` iterator over a table: `Following = Index + 1`, `Rawget(Table, Following)`, returning `nil, nil` at end or `Following, Value` (`206-217`).
- `Stop` clears `Stack[1]`, `Stack[2]`, sets `Stack[3] = 0`, and returns `nil`; unlinked and `Close()`-relinked edges terminate here (`219-226`).
- `ResolveImport` resolves an import path against the environment store up to three components, stopping early when the component count is exhausted or an intermediate value is `nil` (`25`, `234-248`).

## 2. Opcode classification tables

The VM's classification tables are declared before the handler makers:

- `HasAux`: opcodes followed by one AUX word (`probe_vm.body:139-145`):
  `7, 8, 12, 15, 16, 20, 27, 28, 29, 30, 31, 32, 53, 55, 58, 60, 66, 74, 75, 77, 78, 79, 80, 83, 84, 85, 86, 87, 88, 90, 91`.
- `Removed`: opcodes decoded to nothing (`147-151`):
  `0, 1, 60, 65, 68, 69, 70, 73, 74, 75, 89` (comment labels these NOP, BREAK, FASTCALL3, PREPVARARGS, FASTCALL, COVERAGE, CAPTURE, FASTCALL1/2/2K, FASTPCALL).
- `PureJumps`: unconditional jumps threaded away (`153-156`):
  `23` JUMP, `24` JUMPBACK, `67` JUMPX, `88` CMPPROTO (comment notes CMPPROTO never matches here).
- `Branches`: two-successor opcodes whose D operand is the branch target (`158-162`):
  `25, 26, 27, 28, 29, 30, 31, 32, 56, 57, 58, 77, 78, 79, 80`.
- `Bounced`: opcodes always entered from the Entry loop so a call into VM code starts at chain depth one (`164-168`):
  `21` CALL, `87` CALLFB. The comment also states the `FORGLOOP` of a loop prepared by plain `FORGPREP` is bounced because its iterator may be VM code, while `pairs`/`ipairs` loops iterate with `next`/`inext` and chain; the numeric-loop handling is implemented in `Decode` around `4393-4411`.
- `Stop` is the terminal handler for function end and `Close()` (`219-226`).
- `Unprepared` errors with `"proto used before it was prepared"` if invoked before factories are installed (`230-232`).

## 3. Factory and closure execution (`MakeFactory`)

`MakeFactory` is the per-proto closure factory (`probe_vm.body:250-833`):

- Inputs: `Proto.First`, `Proto.MaxStackSize`, and `Proto.ParamCount` (`253-258`).
- Specialization:
  - 8 specialized factory variants cover vararg parameter counts 0–2 and non-vararg parameter counts 0–4 (`260-764` region; summary count from the hand-written branches).
  - A generic fallback handles the remaining signatures at `765-832`.
- Register-file pooling:
  - one shared `Spare` register file and a free list linked through `Stack[5]` allow recursion without allocating a new stack on every call (`250-252`, `257-258`).
  - fresh stacks are created with `TableCreate(MaxStack)` (`277-279`, `527-530`).
  - the free list head is taken from `Pooled[5]` (`272-277`, `521-526`).
- Call setup writes:
  - upvalues at `Stack[1]`;
  - varargs at `Stack[2]` (or `EmptyVarargs`);
  - vararg count at `Stack[3]`;
  - fixed parameters starting at `Stack[6]` (`282-284`, `533-534`).
- Execution loop:
  - `local Fn = First(Stack)`;
  - `while Fn do Fn = Fn(Stack) end` (`286-290`, `536-540`).
- Upvalue closing:
  - pending open upvalues are read from `Stack[4]`, each `CloseUpvalue`d, and `Stack[4]` is cleared (`292` onward and `542-550`).
- Stack recycling happens before results are read, based on the source comment that nothing runs in between (`552-558`).
- Results are interpreted from `Stack[3]`:
  - `0` none;
  - `1` `Stack[1]`;
  - `2` `Stack[1], Stack[2]`;
  - `3` range unpacked from `[1]..[2]` (documented at `24`, implemented in the factory region).

`CloseUpvalue`, `Capture`, and `IpairsStep` are the runtime support helpers used by the generated handlers and factories (`177-217`). The individual opcode makers occupy `probe_vm.body:835-3930`.

## 4. Serialized bytecode format (`Deserialize`)

`Deserialize(Bytecode, Config)` accepts a `string` or `buffer`, converts a string to a buffer, and returns `({ Raw }, MainProtoIndex)` (`probe_vm.body:3932-3934`, `4212-4224`).

### 4.1 Primitive readers

Readers advance with a shared cursor (`3936-4008`):

- `ReadByte` reads 1 byte (`3936-3942`);
- `ReadWord` reads a 32-bit word and advances 4 (`3944-3950`);
- `ReadFloat` reads a 32-bit float and advances 4 (`3952-3958`);
- `ReadDouble` reads a 64-bit float and advances 8 (`3960-3966`);
- `ReadVarInt` assembles up to five 7-bit groups until the continuation bit `0x80` is clear (`3968-4008`).

### 4.2 Header and string pool

- Version/header rules are enforced at `4010-4021`.
- The string pool is decoded at `4023-4031`.
- When `TypesVersion == 3`, metadata is skipped at `4033-4041`.

### 4.3 Protos

`ReadProto` spans `4043-4210`:

- Constants support kinds `0-11` (`4076-4153`):
  `0 Nil`, `1 Bool`, `2 Number`, `3 String`, `4 Import`, `5 Table`, `6 Closure`, `7 Vector`, `8 prefilled Table`, `9 64-bit integer`, `10 Class shape`, `11 Double-precision vector`; unsupported kinds error at `4149`.
- Prototype references store `+1`-adjusted indices (`4155-4160`).
- Line and debug information is read at `4162-4183`.
- Type information for versions `>= 11` is read at `4185-4190`.
- For versions `>= 12`, an inlining-cost flag `0x8` is handled and the cursor is reset to `ProtoStart + ProtoSize` (`4192-4198`).
- The main prototype count/index use `+1` adjustment, with a trailing cursor assertion at `4212-4223`.

## 5. Decode pass and handler graph (`Decode`)

`Decode(Raw, Proto, RawList, ProtoList, Env, BackEdges)` runs at `probe_vm.body:4244-4700`.

### 5.1 Instruction indexing

- First pass computes per-word `Ordinal`, `IsStart`, and `Starts` (`4254-4275`).
- `HasAux[opcode]` selects a two-word instruction length; `Removed[opcode]` advances the kept-instruction ordinal without allocating a kept handler; kept instructions receive sequential ordinals (`4254-4275`).

### 5.2 Successors, branches, chains, and dispatch

- Successor and branch resolution is performed at `4277-4307`.
- `Resolve` maps bytecode targets through the ordinal table at `4310-4322`.
- Chain-mode selection and chained/trampolined handler selection are at `4324-4359`.
- `LoadedNumber`, `Describe` (closure naming/description), and numeric-loop scanning appear at:
  - `LoadedNumber`: `4362-4376`;
  - closure `Describe`: `4378-4391`;
  - numeric-loop scan: `4393-4411`.
- Register decoding:
  - `A = ((W >> 8) & 0xFF) + 6`
  - `B = (W >> 16) & 0xFF`
  - `C = W >> 24`
  (`4428-4430`), matching the five reserved register slots and `RegisterBase` at `131`.
- Full opcode dispatch is at `4436-4671`; it covers opcodes `2-22`, `25-52`, `53-58`, `59/61/63/64/66/71/72/76`, `77-80`, `81/82`, `83-87`, and class-member handling for `86`; the fallback is `MakeUnsupported` at `4669-4670`.
- Backward-edge linking records and later patch points are built at `4677-4697`.
- `Proto.First = Handlers[Resolve(1)] or Stop` finalizes the entry handler (`4699`).

## 6. Upvalue cell resolution (`ResolveCells`)

`ResolveCells(RawList, ProtoList, Index)` (`probe_vm.body:4703-4738`):

- scans words while advancing by `HasAux[opcode]` (`4709-4736`);
- recognizes `NEWCLOSURE` opcode `19` and `DUPCLOSURE` opcode `64` (`4713-4721`);
- computes child prototype index from the signed 16-bit upper operand and adds `1` for Lua-indexed lists (`4714-4720`);
- for each capture in `RawList[Child].UpvalueCount`, reads the capture word (`4726-4727`), extracts:
  - capture kind from bits `8-15`;
  - relative slot from bits `16-23`;
- marks the child capture as a cell when kind is `1`, or kind is `2` and the referenced parent cell is itself a cell (`4728-4730`);
- recursively resolves child prototypes (`4733`).

## 7. Loader path and exported API

### 7.1 `Load`

`Load(Bytecode, Env, Config?)` spans `probe_vm.body:4740-4777`:

1. `Active = Config or NewSettings()` (`4741`); `NewSettings` returns `{ VectorCtor = vector.create, VectorSize = 3 }` (`170-175`).
2. `Deserialize` returns `RawList` and `MainIndex` (`4742`).
3. Each proto gets `MaxStackSize = Raw.MaxStackSize + RegisterBase + 1`, preserving param/upvalue/vararg metadata, an initial `Stop` entry, an empty `Cells` table, and `Make = Unprepared` (`4746-4758`).
4. `ResolveCells(RawList, ProtoList, MainIndex)` runs at `4760`.
5. `Decode` runs for every proto at `4762-4764`.
6. `MakeFactory` is installed on every proto at `4766-4768`.
7. `Close()` iterates `BackEdges` and relinks each edge: backward targets become `Stop`, otherwise the original `OnNext`/`OnTarget` link is retained (`4770-4774`).
8. Returns `ProtoList[MainIndex].Make({}), Close` (`4776`).

### 7.2 `LoadSource`

`LoadSource(Source, Env, Compile, Config?)` spans `probe_vm.body:4779-4788`:

- requires `Compile` to be a function and errors `"LoadSource requires a source compiler callback"` otherwise (`4780-4782`);
- calls `Compile(Source)` (`4783`);
- requires the result to be a `string` or `buffer`, otherwise errors `"source compiler callback did not return Luau bytecode"` (`4784-4786`);
- delegates to `Load(Bytecode, Env, Config)` (`4787`).

### 7.3 Exports

`probe_vm.body:4790-4794` exports exactly:

```lua
return {
    NewSettings = NewSettings,
    Load = Load,
    LoadSource = LoadSource,
}
```

No other public API is exposed by this module.

## 8. Exact line map

| Component | Lines |
|---|---|
| Header and design commentary | `1-31` |
| Localized globals | `33` onward |
| `EmptyVarargs`, `RegisterBase = 5`, `NoUpvalues` | `130-134` |
| `ChainLimit = 64` | `136-137` |
| `HasAux` | `139-145` |
| `Removed` | `147-151` |
| `PureJumps` | `153-156` |
| `Branches` | `158-162` |
| `Bounced` | `164-168` |
| `NewSettings` | `170-175` |
| `CloseUpvalue` | `177-181` |
| `Capture` | `184-204` |
| `IpairsStep` | `206-217` |
| `Stop` | `219-226` |
| `ResolveImport` | `234-248` |
| `MakeFactory` | `250-833` |
| Individual handler makers | `835-3930` |
| `Deserialize` | `3932-4224` |
| `Decode` | `4244-4700` |
| `ResolveCells` | `4703-4738` |
| `Load` | `4740-4777` |
| `LoadSource` | `4779-4788` |
| Module export table | `4790-4794` |

## 9. Static conclusions and open runtime checks

- **Static-verified:** direct-threaded closure design; register/return protocol; opcode classification tables; serialized bytecode reader; constant kinds `0-11`; decode dispatch; upvalue cell resolution; factory stack pooling; `Load` ordering; `LoadSource` compiler callback contract; public exports.
- **Untested:** live execution in Roblox, actual stack-depth behavior at `ChainLimit`, coroutine and `pcall` interop, error position formatting, `Close()` behavior during a live loop, and whether the host executor's Luau compiler produces bytecode accepted by `Deserialize` without version or type-info divergence.
- **Next probes:** execute a minimal VM `LoadSource`/`Load` round trip under the attached executor, then test recursion past 64 chained handlers, a backward loop interrupted by `Close()`, an `ipairs` loop, a nested-import environment lookup, and error propagation through a VM-to-VM call. These require a live executor and are not claimed here.
