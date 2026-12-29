#!/usr/bin/env python3
"""Independent decoder for the WeAreDevs v1.0.0 Lua string table in script.lua.

Reconstructs the two literal encodings used by the outer loader:
  * "\\163" + custom base64 alphabet (4 chars -> 3 bytes, "=" padding)
  * "(" + base-85 4-digit chunks (4 digits + separator -> 4-byte big-endian integer)
All numeric constants are folded from the Lua arithmetic expressions, never guessed.
"""
import ast
import json
import re
import sys

SRC = "/projects/superbia-re/script.lua"
s = open(SRC, "r", encoding="utf-8").read()


def ev(expr):
    expr = expr.strip().replace("^", "**")
    return eval(expr, {"__builtins__": {}}, {})


# --- parse a Lua string literal starting at s[i] == '"' ---
def parse_lua_string(i):
    assert s[i] == '"'
    i += 1
    out = bytearray()
    while i < len(s):
        c = s[i]
        if c == '"':
            return bytes(out), i + 1
        if c == "\\":
            i += 1
            e = s[i]
            if e in ('"', "\\", "'", "\n"):
                out.append(ord(e))
                i += 1
            elif e == "a":
                out.append(7); i += 1
            elif e == "b":
                out.append(8); i += 1
            elif e == "f":
                out.append(12); i += 1
            elif e == "n":
                out.append(10); i += 1
            elif e == "r":
                out.append(13); i += 1
            elif e == "t":
                out.append(9); i += 1
            elif e == "v":
                out.append(11); i += 1
            elif e == "z":
                out.append(0); i += 1
            elif e.isdigit():
                j = i
                while j < len(s) and s[j].isdigit() and j - i < 3:
                    j += 1
                out.append(int(s[i:j]) & 255)
                i = j
            elif e == "x":
                out.append(int(s[i+1:i+3], 16))
                i += 3
            else:
                raise ValueError("unknown escape \\%s at %d" % (e, i))
        else:
            b = c.encode("utf-8")
            out.extend(b)
            i += 1
    raise ValueError("unterminated string")


# Extract b={...}
start = s.find("local b={")
assert start >= 0
i = start + len("local b={")
strings = []
while True:
    while i < len(s) and s[i] in " \t\r\n,;":
        i += 1
    if s[i] == "}":
        break
    if s[i] == '"':
        val, i = parse_lua_string(i)
        strings.append(val)
    elif s[i] == "[":
        # rare numeric key prefix; skip
        j = s.find("]", i)
        i = j + 1
        continue
    else:
        raise ValueError("unexpected byte at %d: %r" % (i, s[i:i+40]))
print("b entries:", len(strings), file=sys.stderr)


def fold_lua_expr(expr):
    """Evaluate Lua arithmetic expression composed of numbers and + - * / % ( )."""
    expr = expr.strip()
    # Lua % is Python % for positive numbers here; ensure floats behave
    py = expr.replace("^", "**")
    return eval(py, {"__builtins__": {}}, {})


# Parse a Lua table literal {["X"]=expr, Y=expr;...} into a dict
def parse_kv_table(src_str):
    out = {}
    i = 0
    n = len(src_str)
    while i < n:
        while i < n and src_str[i] in " \t\r\n,;":
            i += 1
        if i >= n or src_str[i] == "}":
            break
        if src_str[i] == "[":
            m = re.match(r'\[("(?:\\.|[^"\\])*")\]=', src_str[i:])
            if m:
                raw_key = m.group(1)[1:-1]
                key = raw_key.replace('\\\\', '\\').replace('\\"', '"').replace("\\'", "'")
                i += m.end()
            else:
                j = src_str.find("]", i)
                key = fold_lua_expr(src_str[i+1:j])
                i = j + 1
                assert src_str[i] == "="
                i += 1
        else:
            m = re.match(r"([A-Za-z_][A-Za-z_0-9]*)\s*=", src_str[i:])
            if m:
                key = m.group(1)
                i += m.end()
            else:
                # bare positional value
                j = i
                while j < n and src_str[j] not in ",;}":
                    j += 1
                out[len(out)] = fold_lua_expr(src_str[i:j])
                i = j
                continue
        j = i
        depth = 0
        while j < n:
            c = src_str[j]
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
            elif c in ",;}" and depth == 0:
                break
            j += 1
        out[key] = fold_lua_expr(src_str[i:j])
        i = j
    return out


# Initial permutation loop: for e,B in ipairs({{a,b};{c,d};{a,b,c,d}}) do while B[k1]<B[k2] do swap... end end
perm_start = s.find("for e,B in ipairs({{")
perm_end = s.find("end end do local e=string.len", perm_start)
perm_body = s[perm_start:perm_end]
triplets = re.findall(r"\{([^{}]+)\}", perm_body)
triplets = [[fold_lua_expr(x.strip()) for x in re.split(r"[;,]", t) if x.strip()] for t in triplets]
print("perm triplets:", triplets, file=sys.stderr)

# Constant keys for permutation (from the decoded body)
K_LEN = fold_lua_expr("1975092115%8333722")
K_LIMIT = fold_lua_expr("455791620%9697694")
K_A = fold_lua_expr("177064+-177063")
K_B = fold_lua_expr("14116476%85039")
K_I = fold_lua_expr("1278547780%8041181")
K_J = fold_lua_expr("-311400-(-311402)")
K_SRC1 = fold_lua_expr("-483180-(-483182)")
K_SRC2 = fold_lua_expr("65731723%4695123")
K_INC1 = fold_lua_expr("-1035355+1035356")
K_INC2 = -fold_lua_expr("1279136911%5949474")
print("perm keys:", K_LEN, K_LIMIT, K_A, K_B, K_I, K_J, K_SRC1, K_SRC2, K_INC1, K_INC2, file=sys.stderr)

for t in triplets:
    B = list(t)
    while B[K_LEN - 1] < B[K_LIMIT - 1]:
        # Lua multi-assignment evaluates all RHS before writing; Lua indices are 1-based.
        v1 = strings[B[K_SRC1 - 1] - 1]
        v2 = strings[B[K_SRC2 - 1] - 1]
        new_i = B[K_I - 1] + K_INC1
        new_j = B[K_J - 1] + K_INC2
        strings[B[K_A - 1] - 1], strings[B[K_B - 1] - 1] = v1, v2
        B[K_I - 1], B[K_J - 1] = new_i, new_j
print("after perm, sample:", strings[:3], file=sys.stderr)

# Parse map Z (standard base64 char->val) and map g (custom char->val)
z_start = s.find('local Z={["*"]=')
z_end = s.find("}local E=table.insert", z_start)
Z = parse_kv_table(s[z_start+len("local Z={"):z_end])
g_start = s.find("local g={V=", z_end)
g_end = s.find("}local L=string.char", g_start)
g = parse_kv_table(s[g_start+len("local g={"):g_end])
print("Z size", len(Z), "g size", len(g), file=sys.stderr)

OFFSET = fold_lua_expr("1777131566%9764299")
POW = fold_lua_expr("777211+-777147")
EXP_INIT = fold_lua_expr("(-610581-(-610584))")
STEP = fold_lua_expr("210920869%1952971")
ROLLOVER = fold_lua_expr("269799-269795")
SH1 = fold_lua_expr("-247790-(-313326)")
SH2 = fold_lua_expr("732363+-666827")
SH3 = fold_lua_expr("429134-428878")
SH4 = fold_lua_expr("25176+-24920")
ZERO = fold_lua_expr("1036320936%6436776")
EQ1 = fold_lua_expr("1041379303%4181983")
EQ2 = fold_lua_expr("598957856%7486154")
EQ3 = fold_lua_expr("1937021818%15373187")

def decode163(text):
    out = bytearray()
    D = ZERO
    A = 0
    for idx, ch in enumerate(text):
        v = g.get(ch)
        if v is not None:
            D = D + v * (POW ** (EXP_INIT - A))
            A += STEP
            if A == ROLLOVER:
                A = 0
                out.append((D // SH1) & 255)
                out.append(((D % SH2) // SH3) & 255)
                out.append(D % SH4)
                D = ZERO
        elif ch == "=":
            out.append((D // EQ1) & 255)
            if idx + 1 < len(text) and text[idx + 1] != "=":
                out.append(((D % EQ2) // EQ3) & 255)
            break
    return bytes(out)


def decode_paren(text):
    out = bytearray()
    C = fold_lua_expr("-763612-(-763613)")
    z = len(text)
    rem_plus = fold_lua_expr("377941-377940")
    target = fold_lua_expr("59690831%9948471")
    big_e = fold_lua_expr("-450819-(-450824)")
    base = fold_lua_expr("75182-75097")
    fill = fold_lua_expr("465717+-465633")
    d1 = fold_lua_expr("15862520-(-914696)")
    d2 = fold_lua_expr("10934537%836077")
    d3 = fold_lua_expr("809944-809688")
    d4 = fold_lua_expr("-156083-(-156339)")
    e4 = fold_lua_expr("1699957593%8673253")
    e3 = fold_lua_expr("-970657+970661")
    e2 = fold_lua_expr("593212+-593209")
    e1 = fold_lua_expr("555569822%9259497")
    op = fold_lua_expr("404656726%7357395")
    while C <= z:
        rem = (z - C) + rem_plus
        e = big_e if rem >= target else rem
        B = 0
        good = True
        for pos in range(fold_lua_expr("-184252-(-184252)"), fold_lua_expr("678796676%4586464") + 1, fold_lua_expr("198786798%11693341")):
            if pos < e:
                ch = text[C + pos - 1]
                v = Z.get(ch)
                if v is None:
                    good = False
                    break
            else:
                v = fill
            B = B * base + v
        if good and e > op:
            bs = [B // d1 % 256, B // d2 % 256, B // d3 % 256, B % d4 % 256]
            if e == e4:
                out.extend(bytes(bs))
            elif e == e3:
                out.extend(bytes(bs[:3]))
            elif e == e2:
                out.extend(bytes(bs[:2]))
            elif e == e1:
                out.extend(bytes(bs[:1]))
        C += e
    return bytes(out)


decoded = []
for idx, raw in enumerate(strings):
    if raw.startswith(b"\xa3"):
        d = decode163(raw[1:].decode("latin-1"))
    elif raw.startswith(b"("):
        d = decode_paren(raw[1:].decode("latin-1"))
    else:
        d = raw
    decoded.append(d)

good = 0
for d in decoded:
    try:
        t = d.decode("utf-8")
        if all(ord(c) >= 32 or c in "\n\r\t" for c in t):
            good += 1
    except UnicodeDecodeError:
        pass
print("decoded:", len(decoded), "printable utf8:", good, file=sys.stderr)

with open("/projects/superbia-re/boss_strings.json", "w", encoding="utf-8") as f:
    json.dump([d.decode("utf-8", "replace") for d in decoded], f, ensure_ascii=False, indent=0)
with open("/projects/superbia-re/boss_strings.txt", "w", encoding="utf-8") as f:
    for idx, d in enumerate(decoded):
        try:
            t = d.decode("utf-8")
        except UnicodeDecodeError:
            t = repr(d)
        f.write("%d\t%s\n" % (idx + OFFSET, t))

# Verify derived key-stream statistics cited in the teardown (F8).
keys = []
for d in decoded:
    for k in range(0, len(d) - 3, 4):
        keys.append(int.from_bytes(d[k:k + 4], "big"))
print("Z alphabet:", "".join(k for k, v in sorted(Z.items(), key=lambda kv: kv[1])), file=sys.stderr)
print("g alphabet:", "".join(k for k, v in sorted(g.items(), key=lambda kv: kv[1])), file=sys.stderr)
print("32-bit key stream: count=%d min=%d max=%d" % (len(keys), min(keys), max(keys)), file=sys.stderr)
with open("/projects/superbia-re/boss_keys.json", "w", encoding="utf-8") as f:
    json.dump({"count": len(keys), "min": min(keys), "max": max(keys), "keys": keys}, f)
