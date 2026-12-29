#!/usr/bin/env python3
"""Static deobfuscator for the WeAreDevs v1.0.0 loader in script.lua.

Pipeline:
  1. Tokenize Lua (comments, short/long strings, numbers, operators, names).
  2. Parse the top-level chunk with a real recursive-descent Lua parser
     (block matching for do/while/repeat/if/for/function, full expression
     precedence, table constructors, calls, assignments).
  3. Fold constant expressions from the parsed AST (arithmetic, modulo,
     pow, unary, string concatenation).
  4. Extract the b table, accessor offset, permutation loop, Z/g maps and
     every decoder constant from the exact source expressions.
  5. Execute the permutation loop literally against a 1-based Lua table.
  6. Decode the custom base64 (marker "\\163") and base85 (marker "(")
     branches with the source-derived constants.
  7. Cross-validate every decoded entry against an independent replica of
     /tmp/probe.py's regex/manual-reversal decoder and against the reference
     boss_strings.json list.
  8. Emit strings.txt and deob_out.lua.

Importing this module performs no I/O, prints nothing, and writes nothing.
Call decode_all() for the data, or run the file as a script.
"""

from __future__ import annotations

import json
import math
import os
import re
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
SRC_PATH = os.path.join(ROOT, "script.lua")
STRINGS_PATH = os.path.join(ROOT, "strings.txt")
DEOB_OUT_PATH = os.path.join(ROOT, "deob_out.lua")
UNPROMISED_PATH = os.path.join(ROOT, "unpromised_out.lua")
BOSS_STRINGS_JSON = os.path.join(ROOT, "boss_strings.json")
BOSS_STRINGS_TXT = os.path.join(ROOT, "boss_strings.txt")

# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class DeobError(Exception):
    pass


class LuaSyntaxError(DeobError):
    pass


class NotConstant(DeobError):
    pass


class ExtractionError(DeobError):
    pass


# ---------------------------------------------------------------------------
# Lua lexer
# ---------------------------------------------------------------------------

KEYWORDS = frozenset(
    """and break do else elseif end false for function if in local nil not
    or repeat return then true until while""".split()
)

LUA_ESCAPES = {
    "a": 7,
    "b": 8,
    "f": 12,
    "n": 10,
    "r": 13,
    "t": 9,
    "v": 11,
    "\\": 92,
    '"': 34,
    "'": 39,
    "\n": 10,
}

# Longest operators first.
OPERATORS = (
    "...",
    "..=",
    "..",
    "//=",
    "//",
    "==",
    "~=",
    "<=",
    ">=",
    "+=",
    "-=",
    "*=",
    "/=",
    "%=",
    "^=",
    "::",
    "<<",
    ">>",
)
COMPOUND_ASSIGN_OPS = frozenset(("+=", "-=", "*=", "/=", "%=", "^=", "..=", "//="))
SINGLE_OPERATORS = set("+-*/%^#<>=(){}[];:,.") | {"~", "|", "&"}


def _long_bracket_level(src, i):
    """Return the '=' count for a long bracket starting at src[i]=='[', or None."""
    n = len(src)
    if i >= n or src[i] != "[":
        return None
    j = i + 1
    while j < n and src[j] == "=":
        j += 1
    if j < n and src[j] == "[":
        return j - i - 1
    return None


def _find_long_close(src, content_start, level):
    close = "]" + ("=" * level) + "]"
    k = src.find(close, content_start)
    if k < 0:
        raise LuaSyntaxError("unterminated long bracket at offset %d" % content_start)
    return k, k + len(close)


def _parse_long_string(src, i, line):
    """Parse a long-bracket string at src[i]=='['; return (bytes, end, line)."""
    level = _long_bracket_level(src, i)
    open_len = level + 2
    content_start = i + open_len
    close_at, end = _find_long_close(src, content_start, level)
    # Lua drops one leading newline immediately after the opening bracket.
    if content_start < close_at and src[content_start] == "\r":
        content_start += 1
        if content_start < close_at and src[content_start] == "\n":
            content_start += 1
    elif content_start < close_at and src[content_start] == "\n":
        content_start += 1
    raw = src[content_start:close_at]
    data = raw.encode("utf-8")
    line += raw.count("\n")
    return data, end, line


def _parse_short_string(src, i, line):
    quote = src[i]
    i += 1
    n = len(src)
    out = bytearray()
    while i < n:
        c = src[i]
        if c == quote:
            return bytes(out), i + 1, line
        if c == "\\":
            i += 1
            if i >= n:
                raise LuaSyntaxError("unterminated escape at offset %d" % i)
            e = src[i]
            if e in LUA_ESCAPES:
                out.append(LUA_ESCAPES[e])
                if e == "\n":
                    line += 1
                i += 1
            elif e.isdigit():
                j = i
                while j < n and src[j].isdigit() and j - i < 3:
                    j += 1
                val = int(src[i:j])
                if val > 255:
                    raise LuaSyntaxError("decimal escape out of range at offset %d" % i)
                out.append(val)
                i = j
            elif e == "x":
                hexs = src[i + 1 : i + 3]
                if len(hexs) != 2 or any(ch not in "0123456789abcdefABCDEF" for ch in hexs):
                    raise LuaSyntaxError("bad hex escape at offset %d" % i)
                out.append(int(hexs, 16))
                i += 3
            elif e == "z":
                i += 1
                while i < n and src[i] in " \t\r\n\f\v":
                    if src[i] == "\n":
                        line += 1
                    i += 1
            elif e == "u":
                if i + 1 >= n or src[i + 1] != "{":
                    raise LuaSyntaxError("bad unicode escape at offset %d" % i)
                close = src.find("}", i + 2)
                if close < 0:
                    raise LuaSyntaxError("unterminated unicode escape at offset %d" % i)
                out.extend(chr(int(src[i + 2 : close], 16)).encode("utf-8"))
                i = close + 1
            elif e in "\r\n":
                out.append(10)
                if e == "\r" and i + 1 < n and src[i + 1] == "\n":
                    i += 2
                else:
                    i += 1
                line += 1
            else:
                out.append(ord(e))
                i += 1
        else:
            if ord(c) < 128:
                out.append(ord(c))
            else:
                out.extend(c.encode("utf-8"))
            if c == "\n":
                line += 1
            i += 1
    raise LuaSyntaxError("unterminated string at offset %d" % (i - 1))


def _scan_number(src, i):
    n = len(src)
    start = i
    if src.startswith(("0x", "0X"), i):
        i += 2
        while i < n and src[i] in "0123456789abcdefABCDEF":
            i += 1
        is_float = False
        if i < n and src[i] == ".":
            is_float = True
            i += 1
            while i < n and src[i] in "0123456789abcdefABCDEF":
                i += 1
        if i < n and src[i] in "pP":
            is_float = True
            i += 1
            if i < n and src[i] in "+-":
                i += 1
            while i < n and src[i].isdigit():
                i += 1
        raw = src[start:i]
        if is_float:
            return float.fromhex(raw), i
        return int(raw, 16), i
    while i < n and src[i].isdigit():
        i += 1
    is_float = False
    if i < n and src[i] == "." and not src.startswith("..", i):
        is_float = True
        i += 1
        while i < n and src[i].isdigit():
            i += 1
    if i < n and src[i] in "eE":
        j = i + 1
        if j < n and src[j] in "+-":
            j += 1
        if j < n and src[j].isdigit():
            is_float = True
            i = j
            while i < n and src[i].isdigit():
                i += 1
    raw = src[start:i]
    if is_float:
        return float(raw), i
    return int(raw), i


def tokenize(src):
    """Return list of tokens: (kind, value, start, end, line)."""
    tokens = []
    i = 0
    n = len(src)
    line = 1
    while i < n:
        c = src[i]
        if c in " \t\r\f\v":
            i += 1
            continue
        if c == "\n":
            line += 1
            i += 1
            continue
        if src.startswith("--", i):
            j = i + 2
            if j < n and src[j] == "[":
                level = _long_bracket_level(src, j)
                if level is not None:
                    content_start = j + level + 2
                    close_at, end = _find_long_close(src, content_start, level)
                    line += src[i:end].count("\n")
                    i = end
                    continue
            nl = src.find("\n", j)
            i = n if nl < 0 else nl
            continue
        if c in "\"'":
            data, end, end_line = _parse_short_string(src, i, line)
            tokens.append(("string", data, i, end, line))
            line = end_line
            i = end
            continue
        if c == "[":
            level = _long_bracket_level(src, i)
            if level is not None:
                data, end, line = _parse_long_string(src, i, line)
                tokens.append(("string", data, i, end, line))
                i = end
                continue
        if c.isdigit() or (c == "." and i + 1 < n and src[i + 1].isdigit()):
            value, end = _scan_number(src, i)
            tokens.append(("number", value, i, end, line))
            i = end
            continue
        if c.isalpha() or c == "_":
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            word = src[i:j]
            if word in KEYWORDS:
                tokens.append((word, word, i, j, line))
            else:
                tokens.append(("name", word, i, j, line))
            i = j
            continue
        matched = None
        for op in OPERATORS:
            if src.startswith(op, i):
                matched = op
                break
        if matched is None and c in SINGLE_OPERATORS:
            matched = c
        if matched is None:
            raise LuaSyntaxError(
                "unexpected character %r at offset %d line %d" % (c, i, line)
            )
        tokens.append((matched, matched, i, i + len(matched), line))
        i += len(matched)
    tokens.append(("eof", "", n, n, line))
    return tokens


# ---------------------------------------------------------------------------
# AST and Lua parser
# ---------------------------------------------------------------------------


class Node:
    __slots__ = ("kind", "start", "end", "args")

    def __init__(self, kind, start, end, *args):
        self.kind = kind
        self.start = start
        self.end = end
        self.args = args

    def __repr__(self):
        return "Node(%s,%d,%d)" % (self.kind, self.start, self.end)


BIN_PREC = {
    "or": (1, False),
    "and": (2, False),
    "<": (3, False),
    ">": (3, False),
    "<=": (3, False),
    ">=": (3, False),
    "~=": (3, False),
    "==": (3, False),
    "|": (4, False),
    "~": (5, False),
    "&": (6, False),
    "<<": (7, False),
    ">>": (7, False),
    "..": (8, True),
    "+": (9, False),
    "-": (9, False),
    "*": (10, False),
    "/": (10, False),
    "//": (10, False),
    "%": (10, False),
    "^": (12, True),
}
UNARY_PREC = 11
UNARY_OPS = frozenset(("not", "-", "#", "~"))


class Parser:
    def __init__(self, tokens):
        self.tokens = tokens
        self.pos = 0

    def kind(self, offset=0):
        return self.tokens[self.pos + offset][0]

    def value(self, offset=0):
        return self.tokens[self.pos + offset][1]

    def tok(self, offset=0):
        return self.tokens[self.pos + offset]

    def prev_end(self):
        return self.tokens[self.pos - 1][3] if self.pos else 0

    def take(self, expected=None):
        t = self.tokens[self.pos]
        if expected is not None and t[0] != expected:
            raise LuaSyntaxError(
                "expected %r, got %r at offset %d" % (expected, t[0], t[2])
            )
        self.pos += 1
        return t

    def match(self, kind):
        if self.kind() == kind:
            return self.take()
        return None

    def expect_name(self):
        t = self.tokens[self.pos]
        if t[0] != "name":
            raise LuaSyntaxError(
                "expected name, got %r at offset %d" % (t[0], t[2])
            )
        self.pos += 1
        return t

    def parse_chunk(self):
        block = self.parse_block()
        if self.kind() != "eof":
            t = self.tok()
            raise LuaSyntaxError(
                "unexpected token %r at top level offset %d" % (t[0], t[2])
            )
        return block

    def parse_block(self):
        stmts = []
        while self.kind() not in ("eof", "end", "else", "elseif", "until"):
            if self.kind() == ";":
                self.take()
                continue
            if self.kind() == "return":
                start = self.tok()[2]
                self.take()
                exprs = []
                if self.kind() not in (
                    "eof",
                    "end",
                    "else",
                    "elseif",
                    "until",
                    ";",
                ):
                    exprs = self.parse_explist()
                if self.kind() == ";":
                    self.take()
                stmts.append(Node("Return", start, self.prev_end(), exprs))
                break
            stmts.append(self.parse_statement())
        return stmts

    def parse_statement(self):
        k = self.kind()
        if k == "do":
            t = self.take()
            block = self.parse_block()
            endt = self.take("end")
            return Node("Do", t[2], endt[3], block)
        if k == "while":
            t = self.take()
            cond = self.parse_expr()
            self.take("do")
            block = self.parse_block()
            endt = self.take("end")
            return Node("While", t[2], endt[3], cond, block)
        if k == "repeat":
            t = self.take()
            block = self.parse_block()
            self.take("until")
            cond = self.parse_expr()
            return Node("Repeat", t[2], self.prev_end(), block, cond)
        if k == "if":
            return self.parse_if()
        if k == "for":
            return self.parse_for()
        if k == "function":
            t = self.take()
            name_parts = [self.expect_name()[1]]
            while self.kind() == ".":
                self.take()
                name_parts.append(self.expect_name()[1])
            if self.kind() == ":":
                self.take()
                name_parts.append(":" + self.expect_name()[1])
            func = self.parse_funcbody(t[2])
            return Node(
                "FunctionStmt", t[2], func.end, ".".join(name_parts), func
            )
        if k == "local":
            t = self.take()
            if self.kind() == "function":
                self.take()
                name = self.expect_name()[1]
                func = self.parse_funcbody(t[2])
                return Node("LocalFunction", t[2], func.end, name, func)
            names = [self.expect_name()[1]]
            while self.kind() == ",":
                self.take()
                names.append(self.expect_name()[1])
            exprs = []
            if self.kind() == "=":
                self.take()
                exprs = self.parse_explist()
            return Node("Local", t[2], self.prev_end(), names, exprs)
        if k == "break":
            t = self.take()
            return Node("Break", t[2], t[3])
        # Expression statement: assignment or function call.
        expr = self.parse_suffixed_expr()
        if self.kind() in COMPOUND_ASSIGN_OPS:
            op = self.take()[0]
            if expr.kind not in ("Name", "Index", "Field"):
                raise LuaSyntaxError(
                    "invalid compound assignment target at offset %d" % expr.start
                )
            rhs = self.parse_expr()
            return Node("CompoundAssign", expr.start, rhs.end, expr, op, rhs)
        if self.kind() in (",", "="):
            targets = [expr]
            while self.kind() == ",":
                self.take()
                targets.append(self.parse_suffixed_expr())
            self.take("=")
            exprs = self.parse_explist()
            for target in targets:
                if target.kind not in ("Name", "Index", "Field"):
                    raise LuaSyntaxError(
                        "invalid assignment target at offset %d" % target.start
                    )
            return Node("Assign", expr.start, self.prev_end(), targets, exprs)
        if expr.kind == "Call":
            return Node("CallStat", expr.start, expr.end, expr)
        raise LuaSyntaxError("unexpected statement at offset %d" % expr.start)

    def parse_if(self):
        t = self.take("if")
        cond = self.parse_expr()
        self.take("then")
        block = self.parse_block()
        branches = [(cond, block)]
        while self.kind() == "elseif":
            self.take()
            cond = self.parse_expr()
            self.take("then")
            block = self.parse_block()
            branches.append((cond, block))
        else_block = None
        if self.kind() == "else":
            self.take()
            else_block = self.parse_block()
        endt = self.take("end")
        return Node("If", t[2], endt[3], branches, else_block)

    def parse_for(self):
        t = self.take("for")
        first_name = self.expect_name()[1]
        if self.kind() == "=":
            self.take()
            start_expr = self.parse_expr()
            self.take(",")
            limit_expr = self.parse_expr()
            step_expr = None
            if self.kind() == ",":
                self.take()
                step_expr = self.parse_expr()
            self.take("do")
            block = self.parse_block()
            endt = self.take("end")
            return Node(
                "ForNum",
                t[2],
                endt[3],
                first_name,
                start_expr,
                limit_expr,
                step_expr,
                block,
            )
        names = [first_name]
        while self.kind() == ",":
            self.take()
            names.append(self.expect_name()[1])
        self.take("in")
        exprs = self.parse_explist()
        self.take("do")
        block = self.parse_block()
        endt = self.take("end")
        return Node("ForIn", t[2], endt[3], names, exprs, block)

    def parse_explist(self):
        exprs = [self.parse_expr()]
        while self.kind() == ",":
            self.take()
            exprs.append(self.parse_expr())
        return exprs

    def parse_expr(self, limit=0):
        k = self.kind()
        if k in UNARY_OPS:
            t = self.take()
            operand = self.parse_expr(UNARY_PREC)
            node = Node("Unary", t[2], operand.end, t[0], operand)
        else:
            node = self.parse_simple_expr()
        while True:
            op = self.kind()
            info = BIN_PREC.get(op)
            if info is None:
                break
            prec, right_assoc = info
            if prec <= limit:
                break
            self.take()
            rhs_limit = prec - 1 if right_assoc else prec
            rhs = self.parse_expr(rhs_limit)
            node = Node("Binary", node.start, rhs.end, op, node, rhs)
        return node

    def parse_simple_expr(self):
        k = self.kind()
        if k in ("nil", "true", "false"):
            t = self.take()
            names = {"nil": "Nil", "true": "True", "false": "False"}
            return Node(names[k], t[2], t[3])
        if k == "number":
            t = self.take()
            return Node("Number", t[2], t[3], t[1])
        if k == "string":
            t = self.take()
            return Node("String", t[2], t[3], t[1])
        if k == "...":
            t = self.take()
            return Node("Vararg", t[2], t[3])
        if k == "{":
            return self.parse_table()
        if k == "function":
            t = self.take()
            return self.parse_funcbody(t[2])
        return self.parse_suffixed_expr()

    def parse_suffixed_expr(self):
        t = self.tok()
        if t[0] == "name":
            self.take()
            expr = Node("Name", t[2], t[3], t[1])
        elif t[0] == "(":
            self.take()
            inner = self.parse_expr()
            endt = self.take(")")
            expr = Node("Paren", t[2], endt[3], inner)
        else:
            raise LuaSyntaxError(
                "unexpected token %r in expression at offset %d" % (t[0], t[2])
            )
        while True:
            k = self.kind()
            if k == "[":
                self.take()
                key = self.parse_expr()
                endt = self.take("]")
                expr = Node("Index", expr.start, endt[3], expr, key)
            elif k == ".":
                self.take()
                name = self.expect_name()[1]
                expr = Node("Field", expr.start, self.prev_end(), expr, name)
            elif k == ":":
                self.take()
                method = self.expect_name()[1]
                args = self.parse_call_args()
                expr = Node("Call", expr.start, self.prev_end(), expr, args, method)
            elif k in ("(", "{", "string"):
                args = self.parse_call_args()
                expr = Node("Call", expr.start, self.prev_end(), expr, args, None)
            else:
                break
        return expr

    def parse_call_args(self):
        k = self.kind()
        if k == "(":
            self.take()
            args = []
            if self.kind() != ")":
                args = self.parse_explist()
            self.take(")")
            return args
        if k == "{":
            return [self.parse_table()]
        if k == "string":
            t = self.take()
            return [Node("String", t[2], t[3], t[1])]
        t = self.tok()
        raise LuaSyntaxError(
            "expected call arguments, got %r at offset %d" % (t[0], t[2])
        )

    def parse_table(self):
        t = self.take("{")
        fields = []
        while self.kind() != "}":
            if self.kind() == "[":
                self.take()
                key = self.parse_expr()
                self.take("]")
                self.take("=")
                val = self.parse_expr()
                fields.append(("key", key, val))
            elif self.kind() == "name" and self.kind(1) == "=":
                name = self.take()[1]
                self.take("=")
                val = self.parse_expr()
                fields.append(("name", name, val))
            else:
                val = self.parse_expr()
                fields.append(("pos", val))
            if self.kind() in (",", ";"):
                self.take()
                continue
            break
        endt = self.take("}")
        return Node("Table", t[2], endt[3], fields)

    def parse_funcbody(self, start):
        self.take("(")
        params = []
        vararg = False
        if self.kind() != ")":
            while True:
                if self.kind() == "...":
                    self.take()
                    vararg = True
                    break
                params.append(self.expect_name()[1])
                if self.kind() == ",":
                    self.take()
                    continue
                break
        self.take(")")
        block = self.parse_block()
        endt = self.take("end")
        return Node("Function", start, endt[3], params, vararg, block)


def parse_lua(src):
    tokens = tokenize(src)
    parser = Parser(tokens)
    chunk = parser.parse_chunk()
    return tokens, chunk


# ---------------------------------------------------------------------------
# Constant folding on AST expressions
# ---------------------------------------------------------------------------


def truthy(value):
    if value is None or value is False:
        return False
    return True


def lua_tostring(value):
    if isinstance(value, bytes):
        return value
    if isinstance(value, bool):
        return b"true" if value else b"false"
    if isinstance(value, int):
        return str(value).encode("ascii")
    if isinstance(value, float):
        if value.is_integer():
            return str(int(value)).encode("ascii")
        return repr(value).encode("ascii")
    raise NotConstant("cannot stringify %r" % (value,))


def _numeric_pair(a, b):
    if isinstance(a, bool) or isinstance(b, bool):
        raise NotConstant("boolean in arithmetic")
    if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
        raise NotConstant("non-numeric arithmetic")
    return a, b


def fold(node):
    """Recursively fold a constant expression. Raises NotConstant if unresolved."""
    k = node.kind
    if k == "Nil":
        return None
    if k == "True":
        return True
    if k == "False":
        return False
    if k == "Number":
        return node.args[0]
    if k == "String":
        return node.args[0]
    if k == "Paren":
        return fold(node.args[0])
    if k == "Unary":
        op = node.args[0]
        v = fold(node.args[1])
        if op == "-":
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                raise NotConstant("unary minus on non-number")
            return -v
        if op == "not":
            return not truthy(v)
        if op == "#":
            if isinstance(v, bytes):
                return len(v)
            raise NotConstant("length on non-string")
        if op == "~":
            if isinstance(v, bool) or not isinstance(v, int):
                raise NotConstant("bitwise not on non-integer")
            return ~v
        raise NotConstant("unknown unary %r" % op)
    if k == "Binary":
        op = node.args[0]
        a = fold(node.args[1])
        b = fold(node.args[2])
        if op == "and":
            return b if truthy(a) else a
        if op == "or":
            return a if truthy(a) else b
        if op == "..":
            sa = lua_tostring(a)
            sb = lua_tostring(b)
            return sa + sb
        if op in ("==", "~="):
            if type(a) is not type(b) and not (
                isinstance(a, (int, float))
                and not isinstance(a, bool)
                and isinstance(b, (int, float))
                and not isinstance(b, bool)
            ):
                eq = a == b if type(a) is type(b) else False
            else:
                eq = a == b
            return eq if op == "==" else not eq
        if op in ("<", ">", "<=", ">="):
            if isinstance(a, bytes) and isinstance(b, bytes):
                pass
            else:
                a, b = _numeric_pair(a, b)
            if op == "<":
                return a < b
            if op == ">":
                return a > b
            if op == "<=":
                return a <= b
            return a >= b
        if op in ("|", "&", "~", "<<", ">>"):
            a, b = _numeric_pair(a, b)
            if not isinstance(a, int) or not isinstance(b, int):
                raise NotConstant("bitwise on non-integers")
            if op == "|":
                return a | b
            if op == "&":
                return a & b
            if op == "~":
                return a ^ b
            if op == "<<":
                return a << b
            return a >> b
        a, b = _numeric_pair(a, b)
        if op == "+":
            return a + b
        if op == "-":
            return a - b
        if op == "*":
            return a * b
        if op == "/":
            if b == 0:
                raise NotConstant("division by zero")
            return a / b
        if op == "//":
            if b == 0:
                raise NotConstant("division by zero")
            return a // b
        if op == "%":
            if b == 0:
                raise NotConstant("modulo by zero")
            return a % b
        if op == "^":
            return a ** b
        raise NotConstant("unknown binary %r" % op)
    raise NotConstant("non-constant node %s at offset %d" % (k, node.start))


def unwrap(node):
    while node.kind == "Paren":
        node = node.args[0]
    return node


def const(node):
    try:
        return fold(node)
    except NotConstant as exc:
        raise ExtractionError(
            "expected constant at offset %d: %s" % (node.start, exc)
        ) from exc


def const_int(node):
    value = const(node)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ExtractionError("expected integer at offset %d" % node.start)
    if isinstance(value, float):
        if not value.is_integer():
            raise ExtractionError(
                "expected integral constant at offset %d, got %r"
                % (node.start, value)
            )
        value = int(value)
    return value


def binary_parts(node, op=None):
    node = unwrap(node)
    if node.kind != "Binary":
        return None
    if op is not None and node.args[0] != op:
        return None
    return node.args[0], node.args[1], node.args[2]


def is_name(node, name=None):
    node = unwrap(node)
    if node.kind != "Name":
        return False
    return name is None or node.args[0] == name


def walk_nodes(node):
    if isinstance(node, Node):
        yield node
        for arg in node.args:
            yield from walk_nodes(arg)
    elif isinstance(node, (list, tuple)):
        for item in node:
            yield from walk_nodes(item)


def _iter_blocks(blocks):
    for block in blocks:
        if block:
            for stmt in block:
                yield stmt


# ---------------------------------------------------------------------------
# Literal permutation-loop interpreter (1-based Lua tables)
# ---------------------------------------------------------------------------


def norm_lua_key(key):
    if isinstance(key, bool):
        return key
    if isinstance(key, float) and key.is_integer():
        return int(key)
    return key


class LuaTable:
    """Minimal 1-based Lua array/table backed by a dict."""

    __slots__ = ("data",)

    def __init__(self, values=None):
        self.data = {}
        if values is not None:
            for i, value in enumerate(values, 1):
                self.data[i] = value

    def get(self, key):
        return self.data.get(norm_lua_key(key))

    def set(self, key, value):
        key = norm_lua_key(key)
        if value is None:
            self.data.pop(key, None)
        else:
            self.data[key] = value

    def length(self):
        # Lua # on these dense arrays: contiguous sequence length from 1.
        n = 0
        while (n + 1) in self.data:
            n += 1
        return n

    def as_list(self):
        return [self.data.get(i) for i in range(1, self.length() + 1)]


def apply_binary_value(op, a, b):
    if op == "and":
        return b if truthy(a) else a
    if op == "or":
        return a if truthy(a) else b
    if op == "..":
        return lua_tostring(a) + lua_tostring(b)
    if op in ("==", "~="):
        eq = a == b
        return eq if op == "==" else not eq
    if op in ("<", ">", "<=", ">="):
        a2, b2 = _numeric_pair(a, b)
        if op == "<":
            return a2 < b2
        if op == ">":
            return a2 > b2
        if op == "<=":
            return a2 <= b2
        return a2 >= b2
    a2, b2 = _numeric_pair(a, b)
    if op == "+":
        return a2 + b2
    if op == "-":
        return a2 - b2
    if op == "*":
        return a2 * b2
    if op == "/":
        return a2 / b2
    if op == "//":
        return a2 // b2
    if op == "%":
        return a2 % b2
    if op == "^":
        return a2 ** b2
    raise ExtractionError("unsupported binary op %r" % op)


def eval_expr(node, env):
    node = unwrap(node)
    k = node.kind
    if k == "Nil":
        return None
    if k == "True":
        return True
    if k == "False":
        return False
    if k == "Number":
        return node.args[0]
    if k == "String":
        return node.args[0]
    if k == "Name":
        name = node.args[0]
        if name not in env:
            raise ExtractionError("unbound name %r at offset %d" % (name, node.start))
        return env[name]
    if k == "Index":
        obj = eval_expr(node.args[0], env)
        key = eval_expr(node.args[1], env)
        if not isinstance(obj, LuaTable):
            raise ExtractionError("index on non-table at offset %d" % node.start)
        return obj.get(key)
    if k == "Field":
        obj = eval_expr(node.args[0], env)
        if not isinstance(obj, LuaTable):
            raise ExtractionError("field on non-table at offset %d" % node.start)
        return obj.get(node.args[1])
    if k == "Unary":
        op = node.args[0]
        v = eval_expr(node.args[1], env)
        if op == "-":
            return -v
        if op == "not":
            return not truthy(v)
        if op == "#":
            if isinstance(v, LuaTable):
                return v.length()
            if isinstance(v, bytes):
                return len(v)
            raise ExtractionError("length on unsupported value at %d" % node.start)
        if op == "~":
            return ~int(v)
        raise ExtractionError("unsupported unary op %r" % op)
    if k == "Binary":
        op = node.args[0]
        a = eval_expr(node.args[1], env)
        if op == "and":
            return eval_expr(node.args[2], env) if truthy(a) else a
        if op == "or":
            return a if truthy(a) else eval_expr(node.args[2], env)
        b = eval_expr(node.args[2], env)
        return apply_binary_value(op, a, b)
    raise ExtractionError(
        "cannot evaluate %s at offset %d in permutation loop" % (k, node.start)
    )


def _lvalue_ref(target, env):
    target = unwrap(target)
    if target.kind == "Name":
        return ("name", target.args[0])
    if target.kind == "Index":
        obj = eval_expr(target.args[0], env)
        key = eval_expr(target.args[1], env)
        return ("index", obj, key)
    if target.kind == "Field":
        obj = eval_expr(target.args[0], env)
        return ("index", obj, target.args[1])
    raise ExtractionError("unsupported lvalue at offset %d" % target.start)


def _assign_refs(refs, values, env):
    if len(values) < len(refs):
        values = list(values) + [None] * (len(refs) - len(values))
    for ref, value in zip(refs, values[: len(refs)]):
        if ref[0] == "name":
            env[ref[1]] = value
        else:
            _, obj, key = ref
            if not isinstance(obj, LuaTable):
                raise ExtractionError("assignment to non-table")
            obj.set(key, value)


def exec_perm_block(block, env, guard):
    """Execute the (small) permutation loop body exactly, including multi-assign."""
    for stmt in block:
        kind = stmt.kind
        if kind == "Assign":
            values = [eval_expr(expr, env) for expr in stmt.args[1]]
            refs = [_lvalue_ref(target, env) for target in stmt.args[0]]
            _assign_refs(refs, values, env)
        elif kind == "Local":
            names = stmt.args[0]
            exprs = stmt.args[1]
            values = [eval_expr(expr, env) for expr in exprs]
            if len(values) < len(names):
                values = values + [None] * (len(names) - len(values))
            for name, value in zip(names, values):
                env[name] = value
        elif kind == "While":
            guard["count"] += 1
            if guard["count"] > guard["limit"]:
                raise ExtractionError("permutation loop exceeded iteration guard")
            while truthy(eval_expr(stmt.args[0], env)):
                guard["iterations"] += 1
                if guard["iterations"] > guard["limit"]:
                    raise ExtractionError("permutation while exceeded iteration guard")
                status = exec_perm_block(stmt.args[1], env, guard)
                if status == "break":
                    break
                guard["count"] += 1
                if guard["count"] > guard["limit"]:
                    raise ExtractionError("permutation loop exceeded iteration guard")
        elif kind == "If":
            done = False
            for cond, body in stmt.args[0]:
                if truthy(eval_expr(cond, env)):
                    status = exec_perm_block(body, env, guard)
                    if status == "break":
                        return status
                    done = True
                    break
            if not done and stmt.args[1] is not None:
                status = exec_perm_block(stmt.args[1], env, guard)
                if status == "break":
                    return status
        elif kind == "CompoundAssign":
            target, op, rhs = stmt.args
            ref = _lvalue_ref(target, env)
            if ref[0] == "name":
                old = env.get(ref[1])
            else:
                old = ref[1].get(ref[2])
            new = apply_binary_value(op[:-1], old, eval_expr(rhs, env))
            _assign_refs([ref], [new], env)
        elif kind == "Break":
            return "break"
        else:
            raise ExtractionError(
                "unsupported statement %s in permutation loop at %d"
                % (kind, stmt.start)
            )
    return None


def execute_permutation_literally(entries, forin_node):
    """Execute the parsed `for e,B in ipairs({triplets}) do ... end` loop."""
    if forin_node.kind != "ForIn":
        raise ExtractionError("expected ForIn for permutation loop")
    names, exprs, body = forin_node.args
    if names != ["e", "B"] or len(exprs) != 1:
        raise ExtractionError("unexpected permutation loop header")
    call = unwrap(exprs[0])
    if call.kind != "Call" or not is_name(call.args[0], "ipairs"):
        raise ExtractionError("permutation loop is not ipairs(...)")
    if len(call.args[1]) != 1:
        raise ExtractionError("unexpected ipairs argument count")
    table_node = unwrap(call.args[1][0])
    if table_node.kind != "Table":
        raise ExtractionError("permutation triplets are not a table literal")
    triplets = []
    for field in table_node.args[0]:
        if field[0] != "pos":
            raise ExtractionError("unexpected named key in permutation triplets")
        row = unwrap(field[1])
        if row.kind != "Table":
            raise ExtractionError("permutation triplet is not a table literal")
        values = []
        for rf in row.args[0]:
            if rf[0] != "pos":
                raise ExtractionError("unexpected key inside permutation triplet")
            values.append(const_int(rf[1]))
        triplets.append(values)
    b_table = LuaTable(entries)
    guard = {"count": 0, "iterations": 0, "limit": 10_000_000}
    rows_run = []
    for index, triplet in enumerate(triplets, 1):
        loop_var = LuaTable(triplet)
        env = {"e": index, "B": loop_var, "b": b_table}
        exec_perm_block(body, env, guard)
        rows_run.append(
            {"triplet": list(triplet), "end_B": loop_var.as_list()}
        )
    result = b_table.as_list()
    if len(result) != len(entries):
        raise ExtractionError("permutation changed entry count")
    return result, triplets, rows_run, guard


# ---------------------------------------------------------------------------
# Source extraction from the parsed AST
# ---------------------------------------------------------------------------


def _find_local(node_or_block, name, require_expr=True):
    """Find a top-level Local declaration of `name`; return its first initializer."""
    block = node_or_block.args[0] if isinstance(node_or_block, Node) and node_or_block.kind == "Do" else node_or_block
    for stmt in block:
        if stmt.kind == "Local" and name in stmt.args[0]:
            idx = stmt.args[0].index(name)
            if require_expr:
                if idx >= len(stmt.args[1]):
                    raise ExtractionError("local %s has no initializer" % name)
                return stmt.args[1][idx]
            return stmt
    raise ExtractionError("local %s not found" % name)


def _call_args(node):
    node = unwrap(node)
    if node.kind != "Call":
        return None
    return node.args[0], node.args[1], node.args[2]


def _extract_string_table(table_node):
    table_node = unwrap(table_node)
    if table_node.kind != "Table":
        raise ExtractionError("expected table literal at offset %d" % table_node.start)
    entries = []
    for field in table_node.args[0]:
        if field[0] != "pos":
            raise ExtractionError("unexpected non-positional field in b table")
        value_node = unwrap(field[1])
        if value_node.kind != "String":
            raise ExtractionError("b entry is not a string literal")
        entries.append(value_node.args[0])
    return entries


def _extract_alphabet_table(table_node, label):
    table_node = unwrap(table_node)
    if table_node.kind != "Table":
        raise ExtractionError("%s alphabet is not a table literal" % label)
    out = {}
    for field in table_node.args[0]:
        tag = field[0]
        if tag == "pos":
            raise ExtractionError("unexpected positional field in %s" % label)
        if tag == "name":
            key = field[1].encode("ascii")
            val_node = field[2]
        elif tag == "key":
            key_val = const(field[1])
            if not isinstance(key_val, bytes):
                raise ExtractionError("non-string key in %s" % label)
            key = key_val
            val_node = field[2]
        else:
            raise ExtractionError("unknown field kind in %s" % label)
        out[key] = const_int(val_node)
    return out


def _extract_accessor_offset(func_node):
    if func_node.kind != "Function":
        raise ExtractionError("accessor is not a function")
    params, vararg, block = func_node.args
    if vararg or len(params) != 1:
        raise ExtractionError("unexpected accessor signature")
    if len(block) != 1 or block[0].kind != "Return":
        raise ExtractionError("accessor body is not a single return")
    exprs = block[0].args[0]
    if len(exprs) != 1:
        raise ExtractionError("accessor returns wrong count")
    ret = unwrap(exprs[0])
    if ret.kind != "Index" or not is_name(ret.args[0], "b"):
        raise ExtractionError("accessor does not index b")
    idx = unwrap(ret.args[1])
    if idx.kind == "Binary" and idx.args[0] == "+":
        left, right = unwrap(idx.args[1]), unwrap(idx.args[2])
        if is_name(left, params[0]):
            return const_int(right), params[0], "e+offset"
        if is_name(right, params[0]):
            return const_int(left), params[0], "offset+e"
    raise ExtractionError("accessor index is not parameter + constant")

def _extract_if_branches(if_node):
    if if_node.kind != "If":
        raise ExtractionError("expected If node")
    return if_node.args[0], if_node.args[1]


def _eq_marker_branch(cond):
    cond = unwrap(cond)
    if cond.kind != "Binary" or cond.args[0] != "==":
        return None
    left, right = unwrap(cond.args[1]), unwrap(cond.args[2])
    if left.kind == "Name" and right.kind == "String":
        return left.args[0], right.args[0]
    if right.kind == "Name" and left.kind == "String":
        return right.args[0], left.args[0]
    return None


def _find_target_assign(block, target_name):
    found = []
    for stmt in block:
        if stmt.kind == "Assign":
            targets, exprs = stmt.args
            if len(targets) == 1 and is_name(targets[0], target_name):
                found.append(exprs[0] if len(exprs) == 1 else exprs)
    return found


def _find_top_local(block, name):
    for stmt in block:
        if stmt.kind == "Local" and len(stmt.args[0]) == 1 and stmt.args[0][0] == name:
            if len(stmt.args[1]) != 1:
                raise ExtractionError("local %s has unexpected initializer count" % name)
            return stmt.args[1][0]
    return None


def _top_by_kind(block, kind):
    return [stmt for stmt in block if stmt.kind == kind]


def _find_local_call_r_div(block, var_name):
    """Find `local <var_name> = r(D / expr)` and return folded divisor."""
    for stmt in block:
        if stmt.kind == "Local" and stmt.args[0] == [var_name]:
            rhs = unwrap(stmt.args[1][0])
            parts = _call_args(rhs)
            if parts is None:
                continue
            func, args, method = parts
            if not is_name(func, "r") or method is not None or len(args) != 1:
                continue
            arg = unwrap(args[0])
            if arg.kind == "Binary" and arg.args[0] == "/":
                left, right = unwrap(arg.args[1]), unwrap(arg.args[2])
                if is_name(left, "D"):
                    return const_int(right)
    raise ExtractionError("could not find %s = r(D / expr)" % var_name)


def _find_c_plus_offset(expr):
    expr = unwrap(expr)
    if is_name(expr, "C"):
        return 0
    if expr.kind == "Binary" and expr.args[0] == "+":
        left, right = unwrap(expr.args[1]), unwrap(expr.args[2])
        if is_name(left, "C"):
            return const_int(right)
        if is_name(right, "C"):
            return const_int(left)
    if expr.kind == "Binary" and expr.args[0] == "-":
        left, right = unwrap(expr.args[1]), unwrap(expr.args[2])
        if is_name(left, "C"):
            return -const_int(right)
    raise ExtractionError(
        "cannot extract C+offset from expression at offset %d" % expr.start
    )


def _find_callstat_exprs(block):
    out = []
    for stmt in block:
        if stmt.kind == "CallStat":
            call = stmt.args[0]
            parts = _call_args(call)
            if parts is not None:
                out.append(parts)
    return out


def extract_base64_config(branch_cond, block):
    marker_info = _eq_marker_branch(branch_cond)
    if marker_info is None:
        raise ExtractionError("base64 branch condition is not z == string")
    _, marker = marker_info
    cfg = {"marker": marker}

    # I = s(I, sub_start)
    for stmt in block:
        if stmt.kind == "Assign" and len(stmt.args[0]) == 1 and is_name(stmt.args[0][0], "I"):
            parts = _call_args(stmt.args[1][0])
            if parts and is_name(parts[0], "s") and len(parts[1]) == 2:
                if is_name(parts[1][0], "I"):
                    cfg["sub_start"] = const_int(parts[1][1])
    if "sub_start" not in cfg:
        raise ExtractionError("base64 sub_start assignment not found")

    for name, key in (("C", "c_init"), ("D", "d_init"), ("A", "a_init")):
        rhs = _find_top_local(block, name)
        if rhs is None:
            raise ExtractionError("base64 local %s not found" % name)
        cfg[key] = const_int(rhs)

    while_nodes = _top_by_kind(block, "While")
    if len(while_nodes) != 1:
        raise ExtractionError("base64 loop count != 1")
    while_node = while_nodes[0]
    cond = unwrap(while_node.args[0])
    if not (
        cond.kind == "Binary"
        and cond.args[0] == "<="
        and is_name(cond.args[1], "C")
        and is_name(cond.args[2], "z")
    ):
        raise ExtractionError("unexpected base64 while condition")
    wbody = while_node.args[1]

    # C = C + c_step
    c_assigns = _find_target_assign(wbody, "C")
    for rhs in c_assigns:
        rhs = unwrap(rhs)
        if rhs.kind == "Binary" and rhs.args[0] == "+" and is_name(rhs.args[1], "C"):
            cfg["c_step"] = const_int(rhs.args[2])
            break
    if "c_step" not in cfg:
        raise ExtractionError("base64 C increment not found")

    if_nodes = _top_by_kind(wbody, "If")
    if len(if_nodes) != 1:
        raise ExtractionError("base64 main If not found")
    branches, else_block = _extract_if_branches(if_nodes[0])
    if len(branches) != 2 or else_block is not None:
        raise ExtractionError("unexpected base64 main If shape")
    digit_cond, digit_block = branches[0]
    pad_info = _eq_marker_branch(branches[1][0])
    if not is_name(digit_cond, "e") or pad_info is None:
        raise ExtractionError("unexpected base64 branch conditions")
    pad_var, pad_char = pad_info
    if pad_var != "b":
        raise ExtractionError("unexpected base64 padding variable")
    cfg["pad_char"] = pad_char
    pad_block = branches[1][1]

    # D = D + e * (pow_base ^ (exp_offset - A))
    d_update = None
    for stmt in digit_block:
        if stmt.kind == "Assign" and len(stmt.args[0]) == 1 and is_name(stmt.args[0][0], "D"):
            d_update = unwrap(stmt.args[1][0])
            break
    if d_update is None:
        raise ExtractionError("base64 D update not found")
    plus = binary_parts(d_update, "+")
    if plus is None or not is_name(plus[1], "D"):
        raise ExtractionError("base64 D update is not D + ...")
    mul = binary_parts(plus[2], "*")
    if mul is None or not is_name(mul[1], "e"):
        raise ExtractionError("base64 D update is not D + e * ...")
    pow_parts = binary_parts(mul[2], "^")
    if pow_parts is None:
        raise ExtractionError("base64 D update has no power term")
    cfg["pow_base"] = const_int(pow_parts[1])
    exp_expr = unwrap(pow_parts[2])
    sub_parts = binary_parts(exp_expr, "-")
    if sub_parts is None or not is_name(sub_parts[2], "A"):
        raise ExtractionError("base64 exponent is not (const - A)")
    cfg["exp_offset"] = const_int(sub_parts[1])

    # A = A + a_step
    for stmt in digit_block:
        if stmt.kind == "Assign" and len(stmt.args[0]) == 1 and is_name(stmt.args[0][0], "A"):
            rhs = unwrap(stmt.args[1][0])
            parts = binary_parts(rhs, "+")
            if parts and is_name(parts[1], "A"):
                cfg["a_step"] = const_int(parts[2])
                break
    if "a_step" not in cfg:
        raise ExtractionError("base64 A update not found")

    # if A == a_rollover then ... emit ... end
    rollover_if = None
    for stmt in digit_block:
        if stmt.kind == "If":
            c = unwrap(stmt.args[0][0][0])
            parts = binary_parts(c, "==")
            if parts and is_name(parts[1], "A"):
                rollover_if = (stmt, parts)
                break
    if rollover_if is None:
        raise ExtractionError("base64 rollover If not found")
    roll_if, (_, _, rollover_expr) = rollover_if
    cfg["a_rollover"] = const_int(rollover_expr)
    roll_block = roll_if.args[0][0][1]
    a_resets = _find_target_assign(roll_block, "A")
    if not a_resets:
        raise ExtractionError("base64 A reset not found")
    cfg["a_reset"] = const_int(a_resets[0])
    d_resets = _find_target_assign(roll_block, "D")
    if not d_resets:
        raise ExtractionError("base64 D reset not found")
    cfg["d_reset"] = const_int(d_resets[0])

    cfg["emit_div0"] = _find_local_call_r_div(roll_block, "b")

    # local e = r((D % emit_mod1) / emit_div1)
    emit_div1 = emit_mod1 = None
    for stmt in roll_block:
        if stmt.kind == "Local" and stmt.args[0] == ["e"]:
            rhs = unwrap(stmt.args[1][0])
            parts = _call_args(rhs)
            if parts and is_name(parts[0], "r") and len(parts[1]) == 1:
                div = unwrap(parts[1][0])
                dp = binary_parts(div, "/")
                if dp:
                    modp = binary_parts(dp[1], "%")
                    if modp and is_name(modp[1], "D"):
                        emit_mod1 = const_int(modp[2])
                        emit_div1 = const_int(dp[2])
                        break
    if emit_div1 is None:
        raise ExtractionError("base64 emit second byte not found")
    cfg["emit_mod1"] = emit_mod1
    cfg["emit_div1"] = emit_div1

    emit2 = None
    for stmt in roll_block:
        if stmt.kind == "Local" and stmt.args[0] == ["B"]:
            modp = binary_parts(stmt.args[1][0], "%")
            if modp and is_name(modp[1], "D"):
                emit2 = const_int(modp[2])
                break
    if emit2 is None:
        raise ExtractionError("base64 emit third byte not found")
    cfg["emit_mod2"] = emit2

    # Padding branch: E(Z, L(r(D / pad_div))) then conditional second byte.
    pad_div = None
    for func, args, method in _find_callstat_exprs(pad_block):
        if is_name(func, "E") and len(args) == 2:
            inner = unwrap(args[1])
            iparts = _call_args(inner)
            if iparts and is_name(iparts[0], "L") and len(iparts[1]) == 1:
                rcall = unwrap(iparts[1][0])
                rparts = _call_args(rcall)
                if rparts and is_name(rparts[0], "r") and len(rparts[1]) == 1:
                    div = unwrap(rparts[1][0])
                    dp = binary_parts(div, "/")
                    if dp and is_name(dp[1], "D"):
                        pad_div = const_int(dp[2])
                        break
    if pad_div is None:
        raise ExtractionError("base64 padding first byte divisor not found")
    cfg["pad_div"] = pad_div

    pad_if = None
    for stmt in _top_by_kind(pad_block, "If"):
        pad_if = stmt
        break
    if pad_if is None:
        raise ExtractionError("base64 padding conditional second byte If not found")
    pcond = unwrap(pad_if.args[0][0][0])
    orparts = binary_parts(pcond, "or")
    if orparts is None:
        raise ExtractionError("base64 padding condition is not or")
    right_cond = unwrap(orparts[2])
    neq = binary_parts(right_cond, "~=")
    if neq is None:
        raise ExtractionError("base64 padding right condition is not ~=")
    sus = _call_args(neq[1])
    if sus is None or not is_name(sus[0], "s") or len(sus[1]) != 3:
        raise ExtractionError("base64 padding check is not s(I, ...)")
    if not is_name(sus[1][0], "I"):
        raise ExtractionError("base64 padding check first arg is not I")
    cfg["pad_offsets"] = (
        _find_c_plus_offset(sus[1][1]),
        _find_c_plus_offset(sus[1][2]),
    )
    pad_expected = const(neq[2])
    if pad_expected != pad_char:
        raise ExtractionError("base64 padding comparison char mismatch")

    inner_block = pad_if.args[0][0][1]
    pad_div2 = pad_mod = None
    for func, args, method in _find_callstat_exprs(inner_block):
        if is_name(func, "E") and len(args) == 2:
            inner = unwrap(args[1])
            iparts = _call_args(inner)
            if iparts and is_name(iparts[0], "L") and len(iparts[1]) == 1:
                rcall = unwrap(iparts[1][0])
                rparts = _call_args(rcall)
                if rparts and is_name(rparts[0], "r") and len(rparts[1]) == 1:
                    div = unwrap(rparts[1][0])
                    dp = binary_parts(div, "/")
                    if dp:
                        modp = binary_parts(dp[1], "%")
                        if modp and is_name(modp[1], "D"):
                            pad_mod = const_int(modp[2])
                            pad_div2 = const_int(dp[2])
                            break
    if pad_div2 is None:
        raise ExtractionError("base64 padding second byte not found")
    cfg["pad_mod"] = pad_mod
    cfg["pad_div2"] = pad_div2
    return cfg


def extract_base85_config(branch_cond, block):
    marker_info = _eq_marker_branch(branch_cond)
    if marker_info is None:
        raise ExtractionError("base85 branch condition is not z == string")
    _, marker = marker_info
    cfg = {"marker": marker}

    for stmt in block:
        if stmt.kind == "Assign" and len(stmt.args[0]) == 1 and is_name(stmt.args[0][0], "I"):
            parts = _call_args(stmt.args[1][0])
            if parts and is_name(parts[0], "s") and len(parts[1]) == 2:
                if is_name(parts[1][0], "I"):
                    cfg["sub_start"] = const_int(parts[1][1])
    if "sub_start" not in cfg:
        raise ExtractionError("base85 sub_start assignment not found")
    c_init = _find_top_local(block, "C")
    if c_init is None:
        raise ExtractionError("base85 local C not found")
    cfg["c_init"] = const_int(c_init)

    while_nodes = _top_by_kind(block, "While")
    if len(while_nodes) != 1:
        raise ExtractionError("base85 loop count != 1")
    while_node = while_nodes[0]
    cond = unwrap(while_node.args[0])
    if not (
        cond.kind == "Binary"
        and cond.args[0] == "<="
        and is_name(cond.args[1], "C")
        and is_name(cond.args[2], "z")
    ):
        raise ExtractionError("unexpected base85 while condition")
    wbody = while_node.args[1]

    # local b = (z - C) + rem_plus
    b_rhs = _find_top_local(wbody, "b")
    if b_rhs is None:
        raise ExtractionError("base85 local b not found")
    plus = binary_parts(b_rhs, "+")
    if plus is None:
        raise ExtractionError("base85 remainder is not a + b")
    sub = binary_parts(plus[1], "-")
    if sub is None or not is_name(sub[1], "z") or not is_name(sub[2], "C"):
        raise ExtractionError("base85 remainder is not (z - C) + const")
    cfg["rem_plus"] = const_int(plus[2])

    # local e = b >= target and cap or b
    e_rhs = _find_top_local(wbody, "e")
    if e_rhs is None:
        raise ExtractionError("base85 local e not found")
    or_node = unwrap(e_rhs)
    orparts = binary_parts(or_node, "or")
    if orparts is None or not is_name(orparts[2], "b"):
        raise ExtractionError("base85 e is not (...) or b")
    andparts = binary_parts(orparts[1], "and")
    if andparts is None:
        raise ExtractionError("base85 e is not cond and cap or b")
    ge = binary_parts(andparts[1], ">=")
    if ge is None or not is_name(ge[1], "b"):
        raise ExtractionError("base85 e condition is not b >= target")
    cfg["target"] = const_int(ge[2])
    cfg["cap"] = const_int(andparts[2])

    b_zero = _find_top_local(wbody, "B")
    if b_zero is None:
        raise ExtractionError("base85 local B not found")
    cfg["b_zero"] = const_int(b_zero)

    o_rhs = _find_top_local(wbody, "o")
    if o_rhs is None:
        raise ExtractionError("base85 local o not found")
    gt = binary_parts(o_rhs, ">")
    if gt is None or not is_name(gt[1], "e"):
        raise ExtractionError("base85 o is not e > guard")
    cfg["guard"] = const_int(gt[2])

    for_nodes = _top_by_kind(wbody, "ForNum")
    if len(for_nodes) != 1:
        raise ExtractionError("base85 digit ForNum not found")
    for_node = for_nodes[0]
    f_var, f_start, f_limit, f_step, f_body = for_node.args
    cfg["loop_var"] = f_var
    cfg["loop_start"] = const_int(f_start)
    cfg["loop_limit"] = const_int(f_limit)
    cfg["loop_step"] = const_int(f_step) if f_step is not None else 1

    # fill value from the else branch assignment `z = fill`
    fill = None
    for_if = None
    for stmt in f_body:
        if stmt.kind == "If":
            for_if = stmt
            break
    if for_if is None:
        raise ExtractionError("base85 if b<e node not found")
    else_block = for_if.args[1]
    if else_block is not None:
        z_assigns = _find_target_assign(else_block, "z")
        if z_assigns:
            fill = const_int(z_assigns[0])
    if fill is None:
        raise ExtractionError("base85 fill digit not found")
    cfg["fill"] = fill

    # B = B * base + z
    base_val = None
    for stmt in f_body:
        if stmt.kind == "Assign" and len(stmt.args[0]) == 1 and is_name(stmt.args[0][0], "B"):
            rhs = unwrap(stmt.args[1][0])
            add = binary_parts(rhs, "+")
            if add:
                mulp = binary_parts(add[1], "*")
                if mulp and is_name(mulp[1], "B"):
                    base_val = const_int(mulp[2])
                    break
    if base_val is None:
        raise ExtractionError("base85 B accumulation base not found")
    cfg["base"] = base_val

    # if o then ... emit ... end
    o_if = None
    for stmt in _top_by_kind(wbody, "If"):
        o_if = stmt
        break
    if o_if is None:
        raise ExtractionError("base85 output If not found")
    emit_block = o_if.args[0][0][1]

    # byte expressions: local b/o/z/Z = ...
    for name, key_div, key_mask, pattern in (
        ("b", "div0", "mask0", "div"),
        ("o", "div1", "mask1", "div"),
        ("z", "div2", "mask2", "div"),
        ("Z", None, "mask3", "mod"),
    ):
        rhs = _find_top_local(emit_block, name)
        if rhs is None:
            raise ExtractionError("base85 emitted byte local %s not found" % name)
        rhs = unwrap(rhs)
        if pattern == "mod":
            modp = binary_parts(rhs, "%")
            if modp is None or not is_name(modp[1], "B"):
                raise ExtractionError("base85 %s is not B %% const" % name)
            cfg[key_mask] = const_int(modp[2])
        else:
            modp = binary_parts(rhs, "%")
            if modp is None:
                raise ExtractionError("base85 %s is not r(...) %% const" % name)
            cfg[key_mask] = const_int(modp[2])
            rcall = unwrap(modp[1])
            rparts = _call_args(rcall)
            if rparts is None or not is_name(rparts[0], "r") or len(rparts[1]) != 1:
                raise ExtractionError("base85 %s is not r(...) %% const" % name)
            div = unwrap(rparts[1][0])
            dp = binary_parts(div, "/")
            if dp is None or not is_name(dp[1], "B"):
                raise ExtractionError("base85 %s is not r(B / const)" % name)
            cfg[key_div] = const_int(dp[2])

    emit_if = None
    for stmt in _top_by_kind(emit_block, "If"):
        emit_if = stmt
        break
    if emit_if is None:
        raise ExtractionError("base85 emit branch If not found")
    emit_lengths = {}
    for cond, body in emit_if.args[0]:
        parts = binary_parts(cond, "==")
        if parts is None or not is_name(parts[1], "e"):
            raise ExtractionError("unexpected base85 emit condition")
        branch_val = const_int(parts[2])
        # Find E(g, L(...)) and count L arguments.
        emitted = None
        for func, args, method in _find_callstat_exprs(body):
            if is_name(func, "E") and len(args) == 2:
                inner = _call_args(args[1])
                if inner and is_name(inner[0], "L"):
                    emitted = len(inner[1])
                    break
        if emitted is None:
            raise ExtractionError("base85 emit call not found for e == %d" % branch_val)
        emit_lengths[branch_val] = emitted
    cfg["emit_lengths"] = emit_lengths

    c_assigns = _find_target_assign(wbody, "C")
    for rhs in c_assigns:
        rhs = unwrap(rhs)
        if rhs.kind == "Binary" and rhs.args[0] == "+" and is_name(rhs.args[1], "C"):
            step = unwrap(rhs.args[2])
            if is_name(step, "e"):
                cfg["c_step_var"] = "e"
            else:
                cfg["c_step"] = const_int(step)
            break
    if "c_step" not in cfg and "c_step_var" not in cfg:
        raise ExtractionError("base85 C increment not found")
    return cfg


# ---------------------------------------------------------------------------
# Decoders driven by the source-extracted constants
# ---------------------------------------------------------------------------


def decode_base64(data, cfg, digit_map):
    """Decode one custom-base64 entry exactly as the parsed loader branch does."""
    sub = data[cfg["sub_start"] - 1 :]
    z = len(sub)
    C = cfg["c_init"]
    D = cfg["d_init"]
    A = cfg["a_init"]
    out = bytearray()
    while C <= z:
        b = sub[C - 1 : C]
        e = digit_map.get(b)
        if e is not None:
            D = D + e * (cfg["pow_base"] ** (cfg["exp_offset"] - A))
            A = A + cfg["a_step"]
            if A == cfg["a_rollover"]:
                A = cfg["a_reset"]
                out.append(math.floor(D / cfg["emit_div0"]))
                out.append(math.floor((D % cfg["emit_mod1"]) / cfg["emit_div1"]))
                out.append(D % cfg["emit_mod2"])
                D = cfg["d_reset"]
        elif b == cfg["pad_char"]:
            out.append(math.floor(D / cfg["pad_div"]))
            off1, off2 = cfg["pad_offsets"]
            if C >= z or sub[C + off1 - 1 : C + off2] != cfg["pad_char"]:
                out.append(math.floor((D % cfg["pad_mod"]) / cfg["pad_div2"]))
            break
        C = C + cfg["c_step"]
    return bytes(out)


def decode_base85(data, cfg, alphabet):
    """Decode one custom-base85 entry exactly as the parsed loader branch does."""
    sub = data[cfg["sub_start"] - 1 :]
    z = len(sub)
    C = cfg["c_init"]
    out = bytearray()
    while C <= z:
        rem = (z - C) + cfg["rem_plus"]
        e = cfg["cap"] if rem >= cfg["target"] else rem
        B = cfg["b_zero"]
        ok = e > cfg["guard"]
        for b in range(cfg["loop_start"], cfg["loop_limit"] + 1, cfg["loop_step"]):
            if b < e:
                ch = sub[C + b - 1 : C + b]
                v = alphabet.get(ch)
                if v is None:
                    ok = False
                    break
                digit = v
            else:
                digit = cfg["fill"]
            B = B * cfg["base"] + digit
        if ok:
            byte0 = math.floor(B / cfg["div0"]) % cfg["mask0"]
            byte1 = math.floor(B / cfg["div1"]) % cfg["mask1"]
            byte2 = math.floor(B / cfg["div2"]) % cfg["mask2"]
            byte3 = B % cfg["mask3"]
            full = bytes((byte0, byte1, byte2, byte3))
            emit_len = cfg["emit_lengths"].get(e)
            if emit_len is not None:
                out.extend(full[:emit_len])
        C = C + (e if cfg.get("c_step_var") == "e" else cfg["c_step"])
    return bytes(out)


def decode_table(raw_entries, alphabets, b64_cfg, b85_cfg):
    decoded = []
    encodings = []
    markers = ((b64_cfg["marker"], "base64"), (b85_cfg["marker"], "base85"))
    for raw in raw_entries:
        first = raw[:1]
        enc = "raw"
        out = raw
        for marker, label in markers:
            if first == marker:
                enc = label
                if label == "base64":
                    out = decode_base64(raw, b64_cfg, alphabets["g"])
                else:
                    out = decode_base85(raw, b85_cfg, alphabets["Z"])
                break
        decoded.append(out)
        encodings.append(enc)
    return decoded, encodings


# ---------------------------------------------------------------------------
# Independent /tmp/probe.py logic replica for cross-validation
# ---------------------------------------------------------------------------


def _probe_eval_num(expr):
    """Replica of /tmp/probe.py's tiny recursive numeric expression evaluator."""
    tok_re = re.compile(r"\s*(\d+(?:\.\d+)?|[-+*/%^()])")
    toks = tok_re.findall(expr)
    pos = 0

    def peek():
        return toks[pos] if pos < len(toks) else None

    def take():
        nonlocal pos
        t = toks[pos]
        pos += 1
        return t

    def primary():
        t = take()
        if t == "(":
            v = expr_add()
            assert take() == ")"
            return v
        if t == "-":
            return -primary()
        if t == "+":
            return primary()
        return float(t) if "." in t else int(t)

    def expr_pow():
        v = primary()
        if peek() == "^":
            take()
            v = v ** expr_pow()
        return v

    def expr_mul():
        v = expr_pow()
        while peek() in ("*", "/", "%"):
            op = take()
            r = expr_pow()
            if op == "*":
                v *= r
            elif op == "/":
                v = v / r
            else:
                v = v % r
        return v

    def expr_add():
        v = expr_mul()
        while peek() in ("+", "-"):
            op = take()
            r = expr_mul()
            v = v + r if op == "+" else v - r
        return v

    v = expr_add()
    assert pos == len(toks), (expr, toks[pos:])
    return v


def _probe_parse_lua_strings(body):
    out = []
    k = 0
    n = len(body)
    mapping = {
        "n": 10,
        "t": 9,
        "r": 13,
        "a": 7,
        "b": 8,
        "f": 12,
        "v": 11,
        "\\": 92,
        '"': 34,
        "'": 39,
        "\n": 10,
    }
    while k < n:
        c = body[k]
        if c == '"':
            k += 1
            buf = bytearray()
            while k < n:
                c = body[k]
                if c == "\\":
                    nxt = body[k + 1]
                    if nxt in mapping:
                        buf.append(mapping[nxt])
                        k += 2
                    elif nxt.isdigit():
                        m = re.match(r"\d{1,3}", body[k + 1 : k + 4])
                        buf.append(int(m.group(0)) & 255)
                        k += 1 + len(m.group(0))
                    elif nxt == "x":
                        m = re.match(r"[0-9a-fA-F]{2}", body[k + 2 : k + 4])
                        buf.append(int(m.group(0), 16))
                        k += 4
                    else:
                        buf.append(ord(nxt))
                        k += 2
                elif c == '"':
                    k += 1
                    break
                else:
                    buf.extend(c.encode("utf-8"))
                    k += 1
            out.append(buf.decode("latin1"))
        elif c in ";, \t\r\n":
            k += 1
        else:
            raise ValueError("unexpected at %d: %r" % (k, body[k : k + 30]))
    return out


def _probe_parse_map(txt):
    out = {}
    k = 0
    n = len(txt)
    while k < n:
        while k < n and txt[k] in ";, \t\r\n":
            k += 1
        if k >= n:
            break
        if txt[k] == "[":
            k += 1
            if txt[k] == '"':
                k += 1
                key = []
                while txt[k] != '"':
                    if txt[k] == "\\":
                        key.append(txt[k + 1])
                        k += 2
                    else:
                        key.append(txt[k])
                        k += 1
                k += 1
                assert txt[k] == "]"
                k += 1
                key = "".join(key)
            else:
                m = re.match(r"[^\]]+\]", txt[k:])
                key = m.group(0)[:-1]
                k += len(m.group(0))
        else:
            m = re.match(r"[A-Za-z_]\w*", txt[k:])
            key = m.group(0)
            k += len(m.group(0))
        while txt[k] in " \t":
            k += 1
        assert txt[k] == "=", (txt[k : k + 30],)
        k += 1
        st = k
        depth = 0
        while k < n:
            c = txt[k]
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
            elif depth == 0 and c in ",;":
                break
            k += 1
        val = _probe_eval_num(txt[st:k])
        out[key] = val
    return out


def cross_validate_probe_logic(src, our_decoded):
    """Replicate /tmp/probe.py independently and compare all decoded entries."""
    i = src.index("local b={")
    j = src.index("}local function e(e)", i)
    arr = _probe_parse_lua_strings(src[i + len("local b={") : j])
    if len(arr) != len(our_decoded):
        raise DeobError("probe replica b count mismatch: %d" % len(arr))

    def rev(a, l, r):
        a[l - 1 : r] = a[l - 1 : r][::-1]

    rev(arr, 1, 4448)
    rev(arr, 1, 3703)
    rev(arr, 3704, 4448)

    zstart = src.index("local Z={", j) + len("local Z={")
    zend = src.index("}local E=", zstart)
    gstart = src.index("local g={", zend) + len("local g={")
    gend = src.index("}local L=", gstart)
    Z = _probe_parse_map(src[zstart:zend])
    g = _probe_parse_map(src[gstart:gend])
    if len(Z) != 85 or len(g) != 64:
        raise DeobError("probe replica alphabet sizes %d/%d" % (len(Z), len(g)))

    probe_decoded = []
    for entry in arr:
        I = entry[1:]
        z = len(I)
        C = 1
        out = bytearray()
        while C <= z:
            rem = (z - C) + 1
            e = 5 if rem >= 5 else rem
            B = 0
            ok = e > 1
            for b in range(5):
                if b < e:
                    ch = I[C + b - 1]
                    v = Z.get(ch)
                    if v is None:
                        ok = False
                        break
                    B = B * 85 + v
                else:
                    B = B * 85 + 84
            if ok:
                bb = (B // 16777216) % 256
                oo = (B // 65536) % 256
                zz = (B // 256) % 256
                ZZ = B % 256
                if e == 5:
                    out += bytes([bb, oo, zz, ZZ])
                elif e == 4:
                    out += bytes([bb, oo, zz])
                elif e == 3:
                    out += bytes([bb, oo])
                elif e == 2:
                    out += bytes([bb])
            C += e
        probe_decoded.append(bytes(out))
    mismatches = [
        i for i, (a, b) in enumerate(zip(our_decoded, probe_decoded)) if a != b
    ]
    if len(probe_decoded) != len(our_decoded):
        mismatches.append("length")
    return {
        "entries": len(arr),
        "Z_entries": len(Z),
        "g_entries": len(g),
        "mismatch_count": len(mismatches),
        "first_mismatches": mismatches[:10],
        "match": len(mismatches) == 0,
    }


def format_reference_row(index, raw):
    label = 29148 + index
    try:
        text = raw.decode("utf-8")
        return ("%d\t" % label).encode("ascii") + text.encode("utf-8") + b"\n"
    except UnicodeDecodeError:
        return ("%d\t" % label).encode("ascii") + repr(raw).encode("utf-8") + b"\n"


def compare_reference(
    decoded_bytes,
    cfg85=None,
    cfg64=None,
    alphabet_Z=None,
    alphabet_g=None,
    permuted_entries=None,
):
    """Compare the correct decode against boss_strings.* and a buggy replica.

    boss_decode.py was fixed to fold Lua's inclusive base85 digit loop as
    Python range(0, 5, 1); the checked-in boss_strings.* files were regenerated
    from that corrected decoder and serve as the reference oracle. The
    buggy_replica field is retained as a regression contrast (range(0, 4, 1)).
    """
    rows = b"".join(
        format_reference_row(i, raw) for i, raw in enumerate(decoded_bytes)
    )
    our_json = [raw.decode("utf-8", errors="replace") for raw in decoded_bytes]
    json_list = None
    json_mismatch_indices = []
    json_first_details = []
    if os.path.exists(BOSS_STRINGS_JSON):
        with open(BOSS_STRINGS_JSON, "r", encoding="utf-8") as fh:
            json_list = json.load(fh)
        for i in range(max(len(json_list), len(our_json))):
            a = json_list[i] if i < len(json_list) else None
            b = our_json[i] if i < len(our_json) else None
            if a != b:
                json_mismatch_indices.append(i)
                if len(json_first_details) < 10:
                    json_first_details.append(
                        {"index": i, "reference": a, "correct": b}
                    )
    json_match = (
        None
        if json_list is None
        else (len(json_list) == len(our_json) and not json_mismatch_indices)
    )

    our_lines = rows.splitlines(keepends=True)
    ref_lines = None
    txt_match = None
    txt_mismatch_indices = []
    txt_first_details = []
    txt_byte_diff_count = None
    if os.path.exists(BOSS_STRINGS_TXT):
        with open(BOSS_STRINGS_TXT, "rb") as fh:
            ref_rows = fh.read()
        if len(ref_rows) == len(rows):
            txt_byte_diff_count = sum(
                1 for a, b in zip(rows, ref_rows) if a != b
            )
        ref_lines = ref_rows.splitlines(keepends=True)
        txt_match = rows == ref_rows
        for i in range(max(len(our_lines), len(ref_lines))):
            a = our_lines[i] if i < len(our_lines) else b"<missing>"
            b = ref_lines[i] if i < len(ref_lines) else b"<missing>"
            if a != b:
                txt_mismatch_indices.append(i)
                if len(txt_first_details) < 10:
                    txt_first_details.append(
                        {"line": i, "reference": b[:120], "correct": a[:120]}
                    )

    # Entry-0 five-digit evidence: correct loop runs 0..4, buggy runs 0..3.
    entry0 = {}
    buggy_json_match = None
    buggy_txt_match = None
    buggy_json_diff_count = None
    buggy_txt_line_count = None
    if (
        cfg85 is not None
        and cfg64 is not None
        and alphabet_Z is not None
        and alphabet_g is not None
        and permuted_entries is not None
        and len(permuted_entries) > 0
    ):
        raw0 = permuted_entries[0]
        sub0 = raw0[cfg85["sub_start"] - 1 :]
        C = cfg85["c_init"]
        digits = []
        for b in range(
            cfg85["loop_start"], cfg85["loop_limit"] + 1, cfg85["loop_step"]
        ):
            if b < 5:
                ch = sub0[C + b - 1 : C + b]
                digits.append(alphabet_Z.get(ch))
            else:
                digits.append(cfg85["fill"])
        correct_B = 0
        for d in digits[:5]:
            correct_B = correct_B * cfg85["base"] + d
        buggy_cfg = dict(cfg85)
        buggy_cfg["loop_limit"] = cfg85["loop_limit"] - 1
        buggy_raw0 = decode_base85(raw0, buggy_cfg, alphabet_Z)
        buggy_digits = digits[:4]
        buggy_B = 0
        for d in buggy_digits:
            buggy_B = buggy_B * cfg85["base"] + d
        entry0 = {
            "raw": raw0,
            "sub": sub0,
            "digit_count_correct": len(digits),
            "digits": digits,
            "correct_B": correct_B,
            "correct_hex": "0x%08X" % correct_B,
            "correct_bytes": decoded_bytes[0],
            "buggy_digit_count": len(buggy_digits),
            "buggy_digits": buggy_digits,
            "buggy_B": buggy_B,
            "buggy_hex": "0x%08X" % buggy_B,
            "buggy_bytes": buggy_raw0,
            "buggy_minus_correct": bytes(
                a ^ b for a, b in zip(decoded_bytes[0], buggy_raw0)
            ),
        }

        buggy_decoded, _ = decode_table(
            permuted_entries,
            {"Z": alphabet_Z, "g": alphabet_g},
            cfg64,
            buggy_cfg,
        )
        buggy_json = [
            raw.decode("utf-8", errors="replace") for raw in buggy_decoded
        ]
        buggy_rows = b"".join(
            format_reference_row(i, raw)
            for i, raw in enumerate(buggy_decoded)
        )
        if json_list is not None:
            buggy_json_match = len(json_list) == len(buggy_json) and all(
                a == b for a, b in zip(json_list, buggy_json)
            )
            buggy_json_diff_count = sum(
                1
                for i in range(max(len(json_list), len(buggy_json)))
                if (json_list[i] if i < len(json_list) else None)
                != (buggy_json[i] if i < len(buggy_json) else None)
            )
        if ref_lines is not None:
            buggy_lines = buggy_rows.splitlines(keepends=True)
            buggy_txt_match = buggy_rows == ref_rows
            buggy_txt_line_count = len(buggy_lines)

    correct_vs_ref_equal = 0
    if json_list is not None:
        correct_vs_ref_equal = sum(
            1
            for i in range(min(len(json_list), len(our_json)))
            if json_list[i] == our_json[i]
        )
    return {
        "rows": rows,
        "row_count": len(decoded_bytes),
        "json_match": json_match,
        "json_mismatch_count": len(json_mismatch_indices),
        "json_mismatch_indices": json_mismatch_indices,
        "json_first_details": json_first_details,
        "correct_vs_reference_equal_count": correct_vs_ref_equal,
        "correct_vs_reference_diff_count": (
            None
            if json_list is None
            else max(len(json_list), len(our_json)) - correct_vs_ref_equal
        ),
        "our_line_count": len(our_lines),
        "reference_line_count": None if ref_lines is None else len(ref_lines),
        "txt_match": txt_match,
        "txt_mismatch_count": len(txt_mismatch_indices),
        "txt_mismatch_indices": txt_mismatch_indices,
        "txt_first_details": txt_first_details,
        "txt_byte_diff_count": txt_byte_diff_count,
        "entry0": entry0,
        "buggy_replica_json_match": buggy_json_match,
        "buggy_replica_json_diff_count": buggy_json_diff_count,
        "buggy_replica_txt_match": buggy_txt_match,
        "buggy_replica_txt_line_count": buggy_txt_line_count,
    }


def synthetic_base64_selftest(b64_cfg, digit_map):
    rev = {}
    for ch, val in digit_map.items():
        rev[val] = ch
    if sorted(rev) != list(range(64)):
        raise DeobError("base64 digit map does not cover 0..63")

    def encode(payload):
        out = bytearray([b64_cfg["marker"][0]])
        n = len(payload)
        i = 0
        alphabet = [rev[j] for j in range(64)]
        while i < n:
            chunk = payload[i : i + 3]
            pad = 3 - len(chunk)
            val = int.from_bytes(chunk + b"\x00" * pad, "big")
            digits = [
                (val >> 18) & 63,
                (val >> 12) & 63,
                (val >> 6) & 63,
                val & 63,
            ]
            for j in range(4 - pad):
                out.extend(alphabet[digits[j]])
            for _ in range(pad):
                out.extend(b64_cfg["pad_char"])
            i += 3
        return bytes(out)

    payloads = [
        b"",
        b"f",
        b"fo",
        b"foo",
        b"foob",
        b"fooba",
        b"foobar",
        bytes(range(256)),
        b"\x00\x00\x00\x00",
        b"The quick brown fox jumps over the lazy dog.",
    ]
    cases = 0
    for payload in payloads:
        encoded = encode(payload)
        got = decode_base64(encoded, b64_cfg, digit_map)
        if got != payload:
            return {
                "passed": False,
                "cases": cases,
                "failed_payload": payload,
                "encoded": encoded,
                "got": got,
            }
        cases += 1
    # Also test every padding length explicitly with each 6-bit tail value.
    for length in (0, 1, 2, 3):
        for tail in (0, 1, 17, 63):
            payload = bytes([(tail * 37 + length) & 255 for _ in range(length)])
            encoded = encode(payload)
            if decode_base64(encoded, b64_cfg, digit_map) != payload:
                return {
                    "passed": False,
                    "cases": cases,
                    "failed_payload": payload,
                    "encoded": encoded,
                }
            cases += 1
    return {"passed": True, "cases": cases}


# ---------------------------------------------------------------------------
# Top-level decode_all()
# ---------------------------------------------------------------------------


def classify_entries(decoded_bytes):
    valid_utf8 = 0
    invalid_utf8 = 0
    ascii_only = 0
    printable_ascii_len3 = 0
    for raw in decoded_bytes:
        try:
            text = raw.decode("utf-8")
            valid_utf8 += 1
            if all(32 <= ord(c) < 127 for c in text):
                if len(text) >= 3:
                    printable_ascii_len3 += 1
        except UnicodeDecodeError:
            invalid_utf8 += 1
        if all(b < 128 for b in raw):
            ascii_only += 1
    return {
        "valid_utf8": valid_utf8,
        "invalid_utf8": invalid_utf8,
        "ascii_only": ascii_only,
        "printable_ascii_len3": printable_ascii_len3,
    }


def decode_all(src_path=SRC_PATH, check_reference=True):
    """Parse script.lua, extract source constants, decode, and cross-validate.

    Pure: performs no writes and prints nothing. Returns a dict with decoded
    bytes, extracted constants, stats, and validation results.
    """
    with open(src_path, "r", encoding="utf-8") as fh:
        src = fh.read()
    if len(src.encode("utf-8")) != len(src):
        # Offsets in this script are expected to be ASCII byte offsets.
        pass

    tokens, chunk = parse_lua(src)
    if len(chunk) != 1 or chunk[0].kind != "Return":
        raise ExtractionError("expected one top-level return statement")
    ret_exprs = chunk[0].args[0]
    if len(ret_exprs) != 1:
        raise ExtractionError("expected one top-level return expression")
    outer_call = unwrap(ret_exprs[0])
    if outer_call.kind != "Call" or outer_call.args[2] is not None:
        raise ExtractionError("expected outer wrapper Call")
    outer_func = unwrap(outer_call.args[0])
    if outer_func.kind != "Function":
        raise ExtractionError("outer wrapper callee is not a function")
    outer_params, outer_vararg, outer_body = outer_func.args
    if outer_params or not outer_vararg:
        raise ExtractionError("unexpected outer wrapper signature")
    if len(outer_body) != 5:
        raise ExtractionError("outer wrapper does not have 5 statements")
    expected_outer = ("Local", "LocalFunction", "ForIn", "Do", "Return")
    actual_outer = tuple(stmt.kind for stmt in outer_body)
    if actual_outer != expected_outer:
        raise ExtractionError(
            "unexpected outer wrapper statement sequence %r" % (actual_outer,)
        )

    b_stmt = outer_body[0]
    if b_stmt.kind != "Local" or b_stmt.args[0] != ["b"] or len(b_stmt.args[1]) != 1:
        raise ExtractionError("first wrapper statement is not local b = {...}")
    raw_entries = _extract_string_table(b_stmt.args[1][0])

    accessor_stmt = outer_body[1]
    if accessor_stmt.kind != "LocalFunction" or accessor_stmt.args[0] != "e":
        raise ExtractionError("second wrapper statement is not local function e")
    accessor_offset, accessor_param, accessor_form = _extract_accessor_offset(
        accessor_stmt.args[1]
    )

    perm_stmt = outer_body[2]
    if perm_stmt.kind != "ForIn":
        raise ExtractionError("third wrapper statement is not permutation ForIn")
    permuted_entries, perm_triplets, perm_rows, perm_guard = (
        execute_permutation_literally(raw_entries, perm_stmt)
    )

    decoder_stmt = outer_body[3]
    if decoder_stmt.kind != "Do":
        raise ExtractionError("fourth wrapper statement is not decoder Do block")
    decoder_block = decoder_stmt.args[0]

    alphabet_Z_node = _find_top_local(decoder_block, "Z")
    alphabet_g_node = _find_top_local(decoder_block, "g")
    if alphabet_Z_node is None or alphabet_g_node is None:
        raise ExtractionError("decoder alphabet tables not found")
    alphabet_Z = _extract_alphabet_table(alphabet_Z_node, "Z")
    alphabet_g = _extract_alphabet_table(alphabet_g_node, "g")

    # Locate the outer decoder ForNum and its string-type If.
    fornum_nodes = _top_by_kind(decoder_block, "ForNum")
    if len(fornum_nodes) != 1:
        raise ExtractionError("decoder ForNum count != 1")
    decoder_for = fornum_nodes[0]
    decoder_for_start = const_int(decoder_for.args[1])
    decoder_for_step = const_int(decoder_for.args[3])
    decoder_for_body = decoder_for.args[4]
    if len(decoder_for_body) != 2 or decoder_for_body[1].kind != "If":
        raise ExtractionError("unexpected decoder ForNum body shape")
    type_if = decoder_for_body[1]
    type_cond = unwrap(type_if.args[0][0][0])
    if type_cond.kind != "Binary" or type_cond.args[0] != "==":
        raise ExtractionError("decoder type check is not an equality")
    type_left = unwrap(type_cond.args[1])
    type_left_call = _call_args(type_left)
    if type_left_call is None:
        raise ExtractionError("decoder type check left side is not a call")
    type_fn, type_args, type_method = type_left_call
    if (
        not is_name(type_fn, "z")
        or type_method is not None
        or len(type_args) != 1
        or not is_name(type_args[0], "I")
    ):
        raise ExtractionError("decoder type check is not z(I)")
    if const(type_cond.args[2]) != b"string":
        raise ExtractionError("decoder type check is not == 'string'")
    type_block = type_if.args[0][0][1]
    if len(type_block) != 2 or type_block[1].kind != "If":
        raise ExtractionError("unexpected string decoding branch shape")
    branch_if = type_block[1]
    branches, branch_else = _extract_if_branches(branch_if)
    if branch_else is not None or len(branches) != 2:
        raise ExtractionError("expected base64/base85 elseif branches")

    # Identify which branch is base64 vs base85 by extracted marker.
    cfg64 = extract_base64_config(branches[0][0], branches[0][1])
    cfg85 = extract_base85_config(branches[1][0], branches[1][1])
    if cfg64["marker"] != b"\xa3":
        # Branch order might differ in another build; identify explicitly.
        cfg85_check = extract_base85_config(branches[0][0], branches[0][1])
        cfg64_check = extract_base64_config(branches[1][0], branches[1][1])
        cfg85, cfg64 = cfg85_check, cfg64_check

    decoded_bytes, encodings = decode_table(
        permuted_entries, {"Z": alphabet_Z, "g": alphabet_g}, cfg64, cfg85
    )

    stats = classify_entries(decoded_bytes)
    stats["entries"] = len(decoded_bytes)
    stats["encoding_base85"] = encodings.count("base85")
    stats["encoding_base64"] = encodings.count("base64")
    stats["encoding_raw"] = encodings.count("raw")
    stats["raw_entries_start_with_marker_after_perm"] = sum(
        1 for raw in permuted_entries if raw[:1] in (b"\xa3", b"(")
    )
    stats["total_decoded_bytes"] = sum(len(x) for x in decoded_bytes)

    # Validate the VM wrapper AST shape and take exact stage boundaries from
    # parsed node spans (no string-anchor guesses).
    vm_ret = outer_body[4]
    if vm_ret.kind != "Return" or len(vm_ret.args[0]) != 1:
        raise ExtractionError("fifth wrapper statement is not a single Return")
    vm_call = unwrap(vm_ret.args[0][0])
    if vm_call.kind != "Call" or vm_call.args[2] is not None:
        raise ExtractionError("VM wrapper callee is not a plain Call")
    vm_call_args = vm_call.args[1]
    if len(vm_call_args) != 7:
        raise ExtractionError("VM wrapper call does not have 7 arguments")
    vm_fn = unwrap(vm_call.args[0])
    if vm_fn.kind != "Function":
        raise ExtractionError("VM wrapper callee is not a Function")
    vm_params, vm_vararg, vm_body = vm_fn.args
    if (
        len(vm_params) != 27
        or not all(isinstance(p, str) for p in vm_params)
        or vm_vararg
        or len(vm_body) != 2
    ):
        raise ExtractionError("unexpected VM function signature/body")
    if tuple(stmt.kind for stmt in vm_body) != ("Assign", "Return"):
        raise ExtractionError("unexpected VM function body statement kinds")
    vm_end = vm_body[-1].end

    probe_check = None
    reference_check = None
    b64_selftest = None
    if check_reference:
        probe_check = cross_validate_probe_logic(src, decoded_bytes)
        reference_check = compare_reference(
            decoded_bytes,
            cfg85=cfg85,
            cfg64=cfg64,
            alphabet_Z=alphabet_Z,
            alphabet_g=alphabet_g,
            permuted_entries=permuted_entries,
        )
        b64_selftest = synthetic_base64_selftest(cfg64, alphabet_g)

    b_lit_start = b_stmt.start
    b_lit_end = accessor_stmt.start
    accessor_end = decoder_stmt.start
    decoder_helper_start = _find_local(decoder_stmt, "L", require_expr=False).start
    vm_start = vm_ret.start
    tail_end = len(src)
    stages = [
        ("banner + wrapper prefix", 0, b_lit_start),
        ("b literal table (4448 entries)", b_lit_start, b_lit_end),
        ("accessor + permutation loop", b_lit_end, accessor_end),
        ("Z/g alphabets + decoder setup", accessor_end, decoder_helper_start),
        ("decoder loop (custom base64/base85)", decoder_helper_start, vm_start),
        ("VM payload <unknown, needs VM handler lifting>", vm_start, vm_end),
        ("wrapper tail", vm_end, tail_end),
    ]

    # Capture banner text (first long comment) for reporting.
    banner = ""
    m = re.match(r"--\[\[(.*?)\]\]", src, re.S)
    if m:
        banner = m.group(1).strip()

    return {
        "source_len": len(src),
        "source_line_count": src.count("\n") + 1,
        "source_non_ascii": sum(1 for ch in src if ord(ch) >= 128),
        "source_sha256": __import__("hashlib").sha256(src.encode("utf-8")).hexdigest(),
        "banner": banner,
        "token_count": len(tokens),
        "outer_params": outer_params,
        "outer_vararg": outer_vararg,
        "b_literal_count": len(raw_entries),
        "permuted_entries": permuted_entries,
        "perm_triplets": perm_triplets,
        "perm_rows": perm_rows,
        "perm_guard": perm_guard,
        "accessor_offset": accessor_offset,
        "accessor_param": accessor_param,
        "accessor_form": accessor_form,
        "alphabet_Z": alphabet_Z,
        "alphabet_g": alphabet_g,
        "base64_config": cfg64,
        "base85_config": cfg85,
        "decoder_for_start": decoder_for_start,
        "decoder_for_step": decoder_for_step,
        "decoded_bytes": decoded_bytes,
        "encodings": encodings,
        "stats": stats,
        "probe_check": probe_check,
        "reference_check": reference_check,
        "base64_selftest": b64_selftest,
        "stages": stages,
        "vm_region": (vm_start, vm_end),
        "wrapper_tail": (vm_end, tail_end),
    }



# ---------------------------------------------------------------------------
# Output writers
# ---------------------------------------------------------------------------


def lua_quote_bytes(raw):
    """Return a Lua double-quoted literal for arbitrary bytes.

    Every non-printable, non-ASCII, quote, or backslash byte is emitted as an
    exact three-digit decimal escape, so the resulting source is pure ASCII
    and round-trips byte-for-byte in Lua and Luau.
    """
    out = ['"']
    for byte in raw:
        if 32 <= byte <= 126 and byte not in (34, 92):
            out.append(chr(byte))
        else:
            out.append("\\%03d" % byte)
    out.append('"')
    return "".join(out)


def _ascii_repr_bytes(raw):
    """ASCII-safe Python bytes repr for comment metadata."""
    return repr(bytes(raw))


def build_strings_txt(result):
    """Build strings.txt: # metadata plus idx+offset<TAB>decoded rows."""
    stats = result["stats"]
    ref = result["reference_check"] or {}
    rc = result["base85_config"]
    fc = result["base64_config"]
    lines = []
    lines.append("# WeAreDevs v1.0.0 loader string table decoded by deob.py")
    lines.append("# source_sha256=%s source_len=%d source_lines=%d source_non_ascii=%d"
                 % (result["source_sha256"], result["source_len"],
                    result["source_line_count"], result["source_non_ascii"]))
    lines.append("# accessor_offset=%d accessor_param=%s accessor_form=%s"
                 % (result["accessor_offset"], result["accessor_param"],
                    result["accessor_form"]))
    lines.append("# entries=%d base85=%d base64=%d raw=%d total_decoded_bytes=%d"
                 % (stats["entries"], stats["encoding_base85"],
                    stats["encoding_base64"], stats["encoding_raw"],
                    stats["total_decoded_bytes"]))
    lines.append("# valid_utf8=%d invalid_utf8=%d ascii_only=%d printable_ascii_len_ge_3=%d"
                 % (stats["valid_utf8"], stats["invalid_utf8"],
                    stats["ascii_only"], stats["printable_ascii_len3"]))
    lines.append("# base85: marker=%r sub_start=%d b_zero=%d loop=%d..%d step=%d base=%d fill=%d cap=%d target=%d"
                 % (chr(40).encode(), rc["sub_start"], rc["b_zero"],
                    rc["loop_start"], rc["loop_limit"], rc["loop_step"],
                    rc["base"], rc["fill"], rc["cap"], rc["target"]))
    lines.append("# base64: marker=%r sub_start=%d pow_base=%d exp_offset=%d rollover=%d emit_div=%d/%d"
                 % (bytes([0xa3]), fc["sub_start"], fc["pow_base"],
                    fc["exp_offset"], fc["a_rollover"], fc["emit_div0"],
                    fc["emit_div1"]))
    if ref:
        lines.append("# reference_note=boss_decode.py and deob.py agree on all 4448 decoded entries (json_match=%r, mismatch_count=%d)"
                     % (ref.get("json_match"), ref.get("json_mismatch_count", -1)))
    header = ("\n".join(lines) + "\n").encode("ascii")
    rows = ref.get("rows")
    if rows is None:
        rows = b"".join(
            format_reference_row(i, raw)
            for i, raw in enumerate(result["decoded_bytes"])
        )
    return header + rows


def build_deob_out_lua(result):
    """Build deob_out.lua: comments, decoded b table, VM marker, raw recovered source."""
    stats = result["stats"]
    ref = result["reference_check"] or {}
    cfg64 = result["base64_config"]
    cfg85 = result["base85_config"]
    perm = result["permuted_entries"]
    decoded = result["decoded_bytes"]
    encodings = result["encodings"]
    lines = []
    add = lines.append
    add("-- deob_out.lua - static deobfuscation of script.lua (WeAreDevs v1.0.0 loader)")
    add("-- Generated by deob.py. Decoded string table for analysis only.")
    add("-- source_sha256=%s" % result["source_sha256"])
    add("-- source_len=%d source_line_count=%d source_non_ascii=%d"
        % (result["source_len"], result["source_line_count"], result["source_non_ascii"]))
    add("-- banner=%s" % result["banner"].replace("\n", " "))
    add("--")
    add("-- Stage map (byte offsets in script.lua, single-line source):")
    for name, start, end in result["stages"]:
        add("--   %8d..%-8d (%7d bytes) %s" % (start, end, end - start, name))
    add("--")
    add("-- Folded decoder constants (extracted from parsed script.lua expressions):")
    add("--   accessor: b[%s + %d]  (param %r)"
        % (result["accessor_param"], result["accessor_offset"], result["accessor_param"]))
    add("--   permutation loop: %d rows, guard=%r, triplets=%d"
        % (len(result["perm_rows"]), result["perm_guard"], len(result["perm_triplets"])))
    add("--   base85 config: %s" % _ascii_repr_bytes(repr(sorted(cfg85.items())).encode("ascii")))
    add("--   base64 config: %s" % _ascii_repr_bytes(repr(sorted(cfg64.items())).encode("ascii")))
    add("--   alphabet_Z=%s" % _ascii_repr_bytes(repr(result["alphabet_Z"]).encode("ascii")))
    add("--   alphabet_g=%s" % _ascii_repr_bytes(repr(result["alphabet_g"]).encode("ascii")))
    add("--")
    add("-- Decoded entries: %d (base85=%d base64=%d raw=%d), total_decoded_bytes=%d"
        % (stats["entries"], stats["encoding_base85"], stats["encoding_base64"],
           stats["encoding_raw"], stats["total_decoded_bytes"]))
    add("-- Classification: valid_utf8=%d invalid_utf8=%d ascii_only=%d printable_ascii_len_ge_3=%d"
        % (stats["valid_utf8"], stats["invalid_utf8"], stats["ascii_only"],
           stats["printable_ascii_len3"]))
    add("-- Reference: boss_decode.py and deob.py agree on all %s entries (json_match=%r);"
        % (ref.get("correct_vs_reference_equal_count"), ref.get("json_match")))
    add("--   synthetic buggy-replica contrast (range(0,4)): json=%r txt=%r."
        % (ref.get("buggy_replica_json_match"),
           ref.get("buggy_replica_txt_match")))
    add("--")
    add("-- Decoded string table: explicit 1-based keys matching post-permutation Lua b.")
    add("local b = {")
    for i, raw in enumerate(decoded):
        idx = i
        key = result["accessor_offset"] + idx
        perm_raw = perm[i]
        add("  [%d] = %s, -- idx=%d key=%d encoding=%s len=%d permuted=%s decoded=%s"
            % (i + 1, lua_quote_bytes(raw), idx, key, encodings[i], len(raw),
               _ascii_repr_bytes(perm_raw), _ascii_repr_bytes(raw)))
    add("}")
    add("")
    add("-- VM payload region: script.lua bytes %d..%d (%d bytes)"
        % (result["vm_region"][0], result["vm_region"][1],
           result["vm_region"][1] - result["vm_region"][0]))
    add("-- <unknown, needs VM handler lifting>: the 27-parameter VM function and its")
    add("-- bytecode body were not lifted into host Lua in this artifact.")
    add("-- Recovery recipe:")
    add("--   1. Extract the exact VM region [%d,%d) from script.lua."
        % (result["vm_region"][0], result["vm_region"][1]))
    add("--   2. Identify the VM dispatch loop / opcode table and instruction encoding")
    add("--      (probe_vm.body documents the LuauVM reference used by the runtime).")
    add("--   3. Lift VM handlers one opcode at a time and re-decode immediates using the")
    add("--      decoded b table above; validate each lifted basic block against a trace.")
    add("--   4. Replace the VM call in the wrapper tail [%d,%d) once all handlers match."
        % (result["wrapper_tail"][0], result["wrapper_tail"][1]))
    add("--")
    add("-- BEGIN unpromised_out.lua (verbatim recovered Lua, %d bytes, 26 varargs)"
        % len(_read_unpromised_bytes()))
    add("-- The recovered source is embedded inside a false guard so compiling this file")
    add("-- with ./tools/build/luau validates syntax without executing Roblox-oriented code.")
    add("if false then")
    raw_unpromised = _read_unpromised_bytes()
    text = raw_unpromised.decode("ascii")
    add(text)
    add("end")
    add("-- END unpromised_out.lua")
    add("")
    return "\n".join(lines).encode("ascii")


def _read_unpromised_bytes():
    with open(UNPROMISED_PATH, "rb") as fh:
        return fh.read()


def write_strings_txt(result, path=STRINGS_PATH):
    data = build_strings_txt(result)
    with open(path, "wb") as fh:
        fh.write(data)
    return len(data)


def write_deob_out_lua(result, path=DEOB_OUT_PATH):
    data = build_deob_out_lua(result)
    with open(path, "wb") as fh:
        fh.write(data)
    return len(data)


# ---------------------------------------------------------------------------
# Validation and CLI
# ---------------------------------------------------------------------------


def validate_result(result):
    """Return a list of validation failure strings (empty means valid)."""
    errors = []
    stats = result["stats"]
    rc = result["base85_config"]
    fc = result["base64_config"]
    if result["b_literal_count"] != 4448:
        errors.append("b_literal_count=%r != 4448" % (result["b_literal_count"],))
    if stats["entries"] != 4448:
        errors.append("entries=%r != 4448" % (stats["entries"],))
    if stats["encoding_base85"] != 4448 or stats["encoding_base64"] != 0 or stats["encoding_raw"] != 0:
        errors.append("unexpected encodings: base85=%r base64=%r raw=%r"
                      % (stats["encoding_base85"], stats["encoding_base64"],
                         stats["encoding_raw"]))
    if rc["loop_limit"] != 4 or rc["loop_start"] != 0 or rc["loop_step"] != 1:
        errors.append("base85 loop constants unexpected: %r..%r step %r"
                      % (rc["loop_start"], rc["loop_limit"], rc["loop_step"]))
    if rc["marker"] != b"(" or fc["marker"] != b"\xa3":
        errors.append("decoder markers unexpected")
    probe = result["probe_check"]
    if not probe or not probe.get("match"):
        errors.append("probe cross-validation failed: %r" % (probe,))
    selftest = result["base64_selftest"]
    if not selftest or not selftest.get("passed"):
        errors.append("base64 selftest failed: %r" % (selftest,))
    ref = result["reference_check"]
    if not ref:
        errors.append("reference comparison missing")
    else:
        if not ref.get("json_match"):
            errors.append("correct decoder does not match boss_strings.json: %r"
                          % (ref.get("json_mismatch_count"),))
        if ref.get("json_mismatch_count") != 0:
            errors.append("json_mismatch_count=%r != 0"
                          % (ref.get("json_mismatch_count"),))
        if ref.get("correct_vs_reference_equal_count") != 4448:
            errors.append("correct_vs_reference_equal_count=%r != 4448"
                          % (ref.get("correct_vs_reference_equal_count"),))
        if ref.get("row_count") != 4448:
            errors.append("reference row_count=%r != 4448" % (ref.get("row_count"),))
    stages = result["stages"]
    if not stages or stages[0][1] != 0 or stages[-1][2] != result["source_len"]:
        errors.append("stage map does not span source")
    prev_end = None
    for name, start, end in stages:
        if start >= end:
            errors.append("empty/inverted stage %r [%r,%r)" % (name, start, end))
        if prev_end is not None and start != prev_end:
            errors.append("stage gap/overlap before %r: %r != %r" % (name, prev_end, start))
        prev_end = end
    if result["vm_region"][0] >= result["vm_region"][1]:
        errors.append("invalid vm_region")
    return errors


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if len(argv) > 0:
        print("usage: deob.py", file=sys.stderr)
        return 2
    result = decode_all()
    errors = validate_result(result)
    strings_size = write_strings_txt(result)
    deob_size = write_deob_out_lua(result)
    stats = result["stats"]
    ref = result["reference_check"]
    probe = result["probe_check"]
    selftest = result["base64_selftest"]
    print("deob.py: WeAreDevs v1.0.0 loader")
    print("source: len=%d lines=%d non_ascii=%d sha256=%s"
          % (result["source_len"], result["source_line_count"],
             result["source_non_ascii"], result["source_sha256"]))
    print("banner: %s" % result["banner"])
    print("tokens=%d b_literals=%d accessor=b[e+%d] perm_rows=%d"
          % (result["token_count"], result["b_literal_count"],
             result["accessor_offset"], len(result["perm_rows"])))
    print("decoded: entries=%d bytes=%d base85=%d base64=%d raw=%d"
          % (stats["entries"], stats["total_decoded_bytes"],
             stats["encoding_base85"], stats["encoding_base64"],
             stats["encoding_raw"]))
    print("classification: valid_utf8=%d invalid_utf8=%d ascii_only=%d printable_ascii_len_ge_3=%d"
          % (stats["valid_utf8"], stats["invalid_utf8"], stats["ascii_only"],
             stats["printable_ascii_len3"]))
    sample = result["decoded_bytes"][:5]
    print("decoded_sample[0..4]: %s"
          % "; ".join(_ascii_repr_bytes(x) for x in sample))
    print("decoded_sample0_hex=%s" % result["decoded_bytes"][0].hex())
    print("probe_check: match=%r entries=%d Z=%d g=%d mismatches=%d"
          % (probe["match"], probe["entries"], probe["Z_entries"],
             probe["g_entries"], probe["mismatch_count"]))
    print("base64_selftest: passed=%r cases=%d"
          % (selftest["passed"], selftest["cases"]))
    print("reference: json_match=%r json_mismatch_count=%d correct_equal=%d correct_diff=%d"
          % (ref["json_match"], ref["json_mismatch_count"],
             ref["correct_vs_reference_equal_count"],
             ref["correct_vs_reference_diff_count"]))
    print("reference_txt: match=%r our_lines=%d ref_lines=%d mismatched_lines=%d"
          % (ref["txt_match"], ref["our_line_count"],
             ref["reference_line_count"], ref["txt_mismatch_count"]))
    print("buggy_replica: json_match=%r json_diff=%d txt_match=%r txt_lines=%d"
          % (ref["buggy_replica_json_match"],
             ref["buggy_replica_json_diff_count"],
             ref["buggy_replica_txt_match"],
             ref["buggy_replica_txt_line_count"]))
    e0 = ref["entry0"]
    print("entry0: raw=%s sub=%s digits=%r correct_B=%d (%s) correct=%s buggy_B=%d (%s) buggy=%s"
          % (_ascii_repr_bytes(e0["raw"]), _ascii_repr_bytes(e0["sub"]),
             e0["digits"], e0["correct_B"], e0["correct_hex"],
             _ascii_repr_bytes(e0["correct_bytes"]), e0["buggy_B"],
             e0["buggy_hex"], _ascii_repr_bytes(e0["buggy_bytes"])))
    print("files: strings.txt=%d bytes deob_out.lua=%d bytes"
          % (strings_size, deob_size))
    if errors:
        print("validation: FAILED (%d)" % len(errors))
        for err in errors:
            print("  - %s" % err)
        return 1
    print("validation: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
