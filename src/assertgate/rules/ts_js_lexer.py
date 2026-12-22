"""Deterministic stdlib TS/JS lexer and structural helpers for AssertGate rules."""
from __future__ import annotations

import re
from typing import NamedTuple

from assertgate.models import Finding, RuleId, Severity
from assertgate.rules.python_ast import _ALLOW_RE, _valid_reason

_MULTI_OPS = (
    ">>>=", ">>>", "<<=", ">>=", "**=", "??=", "&&=", "||=", "===", "!==", "=>", "==", "!=", "<=", ">=", "&&", "||",
    "??", "?.", "...", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "**",
)
_SINGLE_PUNC = frozenset("()[]{},;:.")
_REGEX_KW = frozenset({"return", "throw", "case", "in", "instanceof", "typeof", "void", "delete", "new", "yield", "await", "else", "do", "default", "extends", "break", "continue", "debugger"})
_NON_LHS_KW = _REGEX_KW | {"const", "let", "var", "using"}
_BLOCK_COND_KW = frozenset({"if", "while", "for", "with"})
_TEST_EXT_RE = re.compile(r"\.(?:test|spec)\.[cm]?[jt]sx?$")
_SRC_EXT_RE = re.compile(r"\.[cm]?[jt]sx?$")
_SKIP_DIR_SEGS = frozenset({"__tests__", "tests", "test", "src"})
_NOISE_STEM_RE = re.compile(r"[-_]")
_OPEN_CLOSE = {"(": ")", "[": "]", "{": "}"}
_CLOSERS = frozenset(_OPEN_CLOSE.values())

class Tok(NamedTuple):
    kind: str  # "id" | "str" | "tpl" | "num" | "op" | "punc" | "regex"
    val: str
    line: int

class Comment(NamedTuple):
    line: int
    end_line: int
    text: str
    line_only: bool

def _paren_kw(toks: list[Tok]) -> str:
    if not toks or toks[-1].kind != "id": return ""
    if len(toks) >= 2 and toks[-1].val == "await" and toks[-2].kind == "id" and toks[-2].val == "for":
        return "for" if len(toks) < 3 or toks[-3].val not in (".", "?.") else ""
    return toks[-1].val if len(toks) < 2 or toks[-2].val not in (".", "?.") else ""

def _is_for_of_prev(toks: list[Tok]) -> bool:
    if not toks: return False
    p = toks[-1]
    return p.val in ("]", "}") or (p.kind == "id" and (p.val not in _NON_LHS_KW or (len(toks) >= 2 and toks[-2].val in (".", "?."))))

def tokenize_ts(source: str) -> tuple[list[Tok], list[Comment]]:
    """Lex TS/JS source into code tokens and comments with 1-based line numbers."""
    toks, comments, tpl_stack, paren_stack, for_hdr = [], [], [], [], []
    n, i, line, line_code, brace_depth, bracket_depth, can_regex, in_tpl, tpl_open = len(source), 0, 1, False, 0, 0, True, False, False
    def _at_for_hdr() -> bool: return bool(for_hdr and for_hdr[-1] == (len(paren_stack), brace_depth, bracket_depth))

    def _scan_tpl() -> None:
        nonlocal i, line, in_tpl, brace_depth, can_regex, tpl_open
        start_ln, buf = line, []
        while i < n:
            ch = source[i]
            if ch == "\\" and i + 1 < n:
                buf.append(source[i : i + 2]); line += source[i + 1] == "\n"; i += 2
            elif ch == "`":
                i += 1; in_tpl = False; can_regex = False
                toks.append(Tok("tpl" if tpl_open else "str", "`" + "".join(buf) + "`", start_ln)); tpl_open = False; return
            elif ch == "$" and i + 1 < n and source[i + 1] == "{":
                i += 2; toks.append(Tok("tpl", "`" + "".join(buf) + "`", start_ln))
                tpl_stack.append(brace_depth + 1); brace_depth += 1
                toks.append(Tok("punc", "{", line)); in_tpl, tpl_open, can_regex = False, True, True; return
            else:
                line += ch == "\n"; buf.append(ch); i += 1
        in_tpl = False; can_regex = False; toks.append(Tok("tpl" if tpl_open else "str", "`" + "".join(buf) + "`", start_ln)); tpl_open = False

    while i < n:
        if in_tpl: _scan_tpl(); continue
        ch = source[i]
        if ch in " \t\r\f\v": i += 1; continue
        if ch == "\n": line, i, line_code = line + 1, i + 1, False; continue
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            j = source.find("\n", i + 2); end = n if j == -1 else j
            comments.append(Comment(line, line, source[i + 2 : end], not line_code)); i = end; continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            j = source.find("*/", i + 2); end = n if j == -1 else j
            raw = source[i + 2 : end]; end_ln = line + raw.count("\n"); after = n if j == -1 else j + 2
            nl = source.find("\n", after); tail = source[after : n if nl == -1 else nl]
            comments.append(Comment(line, end_ln, raw, (not line_code) and (not tail.strip())))
            line, i = end_ln, after; continue
        if ch == "/" and (i + 1 >= n or source[i + 1] != "=") and can_regex:
            j, in_cls, ok = i + 1, False, False
            while j < n and source[j] != "\n":
                rc = source[j]
                if rc == "\\" and j + 1 < n and source[j + 1] != "\n":
                    j += 2; continue
                if rc == "[": in_cls = True
                elif rc == "]": in_cls = False
                elif rc == "/" and not in_cls:
                    j += 1
                    while j < n and source[j].isalpha(): j += 1
                    ok = True; break
                j += 1
            if ok:
                toks.append(Tok("regex", source[i:j], line)); line_code, can_regex, i = True, False, j; continue
        if ch in ("'", '"'):
            j, start_ln = i + 1, line
            while j < n:
                sc = source[j]
                if sc == "\\" and j + 1 < n:
                    line += source[j + 1] == "\n"; j += 2; continue
                if sc == ch: j += 1; break
                if sc == "\n": break
                j += 1
            toks.append(Tok("str", source[i:j], start_ln)); line_code, can_regex, i = True, False, j; continue
        if ch == "`":
            i, line_code, in_tpl, tpl_open = i + 1, True, True, False; continue
        if ch == "}":
            toks.append(Tok("punc", "}", line)); line_code, can_regex, i = True, True, i + 1
            if tpl_stack and brace_depth == tpl_stack[-1]: tpl_stack.pop(); brace_depth -= 1; in_tpl, tpl_open = True, True
            elif brace_depth > 0: brace_depth -= 1
            continue
        if ch == "{": brace_depth += 1; toks.append(Tok("punc", "{", line)); line_code, can_regex, i = True, True, i + 1; continue
        if ch in "[]":
            bracket_depth = bracket_depth + 1 if ch == "[" else max(0, bracket_depth - 1)
            toks.append(Tok("punc", ch, line)); line_code, can_regex, i = True, ch == "[", i + 1; continue
        if ch == "(":
            kw = _paren_kw(toks); paren_stack.append(kw)
            if kw == "for": for_hdr.append((len(paren_stack), brace_depth, bracket_depth))
            toks.append(Tok("punc", "(", line)); line_code, can_regex, i = True, True, i + 1; continue
        if ch == ")":
            if for_hdr and for_hdr[-1][0] == len(paren_stack): for_hdr.pop()
            can_regex = (paren_stack.pop() if paren_stack else "") in _BLOCK_COND_KW
            toks.append(Tok("punc", ")", line)); line_code, i = True, i + 1; continue
        if ch.isalpha() or ch in "_$":
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] in "_$"): j += 1
            val, is_prop = source[i:j], bool(toks and toks[-1].val in (".", "?."))
            if val == "of" and not is_prop and _at_for_hdr() and _is_for_of_prev(toks): for_hdr.pop(); can_regex = True
            elif val == "in" and not is_prop and _at_for_hdr(): for_hdr.pop(); can_regex = True
            else: can_regex = (not is_prop) and val in _REGEX_KW
            toks.append(Tok("id", val, line)); line_code, i = True, j; continue
        if ch.isdigit() or (ch == "." and i + 1 < n and source[i + 1].isdigit()):
            j, seen_dot, is_hex = i + 1, ch == ".", source[i : i + 2].lower() == "0x"
            while j < n:
                nc = source[j]
                if not is_hex and nc in "eE" and j + 1 < n and source[j + 1] in "+-": j += 2; continue
                if nc == ".":
                    if seen_dot or (j + 1 < n and (source[j + 1].isalpha() or source[j + 1] in "_$")): break
                    seen_dot = True; j += 1; continue
                if nc.isalnum() or nc == "_": j += 1; continue
                break
            toks.append(Tok("num", source[i:j], line)); line_code, can_regex, i = True, False, j; continue
        matched = next((op for op in _MULTI_OPS if source.startswith(op, i)), None)
        if matched:
            toks.append(Tok("op", matched, line)); line_code, i = True, i + len(matched)
            if matched not in ("++", "--"): can_regex = True
            continue
        kind = "punc" if ch in _SINGLE_PUNC else "op"
        toks.append(Tok(kind, ch, line)); line_code, i = True, i + 1
        if ch in (";", "=") and _at_for_hdr(): for_hdr.pop()
        if kind == "punc": can_regex = ch in ("(", "[", "{", "}", ",", ";", ":")
        elif ch != "!": can_regex = True
    return toks, comments

def match_delims(toks: list[Tok]) -> dict[int, int]:
    """Map each opening (), [], {} token index to its matching closing index."""
    stack, out = [], {}
    for idx, t in enumerate(toks):
        if t.kind == "punc" and t.val in _OPEN_CLOSE: stack.append(idx)
        elif t.kind == "punc" and t.val in _CLOSERS and stack and _OPEN_CLOSE[toks[stack[-1]].val] == t.val: out[stack.pop()] = idx
    return out

def split_args(toks: list[Tok], open_p: int, close_p: int, m: dict[int, int]) -> list[list[Tok]]:
    """Split a balanced call/list slice on top-level commas."""
    args, cur, i = [], [], open_p + 1
    while i < close_p:
        t = toks[i]
        if t.kind == "punc" and t.val in _OPEN_CLOSE and i in m: cur.extend(toks[i : m[i] + 1]); i = m[i] + 1; continue
        if t.kind == "punc" and t.val == ",": args.append(cur); cur = []; i += 1; continue
        cur.append(t); i += 1
    return [*args, cur] if (cur or args) else args

def skip_generic(toks: list[Tok], i: int) -> int:
    """Advance past a balanced TS `<...>` type argument list immediately before `(`."""
    if i >= len(toks) or toks[i].kind != "op" or toks[i].val != "<": return i
    depth, brace, j = 1, 0, i + 1
    while j < len(toks) and depth > 0:
        t = toks[j]
        if t.kind == "punc" and t.val in ("{", "("): brace += 1
        elif t.kind == "punc" and t.val in ("}", ")"):
            if brace == 0: return i
            brace -= 1
        elif brace == 0 and t.kind == "op" and t.val == "<": depth += 1
        elif brace == 0 and t.kind == "op" and t.val in (">", ">>", ">>>"): depth -= len(t.val)
        elif brace == 0 and t.val in (";", "&&", "||"): return i
        j += 1
    return j if depth == 0 and j < len(toks) and toks[j].val == "(" else i

def unquote_str(tok: Tok) -> str | None:
    """Return unquoted text for static `str` tokens (excludes interpolated `tpl`)."""
    if tok.kind != "str" or len(tok.val) < 2 or tok.val[0] not in ("'", '"', "`"): return None
    return tok.val[1:-1] if tok.val[-1] == tok.val[0] else None

def norm_mod_stem(spec: str) -> str:
    """Normalize a TS/JS path or module specifier to a lowercase stem for SUT matching."""
    parts = [p for p in spec.replace("\\", "/").split("?", 1)[0].split("/") if p and p not in (".", "..", "@")]
    if not parts: return ""
    last = _SRC_EXT_RE.sub("", _TEST_EXT_RE.sub("", parts[-1]))
    if last.lower() == "index" and len(parts) >= 2:
        prev = [p for p in parts[:-1] if p not in _SKIP_DIR_SEGS]
        last = prev[-1] if prev else ""
    return _NOISE_STEM_RE.sub("", last).lower()

def scan_ts_allows(path: str, comments: list[Comment]) -> tuple[list[Finding], set[int], set[int]]:
    """Inspect JS/TS comments for theater/assertgate allow markers and return reasoned line sets."""
    out, reasoned, only_reasoned = [], set(), set()
    for cm in comments:
        for offset, raw_ln in enumerate(cm.text.splitlines() or [cm.text]):
            if not (am := _ALLOW_RE.search(raw_ln.lstrip(" \t*"))): continue
            hit_ln = cm.line + offset
            if _valid_reason(am.group(1)):
                reasoned.add(hit_ln)
                if cm.line_only: only_reasoned.update((cm.end_line, hit_ln))
            else:
                out.append(Finding(RuleId.UNREASONED_ALLOW, Severity.ERROR, path, hit_ln, "allow marker missing reason"))
    return out, reasoned, only_reasoned
