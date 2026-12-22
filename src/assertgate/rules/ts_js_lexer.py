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
_SINGLE_PUNC, _BLOCK_COND_KW = frozenset("()[]{},;:."), frozenset({"if", "while", "for", "with"})
_REGEX_KW = frozenset({"return", "throw", "case", "in", "instanceof", "typeof", "void", "delete", "new", "yield", "await", "else", "do", "default", "extends", "break", "continue", "debugger"})
_EXPR_PREFIX_KW, _NON_LHS_KW = (_REGEX_KW - {"else", "do", "default", "break", "continue", "debugger"}) | {"as", "satisfies", "keyof"}, _REGEX_KW | {"const", "let", "var", "using"}
_TEST_EXT_RE, _SRC_EXT_RE, _TS_EXT_RE = re.compile(r"\.(?:test|spec)\.[cm]?[jt]sx?$"), re.compile(r"\.[cm]?[jt]sx?$"), re.compile(r"\.[cm]?tsx?$", re.I)
_SKIP_DIR_SEGS, _NOISE_STEM_RE = frozenset({"__tests__", "tests", "test", "src"}), re.compile(r"[-_]")
_OPEN_CLOSE, _CLOSERS, _TYPE_SEP_OPS = {"(": ")", "[": "]", "{": "}"}, frozenset(")]}"), frozenset({"&", "|", "?", "=>"})
Tok, Comment = NamedTuple("Tok", [("kind", str), ("val", str), ("line", int)]), NamedTuple("Comment", [("line", int), ("end_line", int), ("text", str), ("line_only", bool)])
class _Tok(Tok):
    def __new__(cls, kind: str, val: str, line: int, tight: bool = False) -> _Tok:
        self = super().__new__(cls, kind, val, line); self.tight = tight; return self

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
    toks, comments, tpl_stack, paren_stack, for_hdr, brace_expr, pending, tern = [], [], [], [], [], [], [], []
    n, i, line, line_code, brace_depth, bracket_depth, can_regex, stmt_pos, in_tpl, tpl_open, prev_end, tpl_start = len(source), 0, 1, False, 0, 0, True, True, False, False, -1, 0
    def _d() -> tuple[int, int, int]: return (len(paren_stack), brace_depth, bracket_depth)
    def _emit(kind: str, val: str, ln: int, st: int, en: int) -> None:
        nonlocal prev_end; toks.append(_Tok(kind, val, ln, st == prev_end)); prev_end = en
    def _at_for_hdr() -> bool: return bool(for_hdr and for_hdr[-1] == _d())
    def _prune(cut: tuple[int, int, int], eq: bool = False) -> None:
        while pending and (pending[-1][0] >= cut if eq else pending[-1][0] > cut): pending.pop()
        while tern and (tern[-1] >= cut if eq else tern[-1] > cut): tern.pop()

    def _scan_tpl() -> None:
        nonlocal i, line, in_tpl, brace_depth, can_regex, stmt_pos, tpl_open
        start_ln, buf = line, []
        while i < n:
            ch = source[i]
            if ch == "\\" and i + 1 < n: buf.append(source[i : i + 2]); line += source[i + 1] == "\n"; i += 2
            elif ch == "`":
                i += 1; _emit("tpl" if tpl_open else "str", "`" + "".join(buf) + "`", start_ln, tpl_start, i)
                in_tpl = can_regex = tpl_open = False; stmt_pos = True; return
            elif ch == "$" and i + 1 < n and source[i + 1] == "{":
                i += 2; _emit("tpl", "`" + "".join(buf) + "`", start_ln, tpl_start, i - 2)
                tpl_stack.append(brace_depth + 1); brace_depth += 1; brace_expr.append(False)
                _emit("punc", "{", line, i - 1, i); in_tpl, tpl_open, can_regex, stmt_pos = False, True, True, False; return
            else: line += ch == "\n"; buf.append(ch); i += 1
        _emit("tpl" if tpl_open else "str", "`" + "".join(buf) + "`", start_ln, tpl_start, i); in_tpl = can_regex = tpl_open = False; stmt_pos = True

    while i < n:
        if in_tpl: _scan_tpl(); continue
        ch, st = source[i], i
        if ch in " \t\r\f\v": i += 1; continue
        if ch == "\n": line, i, line_code = line + 1, i + 1, False; continue
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            j = source.find("\n", i + 2); end = n if j == -1 else j
            comments.append(Comment(line, line, source[i + 2 : end], not line_code)); i = end; continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            j = source.find("*/", i + 2); end = n if j == -1 else j
            raw = source[i + 2 : end]; end_ln = line + raw.count("\n"); after = n if j == -1 else j + 2
            nl = source.find("\n", after); tail = source[after : n if nl == -1 else nl]
            comments.append(Comment(line, end_ln, raw, (not line_code) and (not tail.strip()))); line, i = end_ln, after; continue
        if ch == "/" and (i + 1 >= n or source[i + 1] != "=") and can_regex:
            j, in_cls, ok = i + 1, False, False
            while j < n and source[j] != "\n":
                rc = source[j]
                if rc == "\\" and j + 1 < n and source[j + 1] != "\n": j += 2; continue
                if rc in "[]": in_cls = rc == "["
                elif rc == "/" and not in_cls:
                    j += 1
                    while j < n and source[j].isalpha(): j += 1
                    ok = True; break
                j += 1
            if ok: _emit("regex", source[st:j], line, st, j); line_code, can_regex, stmt_pos, i = True, False, True, j; continue
        if ch in ("'", '"'):
            j, start_ln = i + 1, line
            while j < n:
                sc = source[j]
                if sc == "\\" and j + 1 < n: line += source[j + 1] == "\n"; j += 2; continue
                if sc == ch: j += 1; break
                if sc == "\n": break
                j += 1
            _emit("str", source[st:j], start_ln, st, j); line_code, can_regex, stmt_pos, i = True, False, True, j; continue
        if ch == "`": tpl_start, i, line_code, in_tpl, tpl_open = st, i + 1, True, True, False; continue
        if ch == "}":
            is_expr = brace_expr.pop() if brace_expr else False
            _emit("punc", "}", line, st, st + 1); line_code, can_regex, stmt_pos, i = True, not is_expr, True, i + 1
            if tpl_stack and brace_depth == tpl_stack[-1]: tpl_stack.pop(); brace_depth -= 1; tpl_start, in_tpl, tpl_open = i, True, True
            elif brace_depth > 0: brace_depth -= 1
            _prune(_d()); continue
        if ch == "{":
            d, prev, is_pp = _d(), toks[-1] if toks else None, len(toks) >= 2 and toks[-2].val in (".", "?.")
            if pending and pending[-1][0] == d and not (prev and (prev.val == ":" or (prev.kind == "id" and prev.val == "extends" and not is_pp))): is_expr = pending.pop()[1]
            else: is_expr = (True if (prev and prev.kind == "id" and prev.val == "default" and not is_pp) else ((not stmt_pos) and not (prev and prev.val in ("=>", ")"))))
            brace_expr.append(is_expr); brace_depth += 1; _emit("punc", "{", line, st, st + 1); line_code, can_regex, stmt_pos, i = True, True, True, i + 1; continue
        if ch in "[]":
            bracket_depth = bracket_depth + 1 if ch == "[" else max(0, bracket_depth - 1)
            _emit("punc", ch, line, st, st + 1); line_code, can_regex, stmt_pos, i = True, ch == "[", ch == "]", i + 1; _prune(_d()) if ch == "]" else None; continue
        if ch == "(":
            kw = _paren_kw(toks); paren_stack.append(kw); (for_hdr.append(_d()) if kw == "for" else None)
            _emit("punc", "(", line, st, st + 1); line_code, can_regex, stmt_pos, i = True, True, False, i + 1; continue
        if ch == ")":
            if for_hdr and for_hdr[-1][0] == len(paren_stack): for_hdr.pop()
            can_regex = (paren_stack.pop() if paren_stack else "") in _BLOCK_COND_KW
            _emit("punc", ")", line, st, st + 1); line_code, stmt_pos, i = True, True, i + 1; _prune(_d()); continue
        if ch.isalpha() or ch in "_$":
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] in "_$"): j += 1
            val, is_prop = source[i:j], bool(toks and toks[-1].val in (".", "?."))
            if not is_prop and _at_for_hdr() and (val == "in" or (val == "of" and _is_for_of_prev(toks))): for_hdr.pop(); can_regex, stmt_pos = True, False
            else:
                can_regex = (not is_prop) and val in _REGEX_KW
                if is_prop: stmt_pos = True
                elif val in ("function", "class"): pending.append((_d(), not stmt_pos)); stmt_pos = False
                elif val != "async": stmt_pos = True if (val == "default" and toks and toks[-1].kind == "id" and toks[-1].val == "export") else (val not in _EXPR_PREFIX_KW)
            _emit("id", val, line, st, j); line_code, i = True, j; continue
        if ch.isdigit() or (ch == "." and i + 1 < n and source[i + 1].isdigit()):
            j, seen_dot, is_hex = i + 1, ch == ".", source[i : i + 2].lower() == "0x"
            while j < n:
                nc = source[j]
                if not is_hex and nc in "eE" and j + 1 < n and source[j + 1] in "+-": j += 2; continue
                if nc == "." and not seen_dot and not (j + 1 < n and (source[j + 1].isalpha() or source[j + 1] in "_$")): seen_dot = True; j += 1; continue
                if nc.isalnum() or nc == "_": j += 1; continue
                break
            _emit("num", source[st:j], line, st, j); line_code, can_regex, stmt_pos, i = True, False, True, j; continue
        if matched := next((op for op in _MULTI_OPS if source.startswith(op, i)), None):
            _emit("op", matched, line, st, st + len(matched)); line_code, i = True, i + len(matched)
            if matched not in ("++", "--"): can_regex, stmt_pos = True, matched == "=>"
            continue
        _emit("punc" if ch in _SINGLE_PUNC else "op", ch, line, st, st + 1); line_code, i = True, i + 1
        if ch in (";", "=") and _at_for_hdr(): for_hdr.pop()
        if ch == ";": can_regex, stmt_pos = True, True; _prune(_d(), True)
        elif ch == ":": is_t = bool(tern and tern[-1] == _d()); (tern.pop() if is_t else None); can_regex, stmt_pos = True, not (is_t or (brace_expr and brace_expr[-1]))
        elif ch == ",": can_regex, stmt_pos = True, False
        elif ch == ".": can_regex, stmt_pos = False, True
        elif ch == "?": tern.append(_d()); can_regex, stmt_pos = True, False
        else: stmt_pos = False; can_regex = can_regex if ch == "!" else True
    return toks, comments

def match_delims(toks: list[Tok]) -> dict[int, int]:
    """Map each opening (), [], {} token index to its matching closing index."""
    stack, out = [], {}
    for idx, t in enumerate(toks):
        if t.kind == "punc" and t.val in _OPEN_CLOSE: stack.append(idx)
        elif t.kind == "punc" and t.val in _CLOSERS and stack and _OPEN_CLOSE[toks[stack[-1]].val] == t.val: out[stack.pop()] = idx
    return out

def split_args(toks: list[Tok], open_p: int, close_p: int, m: dict[int, int], is_ts: bool = False) -> list[list[Tok]]:
    """Split a balanced call/list slice on top-level commas (JS-safe unless `is_ts=True`)."""
    args, cur, i = [], [], open_p + 1
    while i < close_p:
        t = toks[i]
        if t.kind == "punc" and t.val in _OPEN_CLOSE and i in m: cur.extend(toks[i : m[i] + 1]); i = m[i] + 1; continue
        if is_ts and t.kind == "op" and t.val == "<" and i < (j := skip_generic(toks, i)) < close_p: cur.extend(toks[i:j]); i = j; continue
        if t.kind == "punc" and t.val == ",": args.append(cur); cur = []; i += 1; continue
        cur.append(t); i += 1
    return [*args, cur] if cur else args

def skip_generic(toks: list[Tok], i: int) -> int:
    """Advance past a balanced TS `<...>` type argument list immediately before `(`."""
    if i >= len(toks) or toks[i].kind != "op" or toks[i].val != "<": return i
    depth, brace, empty, j = 1, 0, True, i + 1
    while j < len(toks) and depth > 0:
        t = toks[j]; k, v = t.kind, t.val
        if k == "punc" and v in "{([": brace, empty = brace + 1, False
        elif k == "punc" and v in "})]":
            if brace == 0: return i
            brace, empty = brace - 1, False
        elif brace == 0:
            if k == "op" and v == "<": depth, empty = depth + 1, True
            elif k == "op" and v in (">", ">>", ">>>") and not empty: depth, empty = depth - len(v), False
            elif ((k == "punc" and v in (",", ":", ".")) or (k == "op" and v in _TYPE_SEP_OPS)) and not empty: empty = True
            elif k == "op" and v == "-" and empty and j + 1 < len(toks) and toks[j + 1].kind == "num": empty = False
            elif k in ("id", "num", "str", "tpl"): empty = False
            else: return i
        j += 1
    if depth != 0 or j >= len(toks) or toks[j].val != "(": return i
    return j if (j + 1 < len(toks) and toks[j + 1].val == ")") or (getattr(toks[i], "tight", True) and getattr(toks[j], "tight", True)) else i

def is_ts_path(path: str) -> bool: return bool(_TS_EXT_RE.search(path))
def unquote_str(tok: Tok) -> str | None:
    """Return unquoted text for static `str` tokens (excludes interpolated `tpl`)."""
    return tok.val[1:-1] if tok.kind == "str" and len(tok.val) >= 2 and tok.val[0] in "'\"`" and tok.val[-1] == tok.val[0] else None

def norm_mod_stem(spec: str) -> str:
    """Normalize a TS/JS path or module specifier to a lowercase stem for SUT matching."""
    parts = [p for p in spec.replace("\\", "/").split("?", 1)[0].split("/") if p and p not in (".", "..", "@")]
    if not parts: return ""
    last = _SRC_EXT_RE.sub("", _TEST_EXT_RE.sub("", parts[-1]))
    if last.lower() == "index" and len(parts) >= 2:
        prev = [p for p in parts[:-1] if p not in _SKIP_DIR_SEGS]; last = prev[-1] if prev else ""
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
            else: out.append(Finding(RuleId.UNREASONED_ALLOW, Severity.ERROR, path, hit_ln, "allow marker missing reason"))
    return out, reasoned, only_reasoned
