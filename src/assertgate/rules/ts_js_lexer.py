"""Deterministic stdlib TS/JS lexer and structural helpers for AssertGate rules."""
from __future__ import annotations
import re
from typing import NamedTuple
from assertgate.models import Finding, RuleId, Severity
from assertgate.rules.python_ast import _ALLOW_DEL_HINT_RE, _ALLOW_RE, _parse_allow_deleted, _valid_reason
_MULTI_OPS = (
    ">>>=", ">>>", "<<=", ">>=", "**=", "??=", "&&=", "||=", "===", "!==", "=>", "==", "!=", "<=", ">=", "&&", "||",
    "??", "?.", "...", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "**",
)
_MULTI_OPS_BY_CHAR: dict[str, tuple[str, ...]] = {c: tuple(op for op in _MULTI_OPS if op[0] == c) for c in {op[0] for op in _MULTI_OPS}}
_ASCII_IDENT_RE = re.compile(r"[A-Za-z0-9_$]+")
_SINGLE_PUNC, _BLOCK_COND_KW = frozenset("()[]{},;:."), frozenset({"if", "while", "for", "with"})
_REGEX_KW = frozenset({"return", "throw", "case", "in", "instanceof", "typeof", "void", "delete", "new", "yield", "await", "else", "do", "default", "extends", "break", "continue", "debugger"})
_EXPR_PREFIX_KW, _NON_LHS_KW = (_REGEX_KW - {"else", "do", "default", "break", "continue", "debugger"}) | {"as", "satisfies", "keyof"}, _REGEX_KW | {"const", "let", "var", "using"}
_TEST_EXT_RE, _SRC_EXT_RE, _TS_EXT_RE = re.compile(r"\.(?:test|spec)\.[cm]?[jt]sx?$"), re.compile(r"\.[cm]?[jt]sx?$"), re.compile(r"\.[cm]?tsx?$", re.I)
_JSX_NAME_RE, _JSX_TXT_RE, _SKIP_DIR_SEGS, _NOISE_STEM_RE = re.compile(r"[A-Za-z_$][\w$-]*(?::[A-Za-z_$][\w$-]*|(?:\.[A-Za-z_$][\w$-]*)*)"), re.compile(r"[^<{}>]+"), frozenset({"__tests__", "tests", "test", "src"}), re.compile(r"[-_]")
_OPEN_CLOSE, _CLOSERS, _TYPE_SEP_OPS, _GEN_FOLLOW_PUNC, _GEN_FOLLOW_OPS, _GEN_FOLLOW_KW, _TYPE_CTX_KW = {"(": ")", "[": "]", "{": "}"}, frozenset(")]}"), frozenset({"&", "|", "?", "=>"}), frozenset(",)]};:."), frozenset({"?.", "&&", "||", "??", "===", "!==", "==", "!=", "|", "&", "=", "?", "/", "=>"}), frozenset({"as", "satisfies", "extends", "implements", "instanceof", "in"}), frozenset({"as", "satisfies", "extends", "implements", ":"})
_PREFIX_KW, _PREFIX_PUNC, _POSTFIX_OPS, _GEN_IN_OPS, _GEN_ADJ_KW = (_REGEX_KW - {"break", "continue", "debugger"}) | {"as", "satisfies", "keyof"}, frozenset("([{,;:"), frozenset(("++", "--")), _TYPE_SEP_OPS | {"<", ">", ">>", ">>>", "-"}, frozenset({"extends", "is", "in", "keyof", "typeof", "readonly", "infer", "unique", "asserts", "new", "abstract", "const", "out"})
Tok, Comment = NamedTuple("Tok", [("kind", str), ("val", str), ("line", int), ("pos", int)]), NamedTuple("Comment", [("line", int), ("end_line", int), ("text", str), ("line_only", bool), ("pos", int)])
def _paren_kw(toks: list[Tok]) -> str:
    if not toks or toks[-1].kind != "id": return ""
    if len(toks) >= 2 and toks[-1].val == "await" and toks[-2].kind == "id" and toks[-2].val == "for": return "for" if len(toks) < 3 or toks[-3].val not in (".", "?.") else ""
    return toks[-1].val if len(toks) < 2 or toks[-2].val not in (".", "?.") else ""
def _is_for_of_prev(toks: list[Tok]) -> bool: return bool(toks and (toks[-1].val in ("]", "}") or (toks[-1].kind == "id" and (toks[-1].val not in _NON_LHS_KW or (len(toks) >= 2 and toks[-2].val in (".", "?."))))))
def _scan_cm(src: str, i: int, ln: int, lc: bool, cms: list[Comment]) -> tuple[int, int] | None:
    n = len(src)
    if src.startswith("//", i): end = n if (j := src.find("\n", i + 2)) == -1 else j; cms.append(Comment(ln, ln, src[i + 2 : end], not lc, i)); return end, ln
    if src.startswith("/*", i):
        j = src.find("*/", i + 2); raw = src[i + 2 : n if j == -1 else j]; eln, af = ln + raw.count("\n"), n if j == -1 else j + 2
        tail = src[af : n if (nl := src.find("\n", af)) == -1 else nl]; cms.append(Comment(ln, eln, raw, (not lc) and (not tail.strip()), i)); return af, eln
    return None
def _skip_jsx_targs(src: str, j: int, ln: int, cms: list[Comment]) -> tuple[int, int] | None:
    n, d, bd, p, cl = len(src), 1, 0, j + 1, ln
    while p < n and d > 0:
        c = src[p]
        if c == "\n": cl, p = cl + 1, p + 1
        elif cm := _scan_cm(src, p, cl, True, cms): p, cl = cm
        elif c in "'\"`":
            q = p + 1
            while q < n and src[q] != c: esc = src[q] == "\\" and q + 1 < n; cl += src[q + esc] == "\n"; q += 1 + esc
            if q >= n: return None
            p = q + 1
        elif c in "([{": bd, p = bd + 1, p + 1
        elif c in ")]}":
            if bd == 0: return None
            bd, p = bd - 1, p + 1
        elif bd == 0 and c == "<": d, p = d + 1, p + 1
        elif bd == 0 and c == ">" and src[p - 1] != "=": d, p = d - 1, p + 1
        else: p += 1
    return (p, cl) if d == 0 else None
def tokenize_ts(source: str) -> tuple[list[Tok], list[Comment]]:
    """Lex TS/JS/JSX/TSX source into code tokens and comments with 1-based line numbers."""
    toks, comments, failed_jsx, n = [], [], set(), len(source)
    def _emit(kind: str, val: str, ln: int, st: int, en: int) -> None: toks.append(Tok(kind, val, ln, st))
    def _ws_cm(j: int, ln: int, lc: bool) -> tuple[int, int, bool]:
        while j < n:
            if source[j] in " \t\r\f\v": j += 1
            elif source[j] == "\n": j, ln, lc = j + 1, ln + 1, False
            elif source[j] == "/" and (cm := _scan_cm(source, j, ln, lc, comments)): j, ln = cm
            else: break
        return j, ln, lc
    def _try_jsx(j: int, ln: int, lc: bool) -> tuple[int, int] | None:
        if j in failed_jsx or j + 1 >= n or source.startswith(("<=", "<<"), j): return None
        t0, c0, p, cl, clc = len(toks), len(comments), j + 1, ln, True
        def _fail() -> None: del toks[t0:], comments[c0:]; failed_jsx.add(j)
        def _expr() -> bool:
            nonlocal p, cl, clc; _emit("punc", "{", cl, p, p + 1)
            if not (ex := _lex(p + 1, cl, True)): return False
            p, cl, clc = ex; return True
        if source[p] == ">": tag, p = "", p + 1; _emit("jsx", "<>", ln, j, p)
        else:
            if not (nm := _JSX_NAME_RE.match(source, p)): return _fail()
            tag, p = nm.group(0), nm.end(); _emit("jsx", "<", ln, j, j + 1); _emit("id", tag, ln, j + 1, p)
            if p < n and source[p] == "<" and not (tp := _skip_jsx_targs(source, p, cl, comments)): return _fail()
            if p < n and source[p] == "<": _emit("type", source[p : tp[0]], cl, p, tp[0]); p, cl = tp
            if p < n and source[p] not in " \t\r\f\v\n/>{" and not source.startswith(("/*", "//"), p): return _fail()
            while True:
                p, cl, clc = _ws_cm(p, cl, clc)
                if p >= n: return _fail()
                if source.startswith("/>", p): _emit("jsx", "/>", cl, p, p + 2); return p + 2, cl
                if source[p] == ">": _emit("jsx", ">", cl, p, p + 1); p, clc = p + 1, True; break
                if source[p] == "{" and _expr(): continue
                if not (an := _JSX_NAME_RE.match(source, p)): return _fail()
                _emit("id", an.group(0), cl, p, an.end()); p, cl, clc = _ws_cm(an.end(), cl, True)
                if p < n and source[p] == "=":
                    _emit("op", "=", cl, p, p + 1); p, cl, clc = _ws_cm(p + 1, cl, True)
                    if p < n and source[p] in "'\"":
                        if (q := source.find(source[p], p + 1)) == -1: return _fail()
                        raw = source[p : q + 1]; _emit("str", raw, cl, p, q + 1); cl, p, clc = cl + raw.count("\n"), q + 1, True
                    elif p < n and source[p] == "{" and _expr(): pass
                    elif p < n and source[p] == "<" and (cx := _try_jsx(p, cl, clc)): p, cl, clc = *cx, True
                    else: return _fail()
        while p < n:
            if source[p] == "{" and _expr(): continue
            if source.startswith("</", p):
                cp, ccl, _ = _ws_cm(p + 2, cl, True); cn = _JSX_NAME_RE.match(source, cp) if tag else None
                if tag and (not cn or cn.group(0) != tag): return _fail()
                ep, ecl, _ = _ws_cm(cn.end() if cn else cp, ccl, True)
                if ep >= n or source[ep] != ">": return _fail()
                if not tag: _emit("jsx", "</>", ecl, p, ep + 1); return ep + 1, ecl
                _emit("jsx", "</", cl, p, p + 2); _emit("id", tag, ccl, cp, cn.end()); _emit("jsx", ">", ecl, ep, ep + 1); return ep + 1, ecl
            elif source[p] == "<" and (cx := _try_jsx(p, cl, clc)): p, cl, clc = *cx, True
            elif source[p] in "<{}>": return _fail()
            else:
                raw = _JSX_TXT_RE.match(source, p).group(0); (_emit("jsx_text", raw, cl, p, p + len(raw)) if raw.strip() else None); cl, clc, p = cl + raw.count("\n"), (bool(raw.rsplit("\n", 1)[-1].strip()) if "\n" in raw else (clc or bool(raw.strip()))), p + len(raw)
        return _fail()
    def _lex(i: int, line: int, stop_brace: bool = False) -> tuple[int, int, bool] | None:
        tpl_stack, paren_stack, for_hdr, brace_expr, pending, tern = [], [], [], [], [], []
        line_code, brace_depth, bracket_depth, can_regex, stmt_pos, in_tpl, tpl_open, tpl_start = stop_brace, 0, 0, True, not stop_brace, False, False, 0
        def _d() -> tuple[int, int, int]: return (len(paren_stack), brace_depth, bracket_depth)
        def _at_for_hdr() -> bool: return bool(for_hdr and for_hdr[-1] == _d())
        def _prune(cut: tuple[int, int, int], eq: bool = False) -> None:
            while pending and (pending[-1][0] >= cut if eq else pending[-1][0] > cut): pending.pop()
            while tern and (tern[-1] >= cut if eq else tern[-1] > cut): tern.pop()
        def _scan_tpl() -> None:
            nonlocal i, line, in_tpl, brace_depth, can_regex, stmt_pos, tpl_open; start_ln, buf = line, []
            while i < n:
                ch = source[i]
                if ch == "\\" and i + 1 < n: buf.append(source[i : i + 2]); line += source[i + 1] == "\n"; i += 2
                elif ch == "`": i += 1; _emit("tpl" if tpl_open else "str", "`" + "".join(buf) + "`", start_ln, tpl_start, i); in_tpl = can_regex = tpl_open = False; stmt_pos = True; return
                elif ch == "$" and i + 1 < n and source[i + 1] == "{":
                    i += 2; _emit("tpl", "`" + "".join(buf) + "`", start_ln, tpl_start, i - 2); tpl_stack.append(brace_depth + 1); brace_depth += 1; brace_expr.append(False); _emit("punc", "{", line, i - 1, i); in_tpl, tpl_open, can_regex, stmt_pos = False, True, True, False; return
                else: line += ch == "\n"; buf.append(ch); i += 1
            _emit("tpl" if tpl_open else "str", "`" + "".join(buf) + "`", start_ln, tpl_start, i); in_tpl = can_regex = tpl_open = False; stmt_pos = True
        while i < n:
            if in_tpl: _scan_tpl(); continue
            ch, st = source[i], i
            if ch in " \t\r\f\v": i += 1; continue
            if ch == "\n": line, i, line_code = line + 1, i + 1, False; continue
            if ch == "/" and (cm := _scan_cm(source, i, line, line_code, comments)): i, line = cm; continue
            if ch == "<" and can_regex and (jx := _try_jsx(i, line, line_code)): i, line = jx; line_code, can_regex, stmt_pos = True, False, True; continue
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
                    if sc in (ch, "\n"): j += sc == ch; break
                    j += 1
                _emit("str", source[st:j], start_ln, st, j); line_code, can_regex, stmt_pos, i = True, False, True, j; continue
            if ch == "`": tpl_start, i, line_code, in_tpl, tpl_open = st, i + 1, True, True, False; continue
            if ch == "}":
                if stop_brace and brace_depth == 0 and not tpl_stack: _emit("punc", "}", line, st, st + 1); return st + 1, line, True
                is_expr = brace_expr.pop() if brace_expr else False; _emit("punc", "}", line, st, st + 1); line_code, can_regex, stmt_pos, i = True, not is_expr, True, i + 1
                if tpl_stack and brace_depth == tpl_stack[-1]: tpl_stack.pop(); brace_depth -= 1; tpl_start, in_tpl, tpl_open = i, True, True
                elif brace_depth > 0: brace_depth -= 1
                _prune(_d()); continue
            if ch == "{":
                d, prev, is_pp = _d(), toks[-1] if toks else None, len(toks) >= 2 and toks[-2].val in (".", "?.")
                is_expr = pending.pop()[1] if pending and pending[-1][0] == d and not (prev and (prev.val == ":" or (prev.kind == "id" and prev.val == "extends" and not is_pp))) else (True if (prev and prev.kind == "id" and prev.val == "default" and not is_pp) else ((not stmt_pos) and not (prev and prev.val in ("=>", ")"))))
                brace_expr.append(is_expr); brace_depth += 1; _emit("punc", "{", line, st, st + 1); line_code, can_regex, stmt_pos, i = True, True, True, i + 1; continue
            if ch in "[]": bracket_depth = bracket_depth + 1 if ch == "[" else max(0, bracket_depth - 1); _emit("punc", ch, line, st, st + 1); line_code, can_regex, stmt_pos, i = True, ch == "[", ch == "]", i + 1; (_prune(_d()) if ch == "]" else None); continue
            if ch == "(": kw = _paren_kw(toks); paren_stack.append(kw); (for_hdr.append(_d()) if kw == "for" else None); _emit("punc", "(", line, st, st + 1); line_code, can_regex, stmt_pos, i = True, True, False, i + 1; continue
            if ch == ")": (for_hdr.pop() if for_hdr and for_hdr[-1][0] == len(paren_stack) else None); can_regex = (paren_stack.pop() if paren_stack else "") in _BLOCK_COND_KW; _emit("punc", ")", line, st, st + 1); line_code, stmt_pos, i = True, True, i + 1; _prune(_d()); continue
            if ch.isalpha() or ch in "_$":
                j = _ASCII_IDENT_RE.match(source, i).end() if ch.isascii() else i + 1  # type: ignore[union-attr]
                if j < n and (not ch.isascii() or not source[j].isascii()):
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
            matched = None
            if cands := _MULTI_OPS_BY_CHAR.get(ch):
                for op in cands:
                    if source.startswith(op, i): matched = op; break
            if matched is not None: _emit("op", matched, line, st, st + len(matched)); line_code, i = True, i + len(matched); eg = matched in (">>", ">>>") and _ends_generic(toks); (can_regex, stmt_pos) = (not eg, eg or matched == "=>") if matched not in ("++", "--") else (can_regex, stmt_pos); continue
            _emit("punc" if ch in _SINGLE_PUNC else "op", ch, line, st, st + 1); line_code, i = True, i + 1; (for_hdr.pop() if ch in (";", "=") and _at_for_hdr() else None)
            if ch == ";": can_regex, stmt_pos = True, True; _prune(_d(), True)
            elif ch == ":": is_t = bool(tern and tern[-1] == _d()); (tern.pop() if is_t else None); can_regex, stmt_pos = True, not (is_t or (brace_expr and brace_expr[-1]))
            elif ch in ",?": (tern.append(_d()) if ch == "?" else None); can_regex, stmt_pos = True, False
            elif ch == ".": can_regex, stmt_pos = False, True
            else: eg = ch == ">" and _ends_generic(toks); stmt_pos, can_regex = eg, (can_regex if ch == "!" else not eg)
        return None if stop_brace else (i, line, line_code)
    _lex(0, 1); return toks, comments
def match_delims(toks: list[Tok]) -> dict[int, int]:
    stack, out = [], {}
    for idx, t in enumerate(toks):
        if t.kind == "punc" and t.val in _OPEN_CLOSE: stack.append(idx)
        elif t.kind == "punc" and t.val in _CLOSERS and stack and _OPEN_CLOSE[toks[stack[-1]].val] == t.val: out[stack.pop()] = idx
    return out
def split_args(toks: list[Tok], open_p: int, close_p: int, m: dict[int, int], is_ts: bool = False) -> list[list[Tok]]:
    args, cur, i = [], [], open_p + 1
    while i < close_p:
        t = toks[i]
        if t.kind == "punc" and t.val in _OPEN_CLOSE and i in m: cur.extend(toks[i : m[i] + 1]); i = m[i] + 1; continue
        if is_ts and t.kind == "op" and t.val == "<" and i < (j := skip_generic(toks, i)) <= close_p: cur.extend(toks[i:j]); i = j; continue
        if t.kind == "punc" and t.val == ",": args.append(cur); cur = []; i += 1; continue
        cur.append(t); i += 1
    return [*args, cur] if cur else args
def _is_ts_prefix(toks: list[Tok], i: int) -> bool:
    p = i - 1
    while p >= 0 and toks[p].kind == "op" and toks[p].val == "!": p -= 1
    return p < 0 or (toks[p].kind == "punc" and toks[p].val in _PREFIX_PUNC) or (toks[p].kind == "op" and toks[p].val not in _POSTFIX_OPS) or (toks[p].kind == "id" and toks[p].val in _PREFIX_KW and (p == 0 or toks[p - 1].val not in (".", "?.")))
def _is_async_arrow(toks: list[Tok], j: int) -> bool:
    d, k = 1, j + 1
    while k < len(toks) and d > 0: d += (toks[k].val == "(") - (toks[k].val == ")"); k += 1
    return d == 0 and k < len(toks) and toks[k].val in ("=>", ":")
def skip_generic(toks: list[Tok], i: int) -> int:
    if i >= len(toks) or toks[i].kind != "op" or toks[i].val != "<" or (i > 0 and toks[i - 1].kind == "op" and toks[i - 1].val in _POSTFIX_OPS): return i
    is_pref, is_async, is_hdr = _is_ts_prefix(toks, i), (i > 0 and toks[i - 1].kind == "id" and toks[i - 1].val == "async" and (i < 2 or toks[i - 2].val not in (".", "?."))), any(i > k and toks[i - k - 1].kind == "id" and toks[i - k - 1].val in ("class", "function") and (i - k < 2 or toks[i - k - 2].val not in (".", "?.")) for k in (0, 1) if k == 0 or (i > 1 and toks[i - 1].kind == "id"))
    depth, brace, empty, param_only, pref, j = 1, 0, True, False, is_pref or is_async or is_hdr, i + 1
    while j < len(toks) and depth > 0:
        t = toks[j]; k, v = t.kind, t.val
        if k == "punc" and v in "{([": brace, empty = brace + 1, False
        elif k == "punc" and v in "})]" and not brace: return i
        elif k == "punc" and v in "})]": brace, empty = brace - 1, False
        elif brace == 0:
            if k == "op" and v == "<": depth, empty = depth + 1, True
            elif k == "op" and v in (">", ">>", ">>>") and (not empty or (toks[j - 1].kind == "punc" and toks[j - 1].val == "," and (depth > 1 or v == ">"))): param_only = param_only or (empty and pref and depth == 1); depth, empty = depth - len(v), False
            elif ((k == "punc" and v in (",", ":", ".")) or (k == "op" and (v in _TYPE_SEP_OPS or (pref and v == "=")))) and not empty: param_only = param_only or (v == "="); empty = True
            elif k == "op" and v == "-" and empty and j + 1 < len(toks) and toks[j + 1].kind == "num": empty = False
            elif k in ("id", "num", "str", "tpl"): empty = False
            else: return i
        j += 1
    if depth != 0 or j >= len(toks): return j if depth == 0 and not param_only else i
    nxt = toks[j]
    if (is_pref and (not param_only or nxt.val == "(")) or (is_async and nxt.val == "(" and _is_async_arrow(toks, j)) or (is_hdr and nxt.val in ("(", "{", "extends", "implements")): return j
    return j if (not param_only) and (nxt.val == "(" or (nxt.kind == "punc" and nxt.val in _GEN_FOLLOW_PUNC) or (nxt.kind == "op" and nxt.val in _GEN_FOLLOW_OPS) or (nxt.kind == "id" and nxt.val in _GEN_FOLLOW_KW) or (nxt.val in ("{", "[") and _in_type_pos(toks, i)) or (nxt.kind in ("str", "tpl") and nxt.val.startswith("`"))) else i
def _cond_ok(toks: list[Tok], p: int) -> bool:
    bd, ext, idx = 0, [False], p + 1
    while idx < len(toks): k, v = toks[idx].kind, toks[idx].val; ob = bd; bd += (k == "punc" and v in "([{") - (k == "punc" and v in ")]}"); ok = ob or bd or k != "op" or v != "?" or ext[-1]; ext = ([*ext, False] if v == "<" else ext[:-len(v)]) if not ob and not bd and k == "op" and v in ("<", ">", ">>", ">>>") else ([*ext[:-1], k == "id"] if not ob and not bd and ((k == "punc" and v == ",") or (k == "op" and v == "?") or (k == "id" and v == "extends" and (idx == 0 or toks[idx - 1].val not in (".", "?.")))) else ext); idx = idx + 1 if ok else len(toks) + 1
    return idx == len(toks)
def _ends_generic(toks: list[Tok]) -> bool:
    p, gd, bd, pa, sq = (len(toks) - 1 if toks and toks[-1].kind == "op" and toks[-1].val in (">", ">>", ">>>") else -1), 0, 0, False, False
    while p >= 0: ob, k, v = bd, toks[p].kind, toks[p].val; bd += (k == "punc" and v in "})]") - (k == "punc" and v in "{(["); ok = bd >= 0 and (ob > 0 or bd > 0 or (k == "op" and v in _GEN_IN_OPS) or (k == "punc" and v in ",:.") or (k in ("id", "num", "str", "tpl") and (not pa or v in _GEN_ADJ_KW or toks[p + 1].val in _GEN_ADJ_KW))); gd += (len(v) if k == "op" and v in (">", ">>", ">>>") else -1 if k == "op" and v == "<" else 0) if ok and ob == 0 and bd == 0 else 0; sq = sq or (ob == 0 and bd == 0 and k == "op" and v == "?"); pa = ob == 0 and bd == 0 and k in ("id", "num", "str", "tpl"); p = -1 if not ok else (p - 1 if not (ob == 0 and bd == 0 and k == "op" and v == "<" and gd == 0) else -p - 2)
    return p < -1 and (not _is_ts_prefix(toks, -p - 2)) and skip_generic(toks, -p - 2) == len(toks) and (not sq or _cond_ok(toks, -p - 2))
def _in_type_pos(toks: list[Tok], i: int) -> bool:
    p, gd, bd = i - 1, 0, 0
    while p >= 0 and gd >= 0 and bd >= 0 and toks[p].val != ";" and (gd > 0 or bd > 0 or (toks[p].kind == "id" and toks[p].val not in _TYPE_CTX_KW) or toks[p].val in (".", "|", "&", ">", ">>", ">>>", "]")): v = toks[p].val; gd += (len(v) if toks[p].kind == "op" and v in (">", ">>", ">>>") else -1 if toks[p].kind == "op" and v == "<" else 0) if bd == 0 else 0; bd += (1 if toks[p].kind == "punc" and v == "]" else -1 if toks[p].kind == "punc" and v == "[" else 0) if gd == 0 else 0; p -= 1
    return p >= 0 and gd == 0 and bd == 0 and toks[p].kind in ("id", "punc") and toks[p].val in _TYPE_CTX_KW
def is_ts_path(path: str) -> bool: return bool(_TS_EXT_RE.search(path))
def unquote_str(tok: Tok) -> str | None: return tok.val[1:-1] if tok.kind == "str" and len(tok.val) >= 2 and tok.val[0] in "'\"`" and tok.val[-1] == tok.val[0] else None
def norm_mod_stem(spec: str) -> str:
    parts = [p for p in spec.replace("\\", "/").split("?", 1)[0].split("/") if p and p not in (".", "..", "@")]
    if not parts: return ""
    last = _SRC_EXT_RE.sub("", _TEST_EXT_RE.sub("", parts[-1]))
    if last.lower() == "index" and len(parts) >= 2: prev = [p for p in parts[:-1] if p not in _SKIP_DIR_SEGS]; last = prev[-1] if prev else ""
    return _NOISE_STEM_RE.sub("", last).lower()
def scan_ts_allow_deleted(comments: list[Comment]) -> list[tuple[str | None, str | None]]:
    out: list[tuple[str | None, str | None]] = []
    for cm in comments:
        for raw_ln in (cm.text.splitlines() or [cm.text]):
            cleaned = raw_ln.lstrip(" \t*")
            if _ALLOW_DEL_HINT_RE.search(cleaned) and (mk := _parse_allow_deleted(cleaned)[0]) is not None: out.append(mk)
    return out
def scan_ts_allows(path: str, comments: list[Comment]) -> tuple[list[Finding], set[int], set[int]]:
    out, reasoned, only_reasoned = [], set(), set()
    for cm in comments:
        for offset, raw_ln in enumerate(cm.text.splitlines() or [cm.text]):
            cleaned = raw_ln.lstrip(" \t*"); hit_ln = cm.line + offset
            if _ALLOW_DEL_HINT_RE.search(cleaned) and (err := _parse_allow_deleted(cleaned)[1]) is not None: out.append(Finding(RuleId.UNREASONED_ALLOW, Severity.ERROR, path, hit_ln, err))
            if not (am := _ALLOW_RE.search(cleaned)): continue
            if _valid_reason(am.group(1)): reasoned.add(hit_ln); (only_reasoned.update((cm.end_line, hit_ln)) if cm.line_only else None)
            else: out.append(Finding(RuleId.UNREASONED_ALLOW, Severity.ERROR, path, hit_ln, "allow marker missing reason"))
    return out, reasoned, only_reasoned
