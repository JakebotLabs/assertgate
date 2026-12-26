"""Deterministic TS/JS/JSX/TSX rules for mock theater, hollow asserts, and SUT mocks."""
from __future__ import annotations
import posixpath
from assertgate.models import Finding, RuleId, Severity
from assertgate.rules.ts_js_lexer import Tok, _SRC_EXT_RE, is_ts_path, match_delims, norm_mod_stem, scan_ts_allows, skip_generic, split_args, tokenize_ts, unquote_str
_TEST_ROOTS, _SUITE_ROOTS, _TEST_MODS = frozenset({"it", "test"}), frozenset({"describe", "suite"}), frozenset({"only", "skip", "concurrent", "sequential", "fails", "each", "for", "runIf", "skipIf", "todo"})
_SUITE_MODS, _CALL_MODS = _TEST_MODS | {"parallel", "serial"}, frozenset({"each", "for", "runIf", "skipIf"})
_MOCK_MATCHERS = frozenset({"toHaveBeenCalled", "toHaveBeenCalledTimes", "toHaveBeenCalledWith", "toHaveBeenCalledOnce", "toHaveBeenCalledExactlyOnceWith", "toHaveBeenCalledLastWith", "toHaveBeenNthCalledWith", "toHaveBeenCalledBefore", "toHaveBeenCalledAfter", "toHaveReturned", "toHaveReturnedTimes", "toHaveReturnedWith", "toHaveLastReturnedWith", "toHaveNthReturnedWith", "toBeCalled", "toBeCalledTimes", "toBeCalledWith", "lastCalledWith", "nthCalledWith"})
_SINON_CALLS = frozenset({"called", "calledOnce", "calledTwice", "calledThrice", "notCalled", "callCount", "callOrder", "calledWith", "calledWithExactly", "calledOnceWith", "calledOnceWithExactly", "alwaysCalledWith", "alwaysCalledWithExactly", "neverCalledWith", "calledWithNew"})
_EQ_MATCHERS, _ASSERT_EQ, _MOCK_PROPS = frozenset({"toBe", "toEqual", "toStrictEqual", "toMatchObject"}), frozenset({"equal", "strictEqual", "deepEqual", "deepStrictEqual"}), frozenset({"calls", "results", "instances", "contexts", "invocationCallOrder", "lastCall", "settledResults", "callCount"})
_MOCK_ROOTS, _MOCK_METHODS, _LOCAL_PREF = frozenset({"vi", "vitest", "jest", "mock"}), frozenset({"mock", "doMock", "unstable_mockModule", "module"}), (".", "/", "@/", "~/")
_DECL_PREV, _IMPURE, _LIT_IDS = frozenset({".", "?.", "function", "class", "const", "let", "var", "import", "export"}), frozenset({"(", "++", "--", "=", "new", "await", "yield", "=>"}), {"true": ("bool", True), "false": ("bool", False), "null": ("null", None), "undefined": ("undef", None)}
_CONT_OPS, _CLS_MODS = frozenset({".", "?.", ",", "(", "[", "{", "=>", "+", "-", "*", "/", "&&", "||", "??", "?", ":", "=", "===", "!==", "==", "!="}), frozenset({"public", "private", "protected", "static", "async", "readonly", "override", "abstract", "declare", "get", "set"})
_ASSERT_IDS, _EARLY_EXIT_IDS, _CTRL_KW, _STOP_AFTER_CALL = frozenset({"expect", "assert", "sinon"}), frozenset({"return", "yield"}), frozenset({"if", "for", "while", "do", "switch", "try", "catch", "finally", "with"}), frozenset({"&&", "||", "??", "?", ":", ",", ".", "?.", "["})
_SKIP_PROP_CALLS, _MUT_PROP_CALLS, _ASSIGN_OPS, _RET_TYPE_KW, _H_TYPE = frozenset({"skip", "fixme", "todo"}), frozenset({"defineProperty", "defineProperties", "setPrototypeOf", "set"}), frozenset({"=", "+=", "-=", "*=", "/=", "%=", "**=", "&&=", "||=", "??=", "&=", "|=", "^=", "<<=", ">>=", ">>>="}), frozenset({"extends", "is", "asserts", "infer", "keyof", "typeof", "readonly", "unique", "new", "abstract"}), dict[str, tuple[int, int, bool, int, tuple[str, ...], dict, tuple] | None]
_BARRIER_PROP_CALLS, _BARRIER_FAIL_ROOTS, _HOOK_NAMES = frozenset({"skip", "fixme", "todo", "fail"}), frozenset({"t", "ctx", "context", "test", "it", "this"}), frozenset({"beforeEach", "beforeAll", "before"})
_JS_NON_VAR_IDS = frozenset({"true", "false", "null", "undefined", "NaN", "Infinity", "this", "super", "typeof", "void", "delete", "in", "instanceof", "new", "await", "yield", "async", "function", "class", "if", "else", "for", "while", "do", "switch", "case", "default", "try", "catch", "finally", "with", "return", "throw", "break", "continue", "const", "let", "var", "of", "as", "satisfies", "is", "keyof", "extends", "import", "export", "from", "type", "interface"})
def _is_bare(toks: list[Tok], i: int) -> bool: return i == 0 or toks[i - 1].kind not in ("punc", "op") or toks[i - 1].val not in (".", "?.")
def _step(toks: list[Tok], k: int, m: dict[int, int], is_ts: bool) -> int: return m[k] + 1 if k in m else (g if is_ts and toks[k].val == "<" and (g := skip_generic(toks, k)) > k else k + 1)
def _unwrap(toks: list[Tok]) -> list[Tok]:
    while len(toks) >= 2 and toks[0].val == "(" and toks[-1].val == ")":
        d = 0
        if any((d := d + ((t.val == "(") - (t.val == ")")) if t.kind == "punc" else d) == 0 and k < len(toks) - 1 for k, t in enumerate(toks)) or d: return toks
        toks = toks[1:-1]
    return toks
def _parse_num(raw: str) -> tuple[str, int | float] | None:
    try: s = raw.replace("_", ""); return ("bigint", int(s[:-1], 0)) if s.endswith("n") else ("num", int(s, 0) if s.startswith(("0x", "0X", "0b", "0B", "0o", "0O")) else (float(s) if any(c in s for c in ".eE") else int(s, 10)))
    except ValueError: return None
def _is_truthy(lit: tuple[str, object]) -> bool: return False if lit[0] in ("null", "undef") else bool(lit[1])
def _lit_val(expr: list[Tok]) -> tuple[str, object] | None:
    if not (toks := _unwrap(expr)): return None
    if len(toks) >= 2 and toks[0].kind == "op" and toks[0].val in ("+", "-", "!"): inner = _lit_val(toks[1:]); return None if inner is None else (("bool", not _is_truthy(inner)) if toks[0].val == "!" else ((inner if toks[0].val == "+" else (("num", 0) if inner[0] == "negzero" else (("negzero", 0) if inner[0] == "num" and inner[1] == 0 else (inner[0], -inner[1])))) if inner[0] in ("num", "bigint", "negzero") and isinstance(inner[1], (int, float)) else None))
    if len(toks) != 1: return None
    t = toks[0]; return _LIT_IDS.get(t.val) if t.kind == "id" else ((("str", s) if (s := unquote_str(t)) is not None else None) if t.kind == "str" else (_parse_num(t.val) if t.kind == "num" else None))
def _is_pure(expr: list[Tok]) -> bool: return bool(toks := _unwrap(expr)) and toks[0].kind in ("id", "num", "str") and not any(t.val in _IMPURE or (t.kind == "punc" and t.val in "(){};,") or t.kind in ("tpl", "regex", "jsx", "jsx_text") for t in toks)
def _norm(expr: list[Tok]) -> tuple[tuple[str, str], ...]: return tuple((t.kind, t.val) for t in _unwrap(expr))
def _is_mock_expr(expr: list[Tok]) -> bool: return any(expr[i].val == "mock" and expr[i + 1].val == "." and expr[i + 2].kind == "id" and expr[i + 2].val in _MOCK_PROPS and expr[i - 1].val == "." for i in range(1, len(expr) - 2))
def _is_hollow_eq(a: list[Tok], b: list[Tok], neg: bool = False) -> bool: la, lb = _lit_val(a), _lit_val(b); return ((la != lb) if neg else (la == lb)) if la is not None and lb is not None else ((not neg) and _is_pure(a) and _is_pure(b) and _norm(a) == _norm(b))
def _is_hollow_expect(actual: list[Tok], matcher: str, margs: list[list[Tok]], neg: bool) -> bool: return _is_hollow_eq(actual, margs[0], neg) if matcher in _EQ_MATCHERS and len(margs) == 1 else (False if (la := _lit_val(actual)) is None else (checks[matcher] != neg if matcher in (checks := {"toBeTruthy": _is_truthy(la), "toBeFalsy": not _is_truthy(la), "toBeNull": la[0] == "null", "toBeUndefined": la[0] == "undef", "toBeDefined": la[0] != "undef"}) else False))
def _skip_tpl(toks: list[Tok], i: int, m: dict[int, int]) -> int:
    if toks[i].kind == "str" and toks[i].val.startswith("`"): return i + 1
    while i < len(toks) and toks[i].kind == "tpl" and (i := i + 1) < len(toks) and toks[i].val == "{" and i in m: i = m[i] + 1
    return i
def _arrow_end(toks: list[Tok], k: int, e: int, m: dict[int, int], is_ts: bool, stop_nl: bool) -> int:
    if k < e and toks[k].val == "{" and k in m: return m[k] + 1
    p = k if stop_nl else e
    while p < e and toks[p].val != ";" and not (p > k and toks[p].line > toks[p - 1].line and toks[p - 1].val not in _CONT_OPS and toks[p].val not in _CONT_OPS): p = _step(toks, p, m, is_ts)
    return p + 1 if p < e and toks[p].val == ";" else p
def _pparams(toks: list[Tok], op: int, cp: int, m: dict[int, int], is_ts: bool) -> list[str]:
    out = []
    for a, b in _arg_bounds(toks, op, cp, m, is_ts):
        j = a
        while j < b and (toks[j].val == "..." or (is_ts and toks[j].kind == "id" and toks[j].val in _CLS_MODS and j + 1 < b and toks[j + 1].kind == "id")): j += 1
        out.append(toks[j].val) if j < b and toks[j].kind == "id" else (out.extend((toks[ea + 2].val if ea + 2 < eb and toks[ea + 2].kind == "id" else "") if ea + 1 < eb and toks[ea + 1].val == ":" else toks[ea].val for ea, eb in ((x + (x < y and toks[x].val == "..."), y) for x, y in _arg_bounds(toks, j, m[j], m, is_ts)) if ea < eb and toks[ea].kind == "id") if j < b and toks[j].val == "{" and j in m and m[j] < b else None)
    return [x for x in out if x]
def _extract_cb(toks: list[Tok], s: int, e: int, m: dict[int, int], is_ts: bool, stop_nl: bool = False) -> tuple[int, int, int, list[str], bool] | None:
    if (i := s + (is_a := s < e and toks[s].kind == "id" and toks[s].val == "async")) >= e: return None
    if toks[i].kind == "id" and toks[i].val == "function":
        j = i + 1 + (i + 1 < e and toks[i + 1].val == "*"); j += j < e and toks[j].kind == "id"; j = skip_generic(toks, j) if is_ts and j < e and toks[j].val == "<" else j
        if j >= e or toks[j].val != "(" or j not in m or m[j] >= e: return None
        k, ps = m[j] + 1, _pparams(toks, j, m[j], m, is_ts)
        k, want = (k + 1, True) if is_ts and k < e and toks[k].val == ":" else (k, None)
        while k < e and (toks[k].val != ";" and not (not want and (toks[k].val == "{" or (toks[k].line > toks[k - 1].line and toks[k].val not in (_CONT_OPS | {"|", "&"})))) if want is not None else toks[k].val != "{"): want, k = ((True, k + 1) if toks[k].val in ("|", "&", "?", ":", "=>", ".", "?.") or (toks[k].kind == "id" and toks[k].val in _RET_TYPE_KW) else ((False, _step(toks, k, m, is_ts)) if toks[k].val not in ("{", "[", "(") or k in m else (False, e))) if want is not None else (None, _step(toks, k, m, is_ts))
        return (k + 1, m[k], m[k] + 1, ps, is_a) if k < e and toks[k].val == "{" and k in m else None
    g = i if toks[i].val == "(" and i in m and m[i] < e else (skip_generic(toks, i) if is_ts and toks[i].val == "<" and (t := skip_generic(toks, i)) > i and t < e and toks[t].val == "(" and t in m and m[t] < e else -1)
    k, ps = (m[g] + 1, _pparams(toks, g, m[g], m, is_ts)) if g >= 0 else ((i + 1, [toks[i].val]) if toks[i].kind == "id" and i + 1 < e and toks[i + 1].val == "=>" else (-1, []))
    while 0 <= k < e and toks[k].val not in ("=>", ";", ","): k = _step(toks, k, m, is_ts)
    return None if k < 0 or k >= e or toks[k].val != "=>" or k + 1 >= e else ((k + 2, (nxt := _arrow_end(toks, k + 1, e, m, is_ts, stop_nl)) - 1, nxt, ps, is_a) if toks[k + 1].val == "{" and k + 1 in m else (k + 1, (nxt := _arrow_end(toks, k + 1, e, m, is_ts, stop_nl)), nxt, ps, is_a))
def _arg_bounds(toks: list[Tok], open_p: int, close_p: int, m: dict[int, int], is_ts: bool) -> list[tuple[int, int]]:
    out, cur, i = [], open_p + 1, open_p + 1
    while i < close_p:
        if (i in m and toks[i].val in ("(", "[", "{")) or (is_ts and toks[i].kind == "op" and toks[i].val == "<" and i < skip_generic(toks, i) <= close_p): i = _step(toks, i, m, is_ts)
        elif toks[i].kind == "punc" and toks[i].val == ",": out.append((cur, i)); cur = i = i + 1
        else: i += 1
    return [*out, (cur, close_p)] if cur < close_p else out
def _parse_test_call(toks: list[Tok], i: int, m: dict[int, int], is_ts: bool) -> tuple[str, str, tuple[int, int], int, tuple[bool, tuple[str, ...]]] | None:
    if (t := toks[i]).kind != "id" or t.val not in _TEST_ROOTS | _SUITE_ROOTS or (i > 0 and toks[i - 1].val in _DECL_PREV): return None
    is_suite, j, mods, allowed = t.val in _SUITE_ROOTS, i + 1, [], (_SUITE_MODS if t.val in _SUITE_ROOTS else (_TEST_MODS | {"describe"}))
    while j + 1 < len(toks) and toks[j].val == "." and toks[j + 1].kind == "id":
        if (mod := toks[j + 1].val) == "describe" and not is_suite: is_suite, allowed = True, _SUITE_MODS
        elif mod not in allowed: return None
        mods.append(mod); j += 2; j = ((m[j] + 1) if toks[j].val == "(" and j in m else (_skip_tpl(toks, j, m) if toks[j].kind in ("tpl", "str") and toks[j].val.startswith("`") else j)) if mod in _CALL_MODS and j < len(toks) else j
    j = -1 if (mods and mods[-1] == "todo") else (skip_generic(toks, j) if is_ts and j < len(toks) and toks[j].val == "<" else j)
    if j < 0 or j >= len(toks) or toks[j].val != "(" or j not in m or not (args := _arg_bounds(toks, j, m[j], m, is_ts)): return None
    return ("suite" if is_suite else "test", "<anonymous>", (cb[0], cb[1]), m[j] + 1, (cb[4], tuple(cb[3]))) if len(args) == 1 and (cb := _extract_cb(toks, *args[0], m, is_ts)) else (None if len(args) < 2 else next((("suite" if is_suite else "test", (unquote_str(toks[args[0][0]]) if args[0][1] - args[0][0] == 1 else None) or " ".join(toks[k].val for k in range(*args[0]))[:40], (cb[0], cb[1]), m[j] + 1, (cb[4], tuple(cb[3]))) for idx in (1, 2) if idx < len(args) and (cb := _extract_cb(toks, *args[idx], m, is_ts))), None))
def _spec_from_import(toks: list[Tok], i: int, m: dict[int, int]) -> tuple[str | None, int]:
    j, has_val, only_types = i + 1, False, False
    if j < len(toks) and toks[j].val == "(" and j in m: args = split_args(toks, j, m[j], m); return (unquote_str(args[0][0]) if args and len(args[0]) == 1 else None), m[j] + 1
    if j < len(toks) and ((toks[j].kind == "id" and toks[j].val == "type" and j + 1 < len(toks) and toks[j + 1].val not in ("from", ",")) or toks[j].kind == "str"): return None, j + 1
    while j < len(toks) and toks[j].val != ";":
        if toks[j].kind == "id" and toks[j].val == "from" and j + 1 < len(toks) and toks[j + 1].kind == "str": return (None if only_types and not has_val else unquote_str(toks[j + 1])), j + 2
        only_types, j = (bool(items) and all(it[0].kind == "id" and it[0].val == "type" and len(it) > 1 for it in items), m[j] + 1) if toks[j].val == "{" and j in m and ((items := [x for x in split_args(toks, j, m[j], m) if x]) or True) else (only_types, j + 1)
        has_val = has_val or (toks[j - 1].val != "}" and (toks[j - 1].kind == "id" or toks[j - 1].val == "*"))
    return None, j
def _mod_key(spec: str, base_dir: str) -> str:
    s = _SRC_EXT_RE.sub("", spec.replace("\\", "/").split("?", 1)[0].rstrip("/")); s = s[:-6] if s.endswith("/index") and s[:-6] not in ("", "@", "~") else s
    return "" if not s else ((s[:2] + posixpath.normpath(s[2:])) if s.startswith(("@/", "~/")) else posixpath.normpath(posixpath.join(base_dir, s) if s.startswith(".") else s))
def _collect_imports_and_mocks(toks: list[Tok], m: dict[int, int], is_ts: bool, base_dir: str) -> tuple[set[str], list[tuple[int, str, str, str]], list[tuple[int, int]], dict[int, list[tuple[int, int]]]]:
    local_imports, mocked, det_spans, mock_spans, i = set(), [], [], {}, 0
    while i < len(toks):
        t = toks[i]
        if t.kind == "id" and t.val == "import" and _is_bare(toks, i):
            spec, nxt = _spec_from_import(toks, i, m)
            if spec and spec.startswith(_LOCAL_PREF) and (key := _mod_key(spec, base_dir)): local_imports.add(key); det_spans.append((t.line, toks[nxt - 1].line))
            i = nxt
        elif t.kind == "id" and t.val == "require" and _is_bare(toks, i) and i + 1 < len(toks) and toks[i + 1].val == "(" and i + 1 in m:
            args, nxt = split_args(toks, i + 1, m[i + 1], m, is_ts=is_ts), m[i + 1] + 1
            if args and len(args[0]) == 1 and (spec := unquote_str(args[0][0])) and spec.startswith(_LOCAL_PREF) and (key := _mod_key(spec, base_dir)): local_imports.add(key); det_spans.append((t.line, toks[m[i + 1]].line))
            i = nxt
        elif t.kind == "id" and t.val in _MOCK_ROOTS and _is_bare(toks, i) and i + 3 < len(toks) and toks[i + 1].val == "." and toks[i + 2].val in _MOCK_METHODS and toks[i + 3].val == "(" and i + 3 in m:
            a0, nxt = (args[0] if (args := split_args(toks, i + 3, m[i + 3], m, is_ts=is_ts)) else []), m[i + 3] + 1
            if (spec := unquote_str(a0[0]) if len(a0) == 1 else (unquote_str(a0[2]) if len(a0) == 4 and a0[0].val == "import" and a0[1].val == "(" and a0[3].val == ")" else None)):
                mocked.append((t.line, spec, _mod_key(spec, base_dir), norm_mod_stem(spec)))
                if spec.startswith(_LOCAL_PREF): sp = (t.line, toks[m[i + 3]].line); det_spans.append(sp); mock_spans.setdefault(t.line, []).append(sp)
            i = nxt
        else: i += 1
    return local_imports, mocked, det_spans, mock_spans
def _is_allowed(ln: int, reasoned: set[int], only_reasoned: set[int]) -> bool: return ln in reasoned or (ln - 1) in only_reasoned
def _parse_class(toks: list[Tok], i: int, end: int, m: dict[int, int], is_ts: bool, fb: str = "") -> tuple[str, str, int, int, int] | None:
    k = i + 1; nm, par = (toks[k].val if k < end and toks[k].kind == "id" and toks[k].val not in ("extends", "implements") else fb), ""
    while k < end and toks[k].val not in ("{", ";", ")"): par, k = (toks[k + 1].val if toks[k].kind == "id" and toks[k].val == "extends" and k + 1 < end and toks[k + 1].kind == "id" else par), _step(toks, k, m, is_ts)
    return (nm, par, k, m[k], m[k] + 1) if k < end and toks[k].val == "{" and k in m else None
def _rhs_end(toks: list[Tok], p: int, end: int, is_ts: bool) -> bool: return p >= end or toks[p].val in (";", ",", ")", "}") or (toks[p].line > toks[p - 1].line and toks[p].val not in (".", "?.")) or (is_ts and toks[p].kind == "id" and toks[p].val in ("as", "satisfies"))
def _new_rhs(toks: list[Tok], q: int, end: int, m: dict[int, int], is_ts: bool) -> str | None:
    while q < end and toks[q].val == "(" and q in m and m[q] < end and _rhs_end(toks, m[q] + 1, end, is_ts): end, q = m[q], q + 1
    p = skip_generic(toks, q + 2) if is_ts and q + 2 < end and toks[q + 2].val == "<" else q + 2; return toks[q + 1].val if q + 1 < end and toks[q].kind == "id" and toks[q].val == "new" and toks[q + 1].kind == "id" and _rhs_end(toks, m[p] + 1 if p < end and toks[p].val == "(" and p in m and m[p] < end else p, end, is_ts) else None
def _lookup(sc: dict | None, nm: str, attr: str):
    while sc is not None and nm not in sc[attr] and not any(nm in sc[k] for k in ("h", "c", "v") if k != attr): sc = sc["p"]
    return sc[attr].get(nm) if sc is not None else None
def _resolve_meth(cur: dict | None, nm: str, is_st: bool) -> list[dict]:
    seen = set()
    while cur is not None and id(cur) not in seen and (seen.add(id(cur)) is None) and not (hit := cur["m"].get((nm, is_st))): cur = _lookup(cur["s"], cur["par"], "c") if cur["par"] else None
    return hit if cur is not None and (hit := cur["m"].get((nm, is_st))) else []
def _class_members(toks: list[Tok], ob: int, cb_end: int, m: dict[int, int], is_ts: bool) -> list[tuple[str, int, int, bool, list[str]]]:
    out, p = [], ob + 1
    while p < cb_end:
        st, is_st, pfx = p, False, ""
        while p < cb_end and ((toks[p].kind == "id" and toks[p].val in _CLS_MODS and p + 1 < cb_end and toks[p + 1].val not in ("(", "=", ":", ";", "{")) or toks[p].val in ("*", "#")): is_st |= (toks[p].kind == "id" and toks[p].val == "static"); pfx = "#" if toks[p].val == "#" else pfx; p += 1
        if p >= cb_end or toks[p].kind != "id": p = m[p] + 1 if p in m else p + 1; continue
        nm, q = pfx + toks[p].val, skip_generic(toks, p + 1) if is_ts and p + 1 < cb_end and toks[p + 1].val == "<" else p + 1
        if q < cb_end and toks[q].val == "(" and q in m and m[q] < cb_end:
            k = m[q] + 1
            while k < cb_end and toks[k].val not in ("{", ";"): k = _step(toks, k, m, is_ts)
            out.append((nm, k + 1, m[k], is_st, _pparams(toks, q, m[q], m, is_ts))) if k < cb_end and toks[k].val == "{" and k in m else None; p = (m[k] + 1 if k < cb_end and toks[k].val == "{" and k in m else k + 1); continue
        q += is_ts and q < cb_end and toks[q].val in ("!", "?"); has_c = is_ts and q < cb_end and toks[q].val == ":"; q += has_c
        while has_c and q < cb_end and toks[q].val not in ("=", ";"): q = _step(toks, q, m, is_ts)
        if q < cb_end and toks[q].val == "=" and (cb := _extract_cb(toks, q + 1, cb_end, m, is_ts, True)): out.append((nm, cb[0], cb[1], is_st, cb[3])); p = cb[2]; continue
        while p < cb_end and toks[p].val != ";" and not (p > st and toks[p].line > toks[p - 1].line and toks[p - 1].val not in _CONT_OPS and toks[p].val not in _CONT_OPS):
            if toks[p].val in ("{", "(", "[") and p in m: p = m[p] + 1; break
            p += 1
        else: p += p < cb_end and toks[p].val == ";"
    return out
def _recv_at(toks: list[Tok], r: int, s: int, rm: dict[int, int], is_ts: bool, sc: dict, tc: dict | None) -> list[tuple[dict, bool, dict | None]]:
    while r >= s and toks[r].val == ")" and r in rm and rm[r] >= s and ((op := rm[r]) == s or toks[op - 1].val in (";", ",", "(", "{", "}", "[", "=", "return", "await", "?", ":", "&&", "||", "??", "=>", "!")): r -= 1
    if r < s or (r > s and toks[r - 1].kind == "id" and toks[r - 1].val in ("as", "satisfies")): return []
    p = rm[r] - 1 if toks[r].val == ")" and r in rm and rm[r] >= s else r
    if is_ts and p >= s and toks[p].kind == "op" and toks[p].val in (">", ">>", ">>>"):
        gd, p = len(toks[p].val), p - 1
        while p >= s and gd > 0: gd += (len(toks[p].val) if toks[p].kind == "op" and toks[p].val in (">", ">>", ">>>") else (-1 if toks[p].kind == "op" and toks[p].val == "<" else 0)); p -= 1
    if p > s and toks[p].kind == "id" and toks[p - 1].kind == "id" and toks[p - 1].val == "new": return [(cl, False, cl)] if (cl := _lookup(sc, toks[p].val, "c")) else []
    return [] if toks[r].kind != "id" or not _is_bare(toks, r) else (([(tc, sc["st"], tc)] if tc else []) if (nm := toks[r].val) == "this" else (([(par, sc["st"], tc)] if sc["o"] and sc["o"]["par"] and (par := _lookup(sc["o"]["s"], sc["o"]["par"], "c")) else []) if nm == "super" else ([(cl, False, cl) for cl in vs.values()] if (vs := _lookup(sc, nm, "v")) is not None else ([(cl, True, cl)] if (cl := _lookup(sc, nm, "c")) else []))))
def _analyze_body(toks: list[Tok], start: int, end: int, m: dict[int, int], is_ts: bool, *, hollow_spans: list[tuple[int, int] | None] | None = None, hollow_starts: list[int | None] | None = None) -> tuple[int, int, list[int]]:
    rm, sid = {v: k for k, v in m.items()}, [0]
    def _build(bs: int, be: int, par: dict | None, own: dict | None = None, st: bool = False, ct: bool = False, ar: bool = False, ps: tuple[str, ...] = ()) -> dict:
        sid[0] += 1; sc, i = {"id": sid[0], "bs": bs, "be": be, "p": par, "o": own, "st": st, "ct": ct, "ar": ar, "h": {}, "c": {}, "v": {pn: {} for pn in ps}, "vn": [], "sk": []}, bs
        def _add_cls(nm: str, cl: tuple[str, str, int, int, int], st_i: int) -> None:
            sc["sk"].append((st_i, cl[4])); cls = {"par": cl[1], "s": sc, "m": {}}; (sc["c"].__setitem__(nm, cls) if nm else None)
            for mn, mbs, mbe, mst, mps in _class_members(toks, cl[2], cl[3], m, is_ts): cls["m"].setdefault((mn, mst), []).append(_build(mbs, mbe, sc, cls, mst, mn == "constructor" and not mst, False, tuple(mps)))
        while i < be:
            if (t := toks[i]).kind == "id" and t.val == "class" and _is_bare(toks, i) and i + 1 < be and toks[i + 1].val not in (":", ";", ",", ")") and (cl := _parse_class(toks, i, be, m, is_ts)): _add_cls(cl[0], cl, i); i = cl[4]; continue
            if t.kind == "id" and t.val == "function" and i + 1 < be and (cb := _extract_cb(toks, i, be, m, is_ts)) and (nm_i := i + 1 + (toks[i + 1].val == "*")) < be and toks[nm_i].kind == "id": sc["sk"].append((i, cb[2])); sc["h"][toks[nm_i].val] = _build(cb[0], cb[1], sc, None, False, False, False, tuple(cb[3])); i = cb[2]; continue
            if t.kind == "id" and t.val in ("const", "let", "var") and i + 1 < be and toks[i + 1].kind == "id":
                vn, q = toks[i + 1].val, i + 2 + (is_ts and i + 2 < be and toks[i + 2].val == ":")
                while is_ts and q > i + 2 and q < be and toks[q].val not in ("=", ";", ","): q = _step(toks, q, m, is_ts)
                if q + 1 < be and toks[q].val == "=" and toks[q + 1].kind == "id" and toks[q + 1].val == "class" and (cl := _parse_class(toks, q + 1, be, m, is_ts, vn)): _add_cls(vn, cl, i); i = cl[4]; continue
                if q + 1 < be and toks[q].val == "=" and (cb := _extract_cb(toks, q + 1, be, m, is_ts, True)): aj = q + 1 + (toks[q + 1].kind == "id" and toks[q + 1].val == "async"); ia = aj < be and toks[aj].val != "function"; sc["sk"].append((i, cb[2])); sc["h"][vn] = _build(cb[0], cb[1], sc, sc["o"] if ia else None, sc["st"] if ia else False, False, ia, tuple(cb[3])); i = cb[2]; continue
                sc["v"].setdefault(vn, {}); (sc["vn"].append((vn, cn)) if q < be and toks[q].val == "=" and (cn := _new_rhs(toks, q + 1, be, m, is_ts)) else None)
            i += 1
        return sc
    mock_n, real_n, hollow, counted, seen_exec, cache, work = 0, 0, [], set(), set(), {}, [(_build(start, end, None), None)]
    while work:
        sc, tc = work.pop(); sk, s, e = sc["sk"], sc["bs"], sc["be"]
        if (sc["id"], id(tc)) in seen_exec: continue
        seen_exec.add((sc["id"], id(tc)))
        if sc["id"] not in cache:
            for vn, cn in sc["vn"]: (sc["v"][vn].__setitem__(id(cl), cl) if (cl := _lookup(sc, cn, "c")) else None)
            calls, news, mcalls, s_calls, k = [], [], [], 0, s
            while k < e:
                if hit := next((re_ for rs, re_ in sk if rs <= k < re_), None): k = hit; continue
                if (tk := toks[k]).kind == "id":
                    v, bare, di = tk.val, _is_bare(toks, k), (k - 2 if k >= s + 2 and toks[k - 1].val == "#" else k - 1)
                    if bare and k + 1 < e and toks[k + 1].val == "=" and (cn := _new_rhs(toks, k + 2, e, m, is_ts)): sc["v"].setdefault(v, {}); (sc["v"][v].__setitem__(id(cl), cl) if (cl := _lookup(sc, cn, "c")) else None)
                    news.append(v) if k > s and toks[k - 1].kind == "id" and toks[k - 1].val == "new" else None; q = skip_generic(toks, k + 1) if is_ts and k + 1 < e and toks[k + 1].val == "<" else (k + 2 if k + 2 < e and toks[k + 1].val == "?." else k + 1)
                    if q < e and toks[q].val == "(" and q in m and m[q] < e: (mcalls.append((di - 1, "#" + v)) if di == k - 2 and di > s and toks[di].val in (".", "?.") else (s_calls := s_calls + 1) if bare and v == "super" else (calls.append(v) if bare else (mcalls.append((di - 1, v)) if di > s and toks[di].val in (".", "?.") else None)))
                k += 1
            cache[sc["id"]] = (calls, news, mcalls, s_calls)
        calls, news, mcalls, s_calls = cache[sc["id"]]
        for cn in news: work.extend((ms, cl) for ms in _resolve_meth(cl, "constructor", False)) if (cl := _lookup(sc, cn, "c")) else None
        work.extend((ms, tc) for ms in _resolve_meth(par, "constructor", False)) if s_calls and sc["ct"] and sc["o"] and sc["o"]["par"] and (par := _lookup(sc["o"]["s"], sc["o"]["par"], "c")) else None
        for fn in calls: work.append((hs, tc if hs["ar"] else None)) if (hs := _lookup(sc, fn, "h")) else None
        for r, mn in mcalls:
            for cl, mst, nxt_tc in _recv_at(toks, r, s, rm, is_ts, sc, tc): work.extend((ms, nxt_tc) for ms in _resolve_meth(cl, mn, mst))
        if sc["id"] in counted: continue
        counted.add(sc["id"]); i = s
        def _rec_h(ln: int, st_i: int, st_ln: int, end_ln: int) -> None:
            hollow.append(ln)
            if hollow_spans is not None: hollow_spans.append((st_ln, end_ln) if sc["p"] is None else None)
            if hollow_starts is not None: hollow_starts.append(st_i if sc["p"] is None else None)
        while i < e:
            if hit := next((re_ for rs, re_ in sk if rs <= i < re_), None): i = hit; continue
            if (t := toks[i]).kind == "id" and t.val == "expect" and _is_bare(toks, i) and (j := skip_generic(toks, j0) if is_ts and (j0 := i + (3 if i + 2 < e and toks[i + 1].val == "." and toks[i + 2].val == "soft" else 1)) < e and toks[j0].val == "<" else i + (3 if i + 2 < e and toks[i + 1].val == "." and toks[i + 2].val == "soft" else 1)) < e and toks[j].val == "(" and j in m and m[j] < e:
                st_i, actual, k, neg, matched = i, toks[j + 1 : m[j]], m[j] + 1, False, False
                while k + 1 < e and toks[k].val == "." and toks[k + 1].kind == "id":
                    if (prop := toks[k + 1].val) in ("not", "resolves", "rejects"): neg ^= (prop == "not"); k += 2; continue
                    if k + 2 < e and toks[k + 2].val == "(" and k + 2 in m and m[k + 2] < e: margs, end_ln, i, matched = split_args(toks, k + 2, m[k + 2], m, is_ts=is_ts), toks[m[k + 2]].line, m[k + 2] + 1, True; mock_n += (is_m := prop in _MOCK_MATCHERS or _is_mock_expr(actual)); is_h = (not is_m) and _is_hollow_expect(actual, prop, margs, neg); (_rec_h(t.line, st_i, t.line, end_ln) if is_h else None); real_n += (not is_m and not is_h); break
                    k += 2
                if matched: continue
            if t.kind == "id" and t.val == "assert" and (_is_bare(toks, i) or (i >= 2 and toks[i - 1].val == "." and toks[i - 2].val in ("t", "ctx"))) and i + 1 < e and toks[i + 1].val == "(" and i + 1 in m and m[i + 1] < e: st_i = i if _is_bare(toks, i) else i - 2; args, i, end_ln = split_args(toks, i + 1, m[i + 1], m, is_ts=is_ts), m[i + 1] + 1, toks[m[i + 1]].line; is_m = bool(args and _is_mock_expr(args[0])); is_h = bool(args and not is_m and (la := _lit_val(args[0])) and _is_truthy(la)); mock_n += is_m; real_n += bool(args and not is_m and not is_h); (_rec_h(t.line, st_i, toks[st_i].line, end_ln) if is_h else None); continue
            if t.kind == "id" and t.val == "assert" and (_is_bare(toks, i) or (i >= 2 and toks[i - 1].val == "." and toks[i - 2].val in ("t", "ctx"))) and i + 3 < e and toks[i + 1].val == "." and toks[i + 2].kind == "id" and toks[i + 3].val == "(" and i + 3 in m and m[i + 3] < e: st_i, meth, args, i, end_ln = (i if _is_bare(toks, i) else i - 2), toks[i + 2].val, split_args(toks, i + 3, m[i + 3], m, is_ts=is_ts), m[i + 3] + 1, toks[m[i + 3]].line; is_m = any(_is_mock_expr(a) for a in args[:2]); is_h = (not is_m) and ((meth == "ok" and bool(args) and bool(la := _lit_val(args[0])) and _is_truthy(la)) or (meth in _ASSERT_EQ and len(args) >= 2 and _is_hollow_eq(args[0], args[1]))); mock_n += is_m; real_n += (not is_m and not is_h); (_rec_h(t.line, st_i, toks[st_i].line, end_ln) if is_h else None); continue
            if t.kind == "id" and t.val == "sinon" and _is_bare(toks, i) and i + 4 < e and toks[i + 1].val == "." and toks[i + 2].val == "assert" and toks[i + 3].val == "." and toks[i + 4].val in _SINON_CALLS: mock_n += 1; i += 5; continue
            i += 1
    return mock_n, real_n, hollow
def _test_line_spans(path: str, source: str) -> dict[str, list[tuple[int, int]]]:
    toks, _ = tokenize_ts(source); m, is_ts = match_delims(toks), is_ts_path(path); spans: dict[str, list[tuple[int, int]]] = {}
    def _walk(s: int, e: int, prefix: tuple[str, ...]) -> None:
        idx = s
        while idx < e:
            if (p := _parse_test_call(toks, idx, m, is_ts)) is None: idx += 1; continue
            kind, name, (bs, be), nxt, _ = p; hdr_ln, end_ln, idx = toks[idx].line, toks[nxt - 1].line, nxt
            if kind == "suite": _walk(bs, be, (*prefix, name))
            else: spans.setdefault(" > ".join((*prefix, name)), []).append((hdr_ln, end_ln))
    _walk(0, len(toks), ()); return spans
def _ts_mock_context(path: str, source: str) -> tuple[set[int], dict[int, list[tuple[int, int]]]]:
    toks, _ = tokenize_ts(source); m, is_ts = match_delims(toks), is_ts_path(path)
    _, _, det_spans, mock_spans = _collect_imports_and_mocks(toks, m, is_ts, posixpath.dirname(path.replace("\\", "/")))
    return {ln for s, e in det_spans for ln in range(s, e + 1)}, mock_spans
def _skip_fn_type(toks: list[Tok], q: int, e: int, m: dict[int, int], is_ts: bool) -> int:
    if not (is_ts and q < e and toks[q].val == ":"): return q
    st = q = q + 1
    while q < e and toks[q].val not in ("=", ";", ",") and not (q > st and toks[q].line > toks[q - 1].line and toks[q - 1].val not in (_CONT_OPS | {"|", "&"}) and toks[q].val not in (_CONT_OPS | {"|", "&"})): q = _step(toks, q, m, is_ts)
    return q
def _stmt_end(toks: list[Tok], start: int, e: int, m: dict[int, int], is_ts: bool, stop_comma: bool = False) -> int:
    k, st = start, ((";", "}", ",") if stop_comma else (";", "}"))
    while k < e and toks[k].val not in st and not (k > start and toks[k].line > toks[k - 1].line and toks[k - 1].val not in _CONT_OPS and toks[k].val not in _CONT_OPS): k = _step(toks, k, m, is_ts)
    return k
def _walk_decls(toks: list[Tok], i: int, e: int, m: dict[int, int], is_ts: bool) -> tuple[list[tuple[int, int, int, int]], int]:
    j, out = i + 1, []
    while j < e:
        if toks[j].kind == "id" and j + 1 < e and toks[j + 1].val in ("of", "in"): return [*out, (j, j, -1, j + 1)], max(i + 1, j + 1)
        a, b, q = (j, j, _skip_fn_type(toks, j + 1, e, m, is_ts)) if toks[j].kind == "id" else ((j, m[j], _skip_fn_type(toks, m[j] + 1, e, m, is_ts)) if toks[j].val in ("{", "[") and j in m and m[j] < e else (-1, -1, -1))
        if a < 0: break
        vs = q + 1 if q < e and toks[q].val == "=" else -1; ve = _stmt_end(toks, vs, e, m, is_ts, True) if vs >= 0 else q; out.append((a, b, vs, ve)); j = ve + 1
        if ve >= e or toks[ve].val != ",": return out, max(i + 1, ve + (ve < e and toks[ve].val == ";"))
    return out, max(i + 1, j)
def _skip_stmt_body(toks: list[Tok], k: int, e: int, m: dict[int, int], is_ts: bool) -> int:
    if k >= e or toks[k].val == "{": return m[k] + 1 if k < e and k in m and m[k] < e else e
    if toks[k].kind == "id" and _is_bare(toks, k):
        if (v := toks[k].val) in ("if", "for", "while", "switch", "with") and (p := k + 1 + (v == "for" and k + 1 < e and toks[k + 1].val == "await")) < e and toks[p].val == "(" and p in m and m[p] < e: nxt = _skip_stmt_body(toks, m[p] + 1, e, m, is_ts); return _skip_stmt_body(toks, nxt + 1, e, m, is_ts) if v == "if" and nxt < e and toks[nxt].kind == "id" and toks[nxt].val == "else" else nxt
        if v == "try": nxt = _skip_stmt_body(toks, k + 1, e, m, is_ts); nxt = _skip_stmt_body(toks, m[nxt + 1] + 1 if nxt + 1 < e and toks[nxt + 1].val == "(" and nxt + 1 in m and m[nxt + 1] < e else nxt + 1, e, m, is_ts) if nxt < e and toks[nxt].kind == "id" and toks[nxt].val == "catch" else nxt; return _skip_stmt_body(toks, nxt + 1, e, m, is_ts) if nxt < e and toks[nxt].kind == "id" and toks[nxt].val == "finally" else nxt
        if v == "do": nxt = _skip_stmt_body(toks, k + 1, e, m, is_ts); return ((q := m[nxt + 1] + 1) + (q < e and toks[q].val == ";")) if nxt < e and toks[nxt].kind == "id" and toks[nxt].val == "while" and nxt + 1 < e and toks[nxt + 1].val == "(" and nxt + 1 in m and m[nxt + 1] < e else nxt
        if v in ("else", "finally", "catch"): return _skip_stmt_body(toks, m[k + 1] + 1 if v == "catch" and k + 1 < e and toks[k + 1].val == "(" and k + 1 in m and m[k + 1] < e else k + 1, e, m, is_ts)
    se = _stmt_end(toks, k, e, m, is_ts); return max(k + 1, se + (se < e and toks[se].val == ";"))
def _has_early_exit(toks: list[Tok], s: int, e: int, m: dict[int, int], is_ts: bool) -> bool:
    k = s
    while k < e:
        if (cb := _extract_cb(toks, k, e, m, is_ts, True)) is not None and (k == s or toks[k - 1].val not in (".", "?.", "new")): k = cb[2]; continue
        if (t := toks[k]).kind == "id" and _is_bare(toks, k) and (t.val in _EARLY_EXIT_IDS or (t.val in ("break", "continue") and k + 1 < e and toks[k + 1].kind == "id" and toks[k + 1].line == t.line) or (t.val in ("process", "Deno") and k + 2 < e and toks[k + 1].val == "." and toks[k + 2].val == "exit") or (t.val in ("t", "ctx", "context", "test", "it", "this") and k + 2 < e and toks[k + 1].val == "." and toks[k + 2].val in _SKIP_PROP_CALLS)): return True
        k = cl[4] if t.kind == "id" and _is_bare(toks, k) and t.val == "class" and (cl := _parse_class(toks, k, e, m, is_ts)) else k + 1
    return False
def _assert_globals_mutated(toks: list[Tok], m: dict[int, int], is_ts: bool = False) -> bool:
    _da = lambda a, b: any(x.kind == "id" and x.val in _ASSERT_IDS and _is_bare(toks[a:b], j) and (a + j + 1 >= b or toks[a + j + 1].val != ":") for j, x in enumerate(toks[a:b]))
    for i, t in enumerate(toks):
        if t.val in ("{", "[") and i in m and m[i] + 1 < len(toks) and toks[m[i] + 1].val in (_ASSIGN_OPS | {"of", "in"}) and _da(i + 1, m[i]): return True
        if t.kind != "id": continue
        prev = toks[i - 1].val if i > 0 else ""
        if (t.val in ("eval", "with") and _is_bare(toks, i) and i + 1 < len(toks) and toks[i + 1].val == "(") or (t.val == "Function" and prev == "new") or (t.val in ("globalThis", "window", "global") and _is_bare(toks, i) and i + 1 < len(toks) and toks[i + 1].val in (".", "[")) or (t.val in _MUT_PROP_CALLS and i >= 2 and toks[i - 1].val == "." and toks[i - 2].val in ("Object", "Reflect")) or (t.val == "stubGlobal" and i >= 2 and toks[i - 1].val == "." and toks[i - 2].val in _MOCK_ROOTS) or (t.val == "assign" and i >= 2 and i + 1 < len(toks) and toks[i - 1].val == "." and toks[i - 2].val == "Object" and _is_bare(toks, i - 2) and toks[i + 1].val == "(" and i + 1 in m and any(x.kind == "id" and x.val in ("globalThis", "window", "global") for x in toks[i + 2 : m[i + 1]])) or (t.val in _ASSERT_IDS and ((prev == "as") or (_is_bare(toks, i) and (prev in ("function", "class", "const", "let", "var", "delete", "++", "--") or (i >= 2 and prev == "*" and toks[i - 2].val == "function") or (i + 1 < len(toks) and toks[i + 1].val in (_ASSIGN_OPS | {"++", "--"})) or (prev == "(" and i >= 2 and toks[i - 2].val in ("for", "await") and i + 1 < len(toks) and toks[i + 1].val in ("of", "in")))))) or (t.val in _ASSERT_IDS and i >= 1 and i + 2 < len(toks) and toks[i - 1].val == "." and toks[i + 1].val == "extend") or (t.val == "extend" and i >= 2 and toks[i - 1].val == "." and toks[i - 2].val == "expect") or (t.val in ("const", "let", "var") and _is_bare(toks, i) and any((a == b and toks[a].val in _ASSERT_IDS) or (a < b and _da(a + 1, b)) for a, b, _, _ in _walk_decls(toks, i, len(toks), m, is_ts)[0])): return True
    return False
def _file_mutated_names(toks: list[Tok], m: dict[int, int], is_ts: bool = False) -> set[str]:
    bad: set[str] = set(); c_ids: set[int] = set(); n, ci = len(toks), 0
    while ci < n: (ds, ci) = _walk_decls(toks, ci, n, m, is_ts) if toks[ci].kind == "id" and toks[ci].val == "const" and _is_bare(toks, ci) else ([], ci + 1); c_ids.update(a for a, b, vs, _ in ds if a == b and vs >= 0)
    for i, t in enumerate(toks):
        if t.val in ("{", "[") and i in m and m[i] + 1 < len(toks) and toks[m[i] + 1].val in _ASSIGN_OPS: bad.update(x.val for x in toks[i + 1 : m[i]] if x.kind == "id")
        if t.kind != "id" or not _is_bare(toks, i): continue
        prev, nxt_v = (toks[i - 1].val if i > 0 else ""), (toks[i + 1].val if i + 1 < len(toks) else "")
        if prev in ("delete", "++", "--", "let", "var") or (nxt_v in (_ASSIGN_OPS | {"++", "--"}) and not (i in c_ids and nxt_v == "=")) or (prev == "const" and nxt_v in ("of", "in")): bad.add(t.val)
        if t.val == "import" and i + 1 < len(toks) and toks[i + 1].val not in ("(", ".") and toks[i + 1].kind != "str":
            j = i + 1
            while j < len(toks) and toks[j].val not in (";", "from") and not (j > i + 1 and toks[j].line > toks[j - 1].line and toks[j - 1].val != ","): (bad.update(x.val for k, x in enumerate(toks[j + 1 : m[j]], j + 1) if x.kind == "id" and x.val != "type" and (k + 1 >= m[j] or toks[k + 1].val != "as")), (j := m[j] + 1)) if toks[j].val == "{" and j in m else ((bad.add(toks[j].val) if toks[j].kind == "id" and toks[j].val != "type" and (j + 1 >= len(toks) or toks[j + 1].val != "as") else None), (j := j + 1))
        elif t.val in ("let", "var") and i + 1 < len(toks) and toks[i + 1].val in ("{", "[") and i + 1 in m: bad.update(x.val for x in toks[i + 2 : m[i + 1]] if x.kind == "id")
    return bad
def _fn_param_specs(toks: list[Tok], s: int, e: int, m: dict[int, int], is_ts: bool) -> tuple:
    p = s + (s < e and toks[s].kind == "id" and toks[s].val == "async"); p += (2 if p + 1 < e and toks[p + 1].val == "*" else 1) if p < e and toks[p].kind == "id" and toks[p].val == "function" else 0; p += p < e and toks[p].kind == "id" and toks[p - 1].val in ("function", "*"); p = skip_generic(toks, p) if is_ts and p < e and toks[p].val == "<" else p
    if p < e and toks[p].kind == "id" and p + 1 < e and toks[p + 1].val == "=>": return ((toks[p].val, None),)
    if p >= e or toks[p].val != "(" or p not in m or m[p] >= e: return ()
    out: list = []
    for a, b in _arg_bounds(toks, p, m[p], m, is_ts):
        if a >= b or (is_ts and toks[a].kind == "id" and toks[a].val == "this" and (a + 1 == b or toks[a + 1].val == ":")): continue
        if toks[a].val == "...": break
        if toks[a].kind != "id": out.append(None); continue
        q = a + 1 + (is_ts and a + 1 < b and toks[a + 1].val == "?"); q += is_ts and q < b and toks[q].val == ":"
        while is_ts and q > a + 1 and q < b and toks[q].val != "=": q = _step(toks, q, m, is_ts)
        out.append((toks[a].val, tuple(toks[q + 1 : b]) if q < b and toks[q].val == "=" and q + 1 < b else None))
    return tuple(out)
def _bind_params(toks: list[Tok], pspecs: tuple, all_pn: frozenset[str], cargs: list[tuple[int, int]]) -> tuple:
    out: list = []; _ok = lambda d: not any(x.kind == "id" and x.val in all_pn for x in d)
    for idx, ps in enumerate(pspecs):
        if idx < len(cargs) and cargs[idx][0] < cargs[idx][1] and toks[cargs[idx][0]].val == "...": break
        if idx < len(cargs) and ps is not None and cargs[idx][0] < cargs[idx][1]: aa, ab = cargs[idx]; arg = toks[aa:ab]; (out.append((ps[0], ps[1])) if _ok(ps[1]) else None) if ps[1] is not None and _lit_val(arg) == ("undef", None) else out.append((ps[0], tuple(arg)))
        elif idx >= len(cargs) and ps is not None and ps[1] is not None and _ok(ps[1]): out.append((ps[0], ps[1]))
    return tuple(out)
def _collect_outer_helpers(toks: list[Tok], s: int, e: int, m: dict[int, int], is_ts: bool, parent: _H_TYPE | None = None, file_mut: set[str] | None = None, blocked: bool = False, suite_ps: tuple[str, ...] = ()) -> _H_TYPE:
    if blocked or (set(suite_ps) & _ASSERT_IDS): return {}
    out: _H_TYPE = {k: (None if k in suite_ps else v) for k, v in parent.items()} if parent else {}; mut = _file_mutated_names(toks, m, is_ts) if file_mut is None else file_mut; seen: dict[str, int] = {}; i = s
    def _reg(nm: str, ent: tuple[int, int, bool, int, tuple[str, ...]], psp: tuple) -> None: seen[nm] = seen.get(nm, 0) + 1; out[nm] = None if (nm in mut or nm in _ASSERT_IDS or seen[nm] > 1 or bool(set(ent[4]) & _ASSERT_IDS)) else (*ent, out, psp)
    while i < e:
        t = toks[i]; bare = t.kind == "id" and _is_bare(toks, i)
        if (tp := _parse_test_call(toks, i, m, is_ts)) is not None: i = tp[3]; continue
        if bare and t.val in ("beforeEach", "afterEach", "beforeAll", "afterAll") and i + 1 < e and toks[i + 1].val == "(" and i + 1 in m: i = m[i + 1] + 1; continue
        if bare and t.val == "class" and (cl := _parse_class(toks, i, e, m, is_ts)): (out.__setitem__(cl[0], None) if cl[0] else None); i = cl[4]; continue
        if bare and t.val in _CTRL_KW: i = _skip_stmt_body(toks, i, e, m, is_ts); continue
        if bare and (t.val == "function" or (t.val == "async" and i + 1 < e and toks[i + 1].val == "function")):
            is_a = t.val == "async"; fi = i + int(is_a); is_g = fi + 1 < e and toks[fi + 1].val == "*"; ni = fi + 1 + is_g
            if ni < e and toks[ni].kind == "id" and (cb := _extract_cb(toks, i, e, m, is_ts)): (out.__setitem__(toks[ni].val, None) if is_g else _reg(toks[ni].val, (cb[0], cb[1], is_a, -1, tuple(cb[3])), _fn_param_specs(toks, i, cb[2], m, is_ts))); i = cb[2]; continue
        if bare and t.val in ("const", "let", "var") and i + 1 < e:
            ds, i = _walk_decls(toks, i, e, m, is_ts)
            for a, b, vs, ve in ds: ([(seen.__setitem__(x.val, seen.get(x.val, 0) + 1), out.__setitem__(x.val, None)) for x in toks[a + 1 : b] if x.kind == "id"] if a < b else (_reg(nm, (cb[0], cb[1], cb[4], a, tuple(cb[3])), _fn_param_specs(toks, vs, ve, m, is_ts)) if (nm := toks[a].val) and (cb := _extract_cb(toks, vs, ve, m, is_ts, True) if t.val == "const" and vs >= 0 else None) and not ((aj := vs + (toks[vs].kind == "id" and toks[vs].val == "async")) + 1 < ve and toks[aj].val == "function" and toks[aj + 1].val == "*") else (seen.__setitem__(nm, seen.get(nm, 0) + 1), out.__setitem__(nm, None))))
            continue
        i = (m[i] + 1) if t.val in ("{", "(", "[") and i in m and m[i] < e else i + 1
    return out
def _non_suite_end(toks: list[Tok], i: int, e: int, m: dict[int, int], is_ts: bool) -> int | None:
    return _skip_stmt_body(toks, i, e, m, is_ts) if (t := toks[i]).kind == "id" and _is_bare(toks, i) and t.val in _CTRL_KW else ((m[i] + 1 if i in m and m[i] < e else e) if t.val == "{" else ((e if cb[0] < e and toks[cb[0]].val == "{" else cb[2]) if (cb := _extract_cb(toks, i, e, m, is_ts, True)) is not None and _is_bare(toks, i) else None))
def _lhs_end(toks: list[Tok], q: int, e: int, m: dict[int, int], is_ts: bool) -> int:
    while q < e and (toks[q].val in (".", "[") or (is_ts and toks[q].val == "!")): q = q + 2 if toks[q].val == "." and q + 1 < e and toks[q + 1].kind == "id" else (m[q] + 1 if toks[q].val == "[" and q in m and m[q] < e else (q + 1 if is_ts and toks[q].val == "!" else e))
    return q
def _skip_ts_targs(toks: list[Tok], k: int, e: int) -> int:
    if (g := skip_generic(toks, k)) > k and g <= e: return g
    d, bd, j = 1, 0, k + 1
    while j < e and d > 0:
        bd += ((t.val in "({[") - (t.val in ")}]")) if (t := toks[j]).kind == "punc" else 0
        if bd < 0 or (bd == 0 and t.val == ";"): return k
        d += ((1 if t.val == "<" else (-len(t.val) if t.val in (">", ">>", ">>>") else 0)) if bd == 0 and t.kind == "op" else 0); j += 1
    return j if d == 0 and bd == 0 and (j == e or toks[j].line > toks[j - 1].line) and skip_generic(toks[k:j], 0) == j - k else k
def _skip_ts_asserts(toks: list[Tok], pos: int, e: int, m: dict[int, int], is_ts: bool) -> int:
    while is_ts and 0 < pos < e and toks[pos].line == toks[pos - 1].line:
        if toks[pos].val == "!": pos += 1; continue
        if not (toks[pos].kind == "id" and toks[pos].val in ("as", "satisfies")): break
        if (k := pos + 1) < e and toks[k].kind == "id" and toks[k].val == "const": pos = k + 1; continue
        need = True
        while k < e and (toks[k].val in ("|", "&") or (need and toks[k].kind == "id" and toks[k].val in _RET_TYPE_KW) or (not need and toks[k].val == "=>" and toks[k - 1].val == ")") or need):
            if toks[k].val in ("|", "&") or (need and toks[k].kind == "id" and toks[k].val in _RET_TYPE_KW) or (not need and toks[k].val == "=>"): k, need = k + 1, True; continue
            if toks[k].kind in ("id", "str", "num", "tpl"):
                k += 1
                while k + 1 < e and toks[k].val == "." and toks[k].line == toks[k - 1].line and toks[k + 1].kind == "id": k += 2
                k = _skip_ts_targs(toks, k, e) if k < e and toks[k].val == "<" else k
            elif toks[k].val in ("{", "[", "(") and k in m and m[k] < e: k = m[k] + 1
            elif toks[k].val == "<" and (g := skip_generic(toks, k)) > k and g < e and toks[g].val == "(" and g in m and m[g] + 1 < e and toks[m[g] + 1].val == "=>": k = m[g] + 2; continue
            else: break
            while k < e and toks[k].val == "[" and toks[k].line == toks[k - 1].line and k in m and m[k] < e: k = m[k] + 1
            need = False
        if need: break
        pos = k
    return pos
def _unwrap_ts_init(toks: list[Tok], lo: int, hi: int, m: dict[int, int], is_ts: bool) -> tuple[int, int, int]:
    tail = -1
    while lo < hi and toks[lo].val == "(" and lo in m and m[lo] < hi and not (tail >= 0 and _skip_ts_asserts(toks, m[lo] + 1, hi, m, is_ts) != hi): tail, lo, hi = (_skip_ts_asserts(toks, m[lo] + 1, hi, m, is_ts) if tail < 0 else tail), lo + 1, m[lo]
    return lo, hi, tail
def _wrap_end(toks: list[Tok], pos: int, hi: int, tail: int, m: dict[int, int], is_ts: bool) -> int: return (tail if _skip_ts_asserts(toks, pos, hi, m, is_ts) == hi else -1) if tail >= 0 else _skip_ts_asserts(toks, pos, hi, m, is_ts)
def _ts_alias_id(toks: list[Tok], s: int, e: int, m: dict[int, int], is_ts: bool) -> str | None: lo, hi, tail = _unwrap_ts_init(toks, s, e, m, is_ts); return toks[lo].val if lo < hi and toks[lo].kind == "id" and _is_bare(toks, lo) and (ep := _wrap_end(toks, lo + 1, hi, tail, m, is_ts)) >= 0 and (ep >= e or toks[ep].val in (";", ",", "}") or (toks[ep].line > toks[ep - 1].line and toks[ep].kind == "id" and toks[ep].val not in ("in", "instanceof", "as", "satisfies", "extends"))) else None
def _local_bindings(toks: list[Tok], s: int, e: int, m: dict[int, int], init: tuple[str, ...] = (), is_ts: bool = False) -> tuple[set[str], set[str]]:
    out, bad, pmut, aliases, c_cnt, c_inits, i = set(init), set(init), set(), [], {}, set(), s
    while i < e:
        t = toks[i]; (bad.update(x.val for x in toks[i + 1 : m[i]] if x.kind == "id") if t.val in ("{", "[") and i in m and m[i] + 1 < e and toks[m[i] + 1].val in _ASSIGN_OPS else None)
        if t.kind == "id" and _is_bare(toks, i):
            prev = toks[i - 1].val if i > s else ""
            if i + 1 < e and t.val in ("const", "let", "var"): [((out.add(nm := toks[a].val), aliases.append((nm, src)) if vs >= 0 and (src := _ts_alias_id(toks, vs, e, m, is_ts)) else None, (c_cnt.__setitem__(nm, c_cnt.get(nm, 0) + 1), c_inits.add(a) if vs >= 0 else bad.add(nm)) if t.val == "const" else bad.add(nm)) if a == b else (out.update(nms := {x.val for x in toks[a + 1 : b] if x.kind == "id"}), bad.update(nms))) for a, b, vs, _ in _walk_decls(toks, i, e, m, is_ts)[0]]
            elif i + 1 < e and t.val in ("function", "class") and (ni := i + 1 + (t.val == "function" and toks[i + 1].val == "*")) < e and toks[ni].kind == "id": out.add(toks[ni].val); bad.add(toks[ni].val)
            elif i + 1 < e and t.val == "catch" and toks[i + 1].val == "(" and i + 1 in m: nms = {x.val for x in toks[i + 2 : m[i + 1]] if x.kind == "id"}; out.update(nms); bad.update(nms)
            q = _lhs_end(toks, i + 1, e, m, is_ts); (aliases.append((t.val, src)) if q < e and toks[q].val == "=" and q == i + 1 and (src := _ts_alias_id(toks, q + 1, e, m, is_ts)) else None); (bad.add(t.val), pmut.add(t.val) if (prev == "delete" and i + 1 < e and toks[i + 1].val in (".", "[")) or (q > i + 1 and q < e and toks[q].val in (_ASSIGN_OPS | {"++", "--"})) else None) if prev in ("delete", "++", "--") or (q < e and toks[q].val in (_ASSIGN_OPS | {"++", "--"}) and not (q == i + 1 and i in c_inits and toks[q].val == "=")) else None
        i += 1
    while (nxt := {src for dst, src in aliases if dst in pmut and src not in pmut}): pmut.update(nxt); bad.update(nxt)
    bad.update(nm for nm, cnt in c_cnt.items() if cnt > 1); return out, bad
def _eval_helper_asserts(toks: list[Tok], s: int, e: int, m: dict[int, int], is_ts: bool, helpers: _H_TYPE, hdr_idx: int, is_test: bool, is_async_fn: bool, cb_params: tuple[str, ...], seen: frozenset[tuple[int, int]] = frozenset(), deliv: bool = True, spans: list | None = None, frames: tuple = ()) -> tuple[int, int, int, int]:
    if not helpers or s >= e or ((ls := _local_bindings(toks, s, e, m, cb_params, is_ts))[0] & _ASSERT_IDS): return (0, 0, 0, 0)
    shadow, bad_const = ls; real_n = mock_n = throws_n = taut_n = 0; i = s; is_concise = s > 0 and toks[s - 1].val == "=>"; pend: dict[str, list] = {}
    def _add_c(c: tuple[int, int, int, int], sp: tuple | None = None) -> None: nonlocal real_n, mock_n, throws_n, taut_n; real_n += c[0]; mock_n += c[1]; throws_n += c[2]; taut_n += c[3]; (spans.append(sp) if spans is not None and sp is not None else None)
    _clean_end = lambda pos: pos >= e or toks[pos].val == ";" or (toks[pos].line > toks[pos - 1].line and toks[pos].kind == "id" and toks[pos].val not in ("in", "instanceof", "as", "satisfies", "extends"))
    _add_h = lambda ent, nd, fr: (_add_c(_eval_helper_asserts(toks, ent[0], ent[1], m, is_ts, ent[5], hdr_idx, False, ent[2], ent[4], seen | {(ent[0], ent[1])}, nd, spans, (*frames, fr) if spans is not None else ())) if not (ent[2] and not nd) else None)
    def _credit(pos: int, hi: int, tail: int, had_aw: bool, is_ret: bool, bnm: str | None = None) -> int:
        if pos >= hi or toks[pos].kind != "id" or not _is_bare(toks, pos) or (op := skip_generic(toks, pos + 1) if is_ts and pos + 1 < hi and toks[pos + 1].val == "<" else pos + 1) >= hi or toks[op].val != "(" or op not in m or m[op] >= hi or (ep := _wrap_end(toks, m[op] + 1, hi, tail, m, is_ts)) < 0: return -1
        nm, nd = toks[pos].val, (is_async_fn and had_aw) or (is_ret and deliv)
        if (ep < e and toks[ep].val in _STOP_AFTER_CALL) or nm in shadow or (ent := helpers.get(nm)) is None or ent[3] >= hdr_idx or (ent[0], ent[1]) in seen: return -1
        fr = (s, e, pos, _bind_params(toks, ent[6], frozenset(ent[4]), _arg_bounds(toks, op, m[op], m, is_ts))) if spans is not None else ()
        if bnm is not None and not nd and not had_aw and _clean_end(ep): pend[bnm] = ["h", ent, False, fr]; return ep
        _add_h(ent, nd, fr); return ep
    while i < e:
        while i < e and toks[i].val == ";": i += 1
        if i >= e or (t := toks[i]).val == "}": break
        bare = t.kind == "id" and _is_bare(toks, i)
        if bare and i + 1 < e and toks[i + 1].val == ":": i += 2; continue
        if bare and t.val in ("function", "class") and ((cb := _extract_cb(toks, i, e, m, is_ts)) is not None or (t.val == "class" and (cl := _parse_class(toks, i, e, m, is_ts)))): i = cb[2] if cb is not None else cl[4]; continue
        if (bare and t.val in _CTRL_KW) or (t.val == "{" and i in m and m[i] < e):
            nxt = _skip_stmt_body(toks, i, e, m, is_ts) if bare else m[i] + 1
            if _has_early_exit(toks, i + (not bare), nxt - (not bare), m, is_ts): break
            i = nxt; continue
        if bare and (t.val in ("throw", "yield", "break", "continue") or (t.val in ("process", "Deno") and i + 2 < e and toks[i + 1].val == "." and toks[i + 2].val == "exit") or (t.val in ("t", "ctx", "context", "test", "it", "this") and i + 2 < e and toks[i + 1].val == "." and toks[i + 2].val in _SKIP_PROP_CALLS)): break
        is_ret, p, bind_nm = (True, i + 1, None) if bare and t.val == "return" else (is_concise and i == s, i, None)
        if is_ret and t.val == "return" and (p >= e or toks[p].line != t.line): break
        if not is_ret and bare:
            if t.val in ("const", "let", "var") and i + 1 < e and (q := i + 2 if toks[i + 1].kind == "id" else (m[i + 1] + 1 if toks[i + 1].val in ("{", "[") and i + 1 in m else -1)) > 0 and (q := _skip_fn_type(toks, q, e, m, is_ts)) < e and toks[q].val == "=": p, bind_nm = q + 1, (toks[i + 1].val if t.val == "const" and toks[i + 1].kind == "id" and toks[i + 1].val not in bad_const else None)
            elif (q := _lhs_end(toks, i + 1, e, m, is_ts)) < e and toks[q].val == "=" and not _has_early_exit(toks, i, q, m, is_ts): p = q + 1
        had_aw = p < e and toks[p].kind == "id" and toks[p].val == "await" and _is_bare(toks, p); p, hi, tail = _unwrap_ts_init(toks, p + int(had_aw), e, m, is_ts)
        if not had_aw and p < hi and toks[p].kind == "id" and toks[p].val == "await" and _is_bare(toks, p) and ((t2 := _unwrap_ts_init(toks, p + 1, hi, m, is_ts))[2] < 0 or _skip_ts_asserts(toks, t2[2], hi, m, is_ts) == hi): had_aw, p, hi = True, t2[0], t2[1]
        if (nxt := _credit(p, hi, tail, had_aw, is_ret, bind_nm)) > 0: i = e if is_ret else nxt + (nxt < e and toks[nxt].val == ";"); continue
        if p < hi and toks[p].kind == "id" and _is_bare(toks, p) and toks[p].val in pend and (ep := _wrap_end(toks, p + 1, hi, tail, m, is_ts)) >= 0 and _clean_end(ep):
            slot = pend[toks[p].val]; ((None if slot[2] else (slot.__setitem__(2, True), _add_h(slot[1], True, slot[3]) if slot[0] == "h" else _add_c(slot[1], slot[3]))) if (is_async_fn and had_aw) or (is_ret and deliv) else (pend.__setitem__(bind_nm, slot) if bind_nm is not None and not is_ret and not had_aw else None)); i = e if is_ret else max(i + 1, ep + (ep < e and toks[ep].val == ";")); continue
        if not is_test and p < hi and toks[p].kind == "id" and toks[p].val == "expect" and _is_bare(toks, p) and p + 1 < hi and toks[p + 1].val != "." and (j := skip_generic(toks, p + 1) if is_ts and toks[p + 1].val == "<" else p + 1) < hi and toks[j].val == "(" and j in m and m[j] < hi:
            actual, k, neg, is_rej, is_res, ok = toks[j + 1 : m[j]], m[j] + 1, False, False, False, False
            while k + 1 < hi and toks[k].val == "." and toks[k + 1].kind == "id":
                if (prop := toks[k + 1].val) in ("not", "resolves", "rejects"): neg ^= (prop == "not"); is_rej |= (prop == "rejects" and not neg); is_res |= (prop == "resolves" and not neg); k += 2; continue
                if k + 2 < hi and toks[k + 2].val == "(" and k + 2 in m and m[k + 2] < hi:
                    margs, ep, ok = split_args(toks, k + 2, m[k + 2], m, is_ts=is_ts), _wrap_end(toks, m[k + 2] + 1, hi, tail, m, is_ts), True
                    if ep >= 0 and (ep >= e or toks[ep].val not in _STOP_AFTER_CALL): is_m = prop in _MOCK_MATCHERS or _is_mock_expr(actual); is_h = (not is_m) and _is_hollow_expect(actual, prop, margs, neg); is_th = prop in ("toThrow", "toThrowError", "toThrowErrorMatchingSnapshot", "toThrowErrorMatchingInlineSnapshot") and not neg; cnt, sp = (int((not is_m) and (not is_h) and (not is_th)), int(is_m), int(is_rej or is_th), int((prop not in _MOCK_MATCHERS) and is_h)), (p, s, e, frames); (_add_c(cnt, sp) if (not (is_rej or is_res) or (is_async_fn and had_aw) or (is_ret and deliv)) else (pend.__setitem__(bind_nm, ["c", cnt, False, sp]) if bind_nm is not None and not had_aw and _clean_end(ep) else None))
                    i = (ep + (ep < e and toks[ep].val == ";")) if ep >= 0 else m[k + 2] + 1; break
                k += 2
            if is_ret or ok:
                if is_ret: break
                continue
        elif not is_test and p < hi and toks[p].kind == "id" and toks[p].val == "assert" and _is_bare(toks, p):
            if p + 1 < hi and toks[p + 1].val == "(" and p + 1 in m and m[p + 1] < hi: args, ep = split_args(toks, p + 1, m[p + 1], m, is_ts=is_ts), _wrap_end(toks, m[p + 1] + 1, hi, tail, m, is_ts); (is_m := _is_mock_expr(args[0]), is_h := (not is_m) and bool((la := _lit_val(args[0])) and _is_truthy(la)), _add_c((int(not is_m and not is_h), int(is_m), 0, int(is_h)), (p, s, e, frames))) if args and ep >= 0 and (ep >= e or toks[ep].val not in _STOP_AFTER_CALL) else None; i = e if is_ret else ((ep + (ep < e and toks[ep].val == ";")) if ep >= 0 else m[p + 1] + 1); continue
            if p + 3 < hi and toks[p + 1].val == "." and toks[p + 2].kind == "id" and toks[p + 3].val == "(" and p + 3 in m and m[p + 3] < hi:
                meth, args, ep = toks[p + 2].val, split_args(toks, p + 3, m[p + 3], m, is_ts=is_ts), _wrap_end(toks, m[p + 3] + 1, hi, tail, m, is_ts)
                if ep >= 0 and (ep >= e or toks[ep].val not in _STOP_AFTER_CALL): is_th = meth in ("throws", "rejects"); is_m = any(_is_mock_expr(a) for a in args[:2]); is_h = (not is_m) and ((meth == "ok" and bool(args) and bool((la := _lit_val(args[0])) and _is_truthy(la))) or (meth in _ASSERT_EQ and len(args) >= 2 and _is_hollow_eq(args[0], args[1]))); cnt, sp = (int(not is_m and not is_h and not is_th), int(is_m), int(is_th), int(is_h)), (p, s, e, frames); (_add_c(cnt, sp) if (meth not in ("rejects", "doesNotReject") or (is_async_fn and had_aw) or (is_ret and deliv)) else (pend.__setitem__(bind_nm, ["c", cnt, False, sp]) if bind_nm is not None and not had_aw and _clean_end(ep) else None))
                i = e if is_ret else ((ep + (ep < e and toks[ep].val == ";")) if ep >= 0 else m[p + 3] + 1); continue
        if is_ret: break
        se = _stmt_end(toks, i, e, m, is_ts); i = e if _has_early_exit(toks, i, se, m, is_ts) else max(i + 1, se + (se < e and toks[se].val == ";"))
    seen_s: set[int] = set(); [(_add_h(sl[1], False, sl[3]) if sl[0] == "h" else None) for sl in pend.values() if not sl[2] and id(sl) not in seen_s and seen_s.add(id(sl)) is None]; return (real_n, mock_n, throws_n, taut_n)
def _norm_toks(toks: list[Tok], s: int, e: int) -> tuple[tuple[str, str], ...]: return tuple((t.kind, t.val) for t in toks[max(0, s):min(len(toks), e)])
def _paren_ctrl(toks: list[Tok], k: int, e: int, m: dict[int, int]) -> int: p = k + 1 + (toks[k].val == "for" and k + 1 < e and toks[k + 1].val == "await"); return m[p] if p < e and toks[p].val == "(" and p in m and m[p] < e else -1
def _is_barrier_call(toks: list[Tok], k: int, e: int) -> bool: return toks[k].kind == "id" and _is_bare(toks, k) and k + 2 < e and toks[k + 1].val in (".", "?.") and (v := toks[k].val) != "" and (prop := toks[k + 2].val) != "" and ((v in ("process", "Deno") and prop == "exit") or (v in _BARRIER_FAIL_ROOTS and prop in _BARRIER_PROP_CALLS) or (v in ("assert", "expect") and (prop == "fail" or (v == "expect" and prop == "unreachable"))))
def _has_call_barrier(toks: list[Tok], s: int, e: int) -> bool: return any(_is_barrier_call(toks, k, e) for k in range(s, e))
def _stmt_barriers(toks: list[Tok], s: int, e: int, m: dict[int, int], is_ts: bool, in_loop_sw: bool, allow_return: bool = True, allow_throw: bool = True) -> bool:
    k = s
    while k < e:
        t, bare = toks[k], toks[k].kind == "id" and _is_bare(toks, k)
        if bare and t.val == "class" and (cl := _parse_class(toks, k, e, m, is_ts)): k = cl[4]; continue
        if (cb := _extract_cb(toks, k, e, m, is_ts, True)) is not None and (k == s or toks[k - 1].val not in (".", "?.", "new")):
            if _has_call_barrier(toks, cb[0], cb[1]): return True
            k = cb[2]; continue
        if t.val == "{" and k > s and k in m and m[k] < e and toks[k - 1].val in ("=", "return", ",", "("):
            if _has_call_barrier(toks, k + 1, m[k]): return True
            k = m[k] + 1; continue
        if bare and t.val == "do": be_d = _skip_stmt_body(toks, k + 1, e, m, is_ts); has_w = be_d < e and toks[be_d].kind == "id" and toks[be_d].val == "while" and (cp := _paren_ctrl(toks, be_d, e, m)) >= 0; return True if _stmt_barriers(toks, k + 1, be_d, m, is_ts, False, allow_return, allow_throw) or (has_w and _has_call_barrier(toks, be_d, cp + 1)) else _stmt_barriers(toks, cp + 1 if has_w else be_d, e, m, is_ts, in_loop_sw, allow_return, allow_throw)
        if bare and t.val in ("for", "while", "switch") and (cp := _paren_ctrl(toks, k, e, m)) >= 0: be_l = m[cp + 1] + 1 if t.val == "switch" and cp + 1 < e and toks[cp + 1].val == "{" and cp + 1 in m else _skip_stmt_body(toks, cp + 1, e, m, is_ts); return True if _has_call_barrier(toks, k, cp + 1) or _stmt_barriers(toks, cp + 1, be_l, m, is_ts, False, allow_return, allow_throw) else _stmt_barriers(toks, be_l, e, m, is_ts, in_loop_sw, allow_return, allow_throw)
        if bare and t.val == "try" and k + 1 < e and toks[k + 1].val == "{" and k + 1 in m and m[k + 1] < e: cur = m[k + 1] + 1; res = _stmt_barriers(toks, k + 2, m[k + 1], m, is_ts, in_loop_sw, allow_return, False if (cur < e and toks[cur].kind == "id" and toks[cur].val == "catch") else allow_throw); return True if res else any(_stmt_barriers(toks, p + 1, m[p], m, is_ts, in_loop_sw, allow_return, allow_throw) for kw in ("catch", "finally") if cur < e and toks[cur].kind == "id" and toks[cur].val == kw and (p := m[cur + 1] + 1 if kw == "catch" and cur + 1 < e and toks[cur + 1].val == "(" and cur + 1 in m and m[cur + 1] < e else cur + 1) < e and toks[p].val == "{" and p in m and m[p] < e and not (cur := m[p] + 1) == -1) or _stmt_barriers(toks, cur, e, m, is_ts, in_loop_sw, allow_return, allow_throw)
        if (bare and ((allow_return and t.val == "return") or (allow_throw and t.val == "throw") or (t.val in ("break", "continue") and (in_loop_sw or (k + 1 < e and toks[k + 1].kind == "id" and toks[k + 1].line == t.line))))) or _is_barrier_call(toks, k, e): return True
        k += 1
    return False
def _hook_call_end(toks: list[Tok], idx: int, e: int, m: dict[int, int]) -> int: return m[idx + 1] if toks[idx].kind == "id" and toks[idx].val in _HOOK_NAMES and (_is_bare(toks, idx) or (idx >= 2 and toks[idx - 1].val == "." and toks[idx - 2].val in ("test", "suite"))) and idx + 1 < e and toks[idx + 1].val == "(" and idx + 1 in m and m[idx + 1] < e else -1
def _dotted_end(toks: list[Tok], k: int, e: int, m: dict[int, int] | None = None) -> tuple[str, int]:
    p, parts = k, [toks[k].val]
    while p + 1 < e:
        o = 1 if toks[p + 1].val == "[" else (2 if toks[p + 1].val == "?." and p + 2 < e and toks[p + 2].val == "[" else 0)
        if p + 2 < e and toks[p + 1].val in (".", "?.") and toks[p + 2].kind == "id": parts.append(toks[p + 2].val); p += 2
        elif m is not None and toks[p + 1].val == "!" and (p + 2 == e or toks[p + 2].val in (".", "?.", "[", "(")): p += 1
        elif o and p + o + 2 < e and toks[p + o + 1].kind == "str" and toks[p + o + 2].val == "]" and (sv := unquote_str(toks[p + o + 1])): parts.append(sv); p += o + 2
        elif m is not None and o and p + o in m and m[p + o] < e: parts.append("[]"); p = m[p + o]
        else: break
    return ".".join(parts), p
def _call_open(toks: list[Tok], kp: int, e: int, m: dict[int, int], is_ts: bool) -> int: q = skip_generic(toks, kp + 1) if is_ts and kp + 1 < e and toks[kp + 1].val == "<" else kp + 1; q += q + 1 < e and toks[q].val == "?." and toks[q + 1].val == "("; return q if q < e and toks[q].val == "(" and q in m and m[q] < e else -1
def _pat_names(toks: list[Tok], a: int, b: int, m: dict[int, int], is_ts: bool) -> list[str]: return [] if (a := a + (a < b and toks[a].val == "...")) >= b else ([nm for pa, pb in _arg_bounds(toks, a, m[a], m, is_ts) for q in (pa + (pa < pb and toks[pa].val == "..."),) for nm in _pat_names(toks, q + 2 if toks[a].val == "{" and q + 1 < pb and toks[q + 1].val == ":" else q, pb, m, is_ts)] if toks[a].val in ("{", "[") and a in m and m[a] < b else ([toks[a].val] if toks[a].kind == "id" else []))
def _cb_params(toks: list[Tok], s: int, e: int, m: dict[int, int], is_ts: bool) -> tuple[tuple[frozenset[str], ...], int]:
    p = s + (s < e and toks[s].kind == "id" and toks[s].val == "async"); p += (2 if p + 1 < e and toks[p + 1].val == "*" else 1) if p < e and toks[p].kind == "id" and toks[p].val == "function" else 0; p += p < e and toks[p].kind == "id" and toks[p - 1].val in ("function", "*"); p = skip_generic(toks, p) if is_ts and p < e and toks[p].val == "<" else p
    if p < e and toks[p].kind == "id" and p + 1 < e and toks[p + 1].val == "=>": return (frozenset({toks[p].val}),), -1
    if p >= e or toks[p].val != "(" or p not in m or m[p] >= e: return (), -1
    groups, ri = [], -1; [(ri := len(groups), groups.append(frozenset(_pat_names(toks, a + 1, b, m, is_ts)))) if toks[a].val == "..." and ri < 0 else (groups.append(frozenset(_pat_names(toks, a, b, m, is_ts))) if ri < 0 else None) for a, b in _arg_bounds(toks, p, m[p], m, is_ts) if a < b and not (is_ts and toks[a].kind == "id" and toks[a].val == "this" and (a + 1 == b or toks[a + 1].val == ":"))]; return tuple(groups), ri
def _add_rhs_cals(toks: list[Tok], vs: int, ve: int, m: dict[int, int], is_ts: bool, nm: str, out: list[tuple], env: dict | None = None, rsid: object = 0, owner: tuple | None = None) -> None:
    vv, hi, _ev = vs, ve, (lambda x: env.get(x, -1) if env is not None else 0)
    while vv < hi:
        if (cb := _extract_cb(toks, vv, hi, m, is_ts, True)) is not None: pg, ri = _cb_params(toks, vv, hi, m, is_ts); out.append((nm, (cb[0], cb[1], pg, ri, env, owner if toks[vv + (toks[vv].kind == "id" and toks[vv].val == "async")].val == "function" else None))); return
        if not (toks[vv].val == "(" and vv in m and m[vv] < hi and (m[vv] + 1 == hi or (is_ts and toks[m[vv] + 1].val in ("as", "satisfies")))): break
        vv, hi = vv + 1, m[vv]
    (_collect_obj_fns(toks, vv, m[vv], m, is_ts, nm, out, env, rsid) if vv < hi and toks[vv].val == "{" and vv in m and m[vv] <= hi else (out.append((nm, (_ev(cn), cn))) if vv < hi and (cn := _new_rhs(toks, vv, hi, m, is_ts)) else ((out.append((nm, (_ev((b := ref[0][:-5]).split(".", 1)[0]), b, tuple(_syms_in(toks, a, ab, env or {}) | ({owner} if owner is not None and any(toks[j].val == "this" and _is_bare(toks, j) for j in range(a, ab)) else set()) for a, ab in _arg_bounds(toks, op, m[op], m, is_ts))))) if ref[0].endswith(".bind") and (op := _call_open(toks, ref[1], hi, m, is_ts)) >= 0 and (m[op] + 1 == hi or (m[op] + 1 < hi and is_ts and toks[m[op] + 1].val in ("as", "satisfies"))) else (out.append((nm, (_ev(ref[0].split(".", 1)[0]), ref[0]))) if ref[1] + 1 == hi or (ref[1] + 1 < hi and is_ts and toks[ref[1] + 1].val in ("as", "satisfies")) else None)) if vv < hi and toks[vv].kind == "id" and (ref := _dotted_end(toks, vv, hi, m)) is not None else None)))
def _collect_obj_fns(toks: list[Tok], ob: int, cb: int, m: dict[int, int], is_ts: bool, pfx: str, out: list[tuple], env: dict | None = None, rsid: object = 0) -> None:
    for pa, pb in _arg_bounds(toks, ob, cb, m, is_ts):
        pk = pa
        while pk < pb and toks[pk].val in ("async", "*", "get", "set") and pk + 1 < pb and toks[pk + 1].val not in (":", "(", ",", "}"): pk += 1
        if not (nm := toks[pk].val if pk < pb and toks[pk].kind == "id" else (unquote_str(toks[pk]) or "" if pk < pb and toks[pk].kind == "str" else "")): continue
        key, own = f"{pfx}.{nm}", (rsid, pfx)
        if pk + 1 == pb: (out.append((key, (env.get(nm, -1) if env is not None else 0, nm))) if toks[pk].kind == "id" else None)
        elif toks[pk + 1].val == ":": _add_rhs_cals(toks, pk + 2, pb, m, is_ts, key, out, env, rsid, own)
        elif (op := _call_open(toks, pk, pb, m, is_ts)) >= 0: bk = m[op] + 1 + (is_ts and m[op] + 1 < pb and toks[m[op] + 1].val == ":"); [bk := _step(toks, bk, m, is_ts) for _ in range(pb) if is_ts and bk > m[op] + 1 and bk < pb and not (toks[bk].val == "{" and toks[bk - 1].val not in (":", "|", "&", "=>", "<", "(", ","))]; ((out.append((key, (bk + 1, m[bk], *_cb_params(toks, pk + 1, m[op] + 1, m, is_ts), env, own)))) if bk < pb and toks[bk].val == "{" and bk in m and m[bk] < pb else None)
def _fn_decl_name_idx(toks: list[Tok], i: int, e: int) -> int: ni = i + 1 + (toks[i].val == "async"); ni += ni < e and toks[ni].val == "*"; return ni if toks[i].kind == "id" and _is_bare(toks, i) and (toks[i].val == "function" or (toks[i].val == "async" and i + 1 < e and toks[i + 1].val == "function")) and ni < e and toks[ni].kind == "id" else -1
def _collect_scope_fns(toks: list[Tok], s: int, e: int, m: dict[int, int], is_ts: bool, parent: dict[str, list[tuple[int, int]]] | None = None) -> dict[str, list[tuple[int, int]]]:
    out: dict[str, list[tuple[int, int]]] = {k: list(v) for k, v in parent.items()} if parent else {}; i = s
    while i < e:
        if (tp := _parse_test_call(toks, i, m, is_ts)) is not None: i = tp[3]; continue
        if (hcp := _hook_call_end(toks, i, e, m)) >= 0: i = hcp + 1; continue
        t, bare = toks[i], toks[i].kind == "id" and _is_bare(toks, i)
        if bare and t.val == "class" and (cl := _parse_class(toks, i, e, m, is_ts)): i = cl[4]; continue
        if (ni := _fn_decl_name_idx(toks, i, e)) >= 0 and (cb := _extract_cb(toks, i, e, m, is_ts)): out.setdefault(toks[ni].val, []).append((cb[0], cb[1])); i = cb[2]; continue
        if bare and t.val in ("const", "let", "var") and i + 1 < e: ds, i = _walk_decls(toks, i, e, m, is_ts); [(nm := toks[a].val, out.setdefault(nm, []).append((cb[0], cb[1])) if (cb := _extract_cb(toks, vs, ve, m, is_ts, True)) is not None else (out.setdefault(nm, []).extend(out[toks[vs].val]) if vs + 1 == ve and toks[vs].kind == "id" and toks[vs].val in out else ((items := [], _collect_obj_fns(toks, vs, m[vs], m, is_ts, nm, items), [out.setdefault(ki, []).extend([(sp[0], sp[1])] if len(sp) == 6 else out.get(sp[1], ())) for ki, sp in items]) if toks[vs].val == "{" and vs in m and m[vs] <= ve else None))) for a, b, vs, ve in ds if a == b and vs >= 0]; continue
        i = cb[2] if (bare and i + 1 < e and toks[i + 1].val == "=" and (cb := _extract_cb(toks, i + 2, e, m, is_ts, True)) and out.setdefault(t.val, []).append((cb[0], cb[1])) is None) else i + 1
    return out
def _body_barriers(toks: list[Tok], bs: int, be: int, m: dict[int, int], is_ts: bool, fns: dict[str, list[tuple[int, int]]], seen: frozenset[tuple[str, int, int]] = frozenset()) -> tuple: direct = _stmt_barriers(toks, bs, be, m, is_ts, False, allow_return=False); subs = [(key, sub) for k in range(bs, be) if toks[k].kind == "id" and _is_bare(toks, k) for key in (_dotted_end(toks, k, be)[0],) for fbs, fbe in fns.get(key, ()) if (key, fbs, fbe) not in seen and (sub := _body_barriers(toks, fbs, fbe, m, is_ts, fns, seen | {(key, fbs, fbe)}))]; return (_norm_toks(toks, bs, be), tuple(subs)) if direct or subs else ()
def _collect_hook_barriers(toks: list[Tok], s: int, e: int, m: dict[int, int], is_ts: bool, fns: dict[str, list[tuple[int, int]]]) -> tuple:
    out, idx = [], s
    while idx < e:
        if (tp := _parse_test_call(toks, idx, m, is_ts)) is not None: idx = tp[3]
        elif (hcp := _hook_call_end(toks, idx, e, m)) >= 0: ((a0 := args[0][0], b0 := args[0][1], (out.append(("cb", bb)) if (bb := _body_barriers(toks, cb[0], cb[1], m, is_ts, fns)) else None) if (cb := _extract_cb(toks, a0, b0, m, is_ts)) is not None else (out.append(("ref", _norm_toks(toks, a0, b0))), out.extend(("fn", key, bb) for k in range(a0, b0) if toks[k].kind == "id" and _is_bare(toks, k) for key in (_dotted_end(toks, k, b0)[0],) for fbs, fbe in fns.get(key, ()) if (bb := _body_barriers(toks, fbs, fbe, m, is_ts, fns, frozenset({(key, fbs, fbe)})))))) if (args := _arg_bounds(toks, idx + 1, hcp, m, is_ts)) else None); idx = hcp + 1
        else: idx = (m[idx] + 1) if toks[idx].val in ("{", "(", "[") and idx in m and m[idx] < e else idx + 1
    return tuple(out)
def _split_switch_clauses(toks: list[Tok], ob: int, cb: int, m: dict[int, int], is_ts: bool) -> list[tuple[tuple[tuple[str, str], ...], int, int]]:
    raw, k = [], ob + 1
    while k < cb:
        if toks[k].val in ("{", "(", "[") and k in m and m[k] < cb: k = m[k] + 1; continue
        if toks[k].kind == "id" and _is_bare(toks, k) and toks[k].val in ("case", "default"): q, td = k + 1, 0; [(td := td + (toks[q].val == "?") - (toks[q].val == ":" and td > 0), q := _step(toks, q, m, is_ts)) for _ in range(cb - k) if q < cb and not (td == 0 and toks[q].val == ":")]; (raw.append((k, _norm_toks(toks, k, q + 1), q + 1)) if q < cb and toks[q].val == ":" else None); k = q + 1 if q < cb and toks[q].val == ":" else k + 1; continue
        k += 1
    return [(hdr, bs_c, raw[ci + 1][0] if ci + 1 < len(raw) else cb) for ci, (_, hdr, bs_c) in enumerate(raw)]
def _extract_ctrl_ids(obj: object, out: set[str]) -> None: (out.update(val for idx, (knd, val) in enumerate(obj) if knd == "id" and val not in _JS_NON_VAR_IDS and (idx == 0 or obj[idx - 1][1] not in (".", "?."))) if all(isinstance(x, tuple) and len(x) == 2 and isinstance(x[0], str) for x in obj) else [_extract_ctrl_ids(item, out) for item in obj]) if isinstance(obj, tuple) else None
def _bare_ids(toks: list[Tok], s: int, e: int, extra_skip: frozenset[str] = frozenset()) -> set[str]: skip = _JS_NON_VAR_IDS | extra_skip; return {toks[k].val for k in range(max(0, s), min(len(toks), e)) if toks[k].kind == "id" and _is_bare(toks, k) and toks[k].val not in skip and not (k + 1 < e and toks[k + 1].val == ":" and k > s and toks[k - 1].val in ("{", ","))}
def _header_ctrl_ids(toks: list[Tok], s: int, e: int, out: set[str], cb_params: tuple[str, ...] = ()) -> None: out.update(_bare_ids(toks, s + (s < e and toks[s].val in (_TEST_ROOTS | _SUITE_ROOTS)), e, frozenset(cb_params)))
def _scope_locals(toks: list[Tok], s: int, e: int, m: dict[int, int], is_ts: bool, is_fn: bool = True) -> set[str]:
    names: set[str] = set()
    def _w(a: int, b: int, lex: bool) -> None:
        i = a
        while i < b:
            t, bare = toks[i], toks[i].kind == "id" and _is_bare(toks, i)
            if bare and t.val in ("const", "let", "var"): ds, nxt = _walk_decls(toks, i, b, m, is_ts); ((lex or t.val == "var") and [names.update(_pat_names(toks, da, db + 1, m, is_ts)) for da, db, _, _ in ds]); i = max(i + 1, nxt)
            elif (ni := _fn_decl_name_idx(toks, i, b)) >= 0 and (cb := _extract_cb(toks, i, b, m, is_ts)): (names.add(toks[ni].val) if lex else None); i = cb[2]
            elif bare and t.val == "class" and (cl := _parse_class(toks, i, b, m, is_ts)): (names.add(cl[0]) if lex and cl[0] else None); i = cl[4]
            elif (cb := _extract_cb(toks, i, b, m, is_ts, True)) is not None and (i == a or toks[i - 1].val not in (".", "?.", "new")): i = cb[2]
            elif is_fn and t.val == "{" and i in m and m[i] < b and not (i > a and toks[i - 1].val in ("=", "return", ",", "?", "&&", "||", "??")): _w(i + 1, m[i], False); i = m[i] + 1
            else: i = m[i] + 1 if t.val in ("{", "(", "[") and i in m and m[i] < b else i + 1
    _w(s, e, True); return names
def _syms_in(toks: list[Tok], s: int, e: int, env: dict) -> set[tuple]: return {(env.get(nm, -1), nm) for nm in _bare_ids(toks, s, e)}
def _scan_mut_env(toks: list[Tok], s: int, e: int, m: dict[int, int], is_ts: bool, names: set[tuple], mut_fns: set[tuple], mut_params: dict[tuple, set], fn_defs: dict[tuple, list], env: dict, owner: tuple | None = None, pmap: dict[tuple, set] | None = None) -> tuple[bool, set[tuple], set]:
    matched, new_n, hit_p, pm, ns = False, set(), set(), (dict(pmap) if pmap else {}), set(names)
    def _mark(sym: tuple) -> None: nonlocal matched; matched |= sym in ns; hit_p.update(pm.get(sym, ()))
    def _prop_alias(a: int, b: int, vs: int, ve: int, ev: dict) -> None:
        lo, hi, tail = _unwrap_ts_init(toks, vs, ve, m, is_ts)
        if not (lo < hi and toks[lo].kind == "id" and _wrap_end(toks, (ref := _dotted_end(toks, lo, hi, m))[1] + 1, hi, tail, m, is_ts) == ve): return
        rt = ref[0].split(".", 1)[0]; rs = owner if rt == "this" and owner is not None else (ev.get(rt, -1), rt); [((pm.__setitem__(ls, pm.get(ls, set()) | pm[rs]) if rs in pm else None), ((new_n.add(ls), ns.add(ls)) if rs in ns else None)) for nm in _pat_names(toks, a, b, m, is_ts) for ls in ((ev.get(nm, -1), nm),)]
    def _walk(a: int, b: int, ev: dict) -> None:
        nonlocal matched; k = a
        while k < b:
            tk = toks[k]
            if tk.val in ("{", "[") and k in m and m[k] + 1 < b and toks[m[k] + 1].val in (_ASSIGN_OPS | {"of", "in"}): se = _stmt_end(toks, m[k] + 2, b, m, is_ts); [_mark((ev.get(nm, -1), nm)) for nm in _bare_ids(toks, k + 1, m[k])]; new_n.update(_syms_in(toks, m[k] + 2, se, ev)); (_prop_alias(k, m[k] + 1, m[k] + 2, m[k - 1] if k > a and toks[k - 1].val == "(" and k - 1 in m and m[k - 1] < se else se, ev) if toks[m[k] + 1].val == "=" else None); k = m[k] + 1; continue
            if tk.val == "{" and k in m and m[k] < b: _walk(k + 1, m[k], {**ev, **{nm: ("b", k) for nm in _scope_locals(toks, k + 1, m[k], m, is_ts, False)}}); k = m[k] + 1; continue
            if (cb := _extract_cb(toks, k, b, m, is_ts, True)) is not None and (k == a or toks[k - 1].val not in (".", "?.", "new")): _walk(cb[0], cb[1], {**ev, **{nm: ("f", cb[0]) for nm in {nm for g in _cb_params(toks, k, b, m, is_ts)[0] for nm in g} | _scope_locals(toks, cb[0], cb[1], m, is_ts)}}); k = cb[2]; continue
            if tk.kind == "id" and _is_bare(toks, k):
                if tk.val == "catch" and k + 1 < b and toks[k + 1].val == "(" and k + 1 in m and (ce := m[k + 1] + 1) < b and toks[ce].val == "{" and ce in m and m[ce] < b: _walk(ce + 1, m[ce], {**ev, **{nm: ("b", ce) for nm in set(_pat_names(toks, k + 2, m[k + 1], m, is_ts)) | _scope_locals(toks, ce + 1, m[ce], m, is_ts, False)}}); k = m[ce] + 1; continue
                if tk.val == "for" and (cp := _paren_ctrl(toks, k, b, m)) >= 0 and (oi := next((j for j in range(k + 2, cp) if toks[j].kind == "id" and toks[j].val in ("of", "in")), -1)) > 0: is_lex = toks[k + 2].val in ("const", "let"); ((not is_lex) and [_mark((ev.get(nm, -1), nm)) for nm in _bare_ids(toks, k + 2, oi)]); new_n.update(_syms_in(toks, oi + 1, cp, ev)); be_f = _skip_stmt_body(toks, cp + 1, b, m, is_ts); _walk(cp + 1, be_f, {**ev, **{nm: ("b", k) for nm in _bare_ids(toks, k + 2, oi)}} if is_lex else ev); k = be_f; continue
                if tk.val in ("const", "let", "var") and k + 1 < b: ds, nxt = _walk_decls(toks, k, b, m, is_ts); [((_prop_alias(da, db + 1, vs, ve, ev), _walk(vs, ve, ev)) if vs >= 0 else None) for da, db, vs, ve in ds]; k = max(k + 1, nxt); continue
                sym, q = (owner if tk.val == "this" and owner is not None else (ev.get(tk.val, -1), tk.val)), _lhs_end(toks, k + 1, b, m, is_ts)
                if (q < b and toks[q].val in (_ASSIGN_OPS | {"++", "--"})) or (k > a and toks[k - 1].val in ("++", "--", "delete")): _mark(sym); (new_n.update(_syms_in(toks, q + 1, _stmt_end(toks, q + 1, b, m, is_ts), ev)) if q < b and toks[q].val in _ASSIGN_OPS else None)
                key, kp = _dotted_end(toks, k, b, m); fk = (sym[0], f"{sym[1]}.{key[len(tk.val) + 1:]}" if "." in key else sym[1])
                if (op := _call_open(toks, kp, b, m, is_ts)) >= 0:
                    is_ca, ab = key.endswith((".call", ".apply")) and "." in fk[1], _arg_bounds(toks, op, m[op], m, is_ts); base_fk = (fk[0], fk[1].rsplit(".", 1)[0]) if is_ca else fk
                    if base_fk in mut_fns: matched = True
                    elif base_fk in fn_defs or base_fk in mut_params: mp, cab = mut_params.get(base_fk, set()), (ab[1:] if is_ca else ab); (((is_ca and ab and "this" in mp) and [_mark(sy) for sy in _syms_in(toks, ab[0][0], ab[0][1], ev)]), (((not is_ca) and tk.val == "this" and owner is not None and "this" in mp) and _mark(owner)), [([_mark(sy) for sy in _syms_in(toks, ab[1][0], ab[1][1], ev)] if is_ca and key.endswith(".apply") and len(ab) >= 2 else ([_mark(sy) for aa, abe in cab[pi[1]:] for sy in _syms_in(toks, aa, abe, ev)] if isinstance(pi, tuple) else ([_mark(sy) for sy in _syms_in(toks, cab[pi][0], cab[pi][1], ev)] if isinstance(pi, int) and pi < len(cab) else None))) for pi in mp if pi != "this"])
                    elif "." in fk[1] and not (tk.val in ("Object", "Reflect") and fk[1].split(".", 1)[1] in (_MUT_PROP_CALLS | {"assign", "deleteProperty"})): _mark(sym); ((is_ca and ab) and [_mark(sy) for sy in _syms_in(toks, ab[0][0], ab[0][1], ev)])
                    if tk.val in ("Object", "Reflect") and k + 3 < b and toks[k + 1].val == "." and toks[k + 2].val in (_MUT_PROP_CALLS | {"assign", "deleteProperty"}) and ab: [_mark(sy) for sy in _syms_in(toks, ab[0][0], ab[0][1], ev)]; new_n.update(_syms_in(toks, ab[0][1], m[op], ev))
            k += 1
    _walk(s, e, env); return matched, new_n, hit_p
def _collect_dep_barriers(toks: list[Tok], scopes: tuple[tuple[int, int, tuple[str, ...]], ...], m: dict[int, int], is_ts: bool, init_syms: tuple[tuple[int, frozenset[str]], ...], skip_tests_except_last: bool = True) -> tuple:
    if not any(ns for _, ns in init_syms): return ()
    stmts, envs, cur_env = [], [], {}
    for sp_idx, (sp_s, sp_e, sp_ps) in enumerate(scopes):
        cur_env = {**cur_env, **{nm: ("s", sp_idx) for nm in set(sp_ps) | _scope_locals(toks, sp_s, sp_e, m, is_ts)}}; envs.append(cur_env); cur, i = [], sp_s
        while i < sp_e:
            while i < sp_e and toks[i].val == ";": i += 1
            if i < sp_e: i = tp[3] if (not skip_tests_except_last or sp_idx < len(scopes) - 1) and (tp := _parse_test_call(toks, i, m, is_ts)) is not None else (cur.append((i, se)) or se if (se := min(sp_e, max(i + 1, _skip_stmt_body(toks, i, sp_e, m, is_ts)))) else sp_e)
        stmts.append(cur)
    names, fn_defs, aliases = {(envs[min(dp, len(envs) - 1)].get(nm, -1), nm) for dp, ns in init_syms for nm in ns}, {}, []
    for sp_idx, cur in enumerate(stmts):
        ev = envs[sp_idx]
        for st_s, st_e in cur:
            hd = st_s + (st_s < st_e and toks[st_s].kind == "id" and toks[st_s].val == "export"); hd += hd < st_e and toks[hd].kind == "id" and toks[hd].val == "default"; cals: list[tuple] = []
            if hd >= st_e or toks[hd].kind != "id" or not _is_bare(toks, hd): continue
            if toks[hd].val in ("const", "let", "var"): [(_add_rhs_cals(toks, vs, ve, m, is_ts, toks[a].val, cals, ev, ev.get(toks[a].val, -1)) if a == b and vs >= 0 else (cals.extend((toks[pa + 2].val if pa + 2 < pb and toks[pa + 1].val == ":" and toks[pa + 2].kind == "id" else toks[pa].val, (ev.get(ref[0].split(".", 1)[0], -1), f"{ref[0]}.{toks[pa].val}")) for pa, pb in _arg_bounds(toks, a, b, m, is_ts) if pa < pb and toks[pa].kind == "id") if a < b and toks[a].val == "{" and vs >= 0 and toks[vs].kind == "id" and ((ref := _dotted_end(toks, vs, ve))[1] + 1 == ve or (ref[1] + 1 < ve and is_ts and toks[ref[1] + 1].val in ("as", "satisfies"))) else None)) for a, b, vs, ve in _walk_decls(toks, hd, st_e, m, is_ts)[0]]
            elif (ni := _fn_decl_name_idx(toks, hd, st_e)) >= 0 and (cb := _extract_cb(toks, hd, st_e, m, is_ts)) is not None: pg, ri = _cb_params(toks, hd, st_e, m, is_ts); cals.append((toks[ni].val, (cb[0], cb[1], pg, ri, ev, None)))
            elif toks[hd].val == "class" and (cl := _parse_class(toks, hd, st_e, m, is_ts)) and cl[0]: cs = ev.get(cl[0], -1); cals.extend((f"{cl[0]}.{mn}", (mbs, mbe, tuple(frozenset({p}) for p in mps), -1, ev, (cs, cl[0]))) for mn, mbs, mbe, _, mps in _class_members(toks, cl[2], cl[3], m, is_ts))
            elif (q := _lhs_end(toks, hd + 1, st_e, m, is_ts)) < st_e and toks[q].val == "=": lhs = _dotted_end(toks, hd, q)[0]; _add_rhs_cals(toks, q + 1, _stmt_end(toks, q + 1, st_e, m, is_ts), m, is_ts, lhs, cals, ev, ev.get(lhs.split(".", 1)[0], -1))
            [(fn_defs.setdefault(fk, []).append(tgt) if len(tgt) == 6 else aliases.append((fk, tgt))) for cnm, tgt in cals for fk in ((ev.get(cnm.split(".", 1)[0], -1), cnm),)]
    mut_fns, mut_params, hit = set(), {}, set()
    for _ in range(10):
        prev = (len(names), len(mut_fns), sum(len(v) for v in mut_params.values()), len(hit))
        for fk, defs in list(fn_defs.items()):
            for fbs, fbe, pg, ri, fev, own in defs:
                ok, nn, hp = _scan_mut_env(toks, fbs, fbe, m, is_ts, names, mut_fns, mut_params, fn_defs, {**fev, **{nm: ("f", fbs) for nm in {nm for g in pg for nm in g} | _scope_locals(toks, fbs, fbe, m, is_ts)}}, own, {**({own: {"this"}} if own is not None else {}), **{(("f", fbs), nm): {pi} for pi, g in enumerate(pg) for nm in g}})
                ((ok and (mut_fns.add(fk) or names.add((fk[0], fk[1].split(".", 1)[0])) or names.update(nn))), (hp and mut_params.setdefault(fk, set()).update("this" if p == "this" else (p if ri < 0 or p < ri else ("rest", ri)) for p in hp)))
        for dst, raw in aliases: src, ba, drt, pfx = (raw[:2], raw[2] if len(raw) == 3 else None, (dst[0], dst[1].split(".", 1)[0]), f"{raw[1]}."); ((src in mut_fns) and (mut_fns.add(dst) or names.add(drt))); (((mut_params.setdefault(dst, set()).update(mut_params[src])) if ba is None else [((mut_fns.add(dst) or names.add(drt)) if (ba and (ba[0] & names)) else None) if p == "this" else (((mut_fns.add(dst) or names.add(drt)) if (ba[1 + p] & names) else None) if 1 + p < len(ba) else mut_params.setdefault(dst, set()).add(p - max(0, len(ba) - 1))) if isinstance(p, int) else (((mut_fns.add(dst) or names.add(drt)) if any(g & names for g in ba[1 + p[1]:]) else None), mut_params.setdefault(dst, set()).add(("rest", max(0, p[1] - max(0, len(ba) - 1))))) for p in mut_params[src]]) if src in mut_params else None); ((ba is None and src in fn_defs and dst not in fn_defs) and fn_defs.__setitem__(dst, fn_defs[src])); ((ba is None and "." not in dst[1] and "." not in src[1] and src in names) and names.add(dst)); [mut_fns.add((dst[0], f"{dst[1]}.{mf[1][len(pfx):]}")) or names.add(drt) for mf in list(mut_fns) if ba is None and mf[0] == src[0] and mf[1].startswith(pfx)]; [mut_params.setdefault((dst[0], f"{dst[1]}.{pf[1][len(pfx):]}"), set()).update(pv) for pf, pv in list(mut_params.items()) if ba is None and pf[0] == src[0] and pf[1].startswith(pfx)]; [fn_defs.setdefault((dst[0], f"{dst[1]}.{dfk[1][len(pfx):]}"), dfv) for dfk, dfv in list(fn_defs.items()) if ba is None and dfk[0] == src[0] and dfk[1].startswith(pfx)]
        for sp_idx, cur in enumerate(stmts):
            ev = envs[sp_idx]
            for st_s, st_e in cur: hd = st_s + (st_s < st_e and toks[st_s].kind == "id" and toks[st_s].val == "export"); hd += hd < st_e and toks[hd].kind == "id" and toks[hd].val == "default"; ok = False; ([((ok := True), (names.update(_syms_in(toks, vs, ve, ev)) if vs >= 0 else None)) for da, db, vs, ve in _walk_decls(toks, hd, st_e, m, is_ts)[0] if any((ev.get(nm, -1), nm) in names for nm in _pat_names(toks, da, db + 1, m, is_ts))] if hd < st_e and toks[hd].kind == "id" and _is_bare(toks, hd) and toks[hd].val in ("const", "let", "var") else None); ((ok := True, names.update(_syms_in(toks, ni + 1, st_e, ev))) if hd < st_e and (ni := _fn_decl_name_idx(toks, hd, st_e)) >= 0 and (ev.get(toks[ni].val, -1), toks[ni].val) in names else ((ok := True, names.update(_syms_in(toks, hd + 2, st_e, ev))) if hd + 1 < st_e and toks[hd].kind == "id" and toks[hd].val == "class" and _is_bare(toks, hd) and toks[hd + 1].kind == "id" and (ev.get(toks[hd + 1].val, -1), toks[hd + 1].val) in names else None)); sm, nn, _ = _scan_mut_env(toks, st_s, st_e, m, is_ts, names, mut_fns, mut_params, fn_defs, ev); ((ok or sm) and (hit.add((sp_idx, st_s, st_e)) or names.update(nn)))
        if (len(names), len(mut_fns), sum(len(v) for v in mut_params.values()), len(hit)) == prev: break
    return tuple(tuple(_norm_toks(toks, st_s, st_e) for st_s, st_e in cur if (sp_idx, st_s, st_e) in hit) for sp_idx, cur in enumerate(stmts))
def _direct_hollow_contexts(toks: list[Tok], bs: int, be: int, m: dict[int, int], is_ts: bool, targets: set[int], suite_ctx: tuple, hdr_ctx: tuple, scope_stack: tuple[tuple[int, int, tuple[str, ...]], ...], test_ps: tuple[str, ...], hdr_syms: tuple[tuple[int, frozenset[str]], ...], fns: dict[str, list[tuple[int, int]]]) -> dict[int, tuple]:
    out: dict[int, tuple] = {}
    if not targets: return out
    has_tgt, test_fns = (lambda a, b: any(a <= t < b for t in targets)), _collect_scope_fns(toks, bs, be, m, is_ts, fns)
    def _walk_stmts(s: int, e: int, ctrl: tuple, barriers: tuple, in_loop_sw: bool) -> None:
        cur_b, i = list(barriers), s
        def _finish(st_s: int, st_e: int, body_s: int, body_e: int, frame: tuple, inner_loop: bool) -> int:
            (has_tgt(body_s, body_e) and _walk_stmts(body_s, body_e, (*ctrl, frame), tuple(cur_b), inner_loop))
            if _stmt_barriers(toks, st_s, st_e, m, is_ts, in_loop_sw): cur_b.append(_norm_toks(toks, st_s, st_e))
            elif (fn_bs := [bb for k in range(st_s, st_e) if toks[k].kind == "id" and _is_bare(toks, k) and k + 1 < st_e and toks[k + 1].val in ("(", ".") for key in (_dotted_end(toks, k, st_e)[0],) for fbs, fbe in test_fns.get(key, ()) if (bb := _body_barriers(toks, fbs, fbe, m, is_ts, test_fns, frozenset({(key, fbs, fbe)})))]): cur_b.append((_norm_toks(toks, st_s, st_e), tuple(fn_bs)))
            return max(st_s + 1, st_e)
        while i < e and has_tgt(i, e):
            while i < e and toks[i].val == ";": i += 1
            if i >= e: break
            t, bare = toks[i], toks[i].kind == "id" and _is_bare(toks, i)
            if bare and t.val == "class" and (cl := _parse_class(toks, i, e, m, is_ts)): i = cl[4]; continue
            if _fn_decl_name_idx(toks, i, e) >= 0 and (cb := _extract_cb(toks, i, e, m, is_ts)): (cur_b.append(_norm_toks(toks, i, cb[2])) if _has_call_barrier(toks, cb[0], cb[1]) else None); i = cb[2]; continue
            if bare and t.val in ("const", "let", "var") and i + 1 < e and toks[i + 1].kind == "id":
                q = i + 2 + (is_ts and i + 2 < e and toks[i + 2].val == ":")
                while is_ts and q > i + 2 and q < e and toks[q].val not in ("=", ";", ","): q = _step(toks, q, m, is_ts)
                if q + 1 < e and toks[q].val == "=" and toks[q + 1].kind == "id" and toks[q + 1].val == "class" and (cl := _parse_class(toks, q + 1, e, m, is_ts, toks[i + 1].val)): i = cl[4]; continue
                if q + 1 < e and toks[q].val == "=" and (cb := _extract_cb(toks, q + 1, e, m, is_ts, True)): (cur_b.append(_norm_toks(toks, i, cb[2])) if _has_call_barrier(toks, cb[0], cb[1]) else None); i = cb[2]; continue
            if t.val == "{" and i in m and m[i] < e: i = _finish(i, m[i] + 1, i + 1, m[i], ("blk",), in_loop_sw); continue
            if bare and t.val == "if" and (cp := _paren_ctrl(toks, i, e, m)) >= 0:
                chain_conds, cur, stmt_end = [], i, i
                while cur < e and (cp_c := _paren_ctrl(toks, cur, e, m)) >= 0:
                    chain_conds.append(_norm_toks(toks, cur + 1, cp_c + 1)); [out.__setitem__(tgt, ((*ctrl, ("if_cond", tuple(chain_conds))), tuple(cur_b), _norm_toks(toks, cur, tgt))) for tgt in sorted(ti for ti in targets if cur + 1 <= ti < cp_c + 1)]; then_e = _skip_stmt_body(toks, cp_c + 1, e, m, is_ts); (_walk_stmts(cp_c + 1, then_e, (*ctrl, ("if" if len(chain_conds) == 1 else "elif", tuple(chain_conds))), tuple(cur_b), in_loop_sw) if has_tgt(cp_c + 1, then_e) else None); stmt_end = then_e
                    if then_e < e and toks[then_e].kind == "id" and toks[then_e].val == "else" and (nxt := then_e + 1) < e and toks[nxt].kind == "id" and toks[nxt].val == "if" and _paren_ctrl(toks, nxt, e, m) >= 0: cur = nxt; continue
                    if then_e < e and toks[then_e].kind == "id" and toks[then_e].val == "else": else_e = _skip_stmt_body(toks, then_e + 1, e, m, is_ts); (_walk_stmts(then_e + 1, else_e, (*ctrl, ("else", tuple(chain_conds))), tuple(cur_b), in_loop_sw) if has_tgt(then_e + 1, else_e) else None); stmt_end = else_e
                    break
                i = _finish(i, stmt_end, 0, 0, (), in_loop_sw); continue
            if bare and t.val in ("for", "while", "with") and (cp := _paren_ctrl(toks, i, e, m)) >= 0: hdr_norm = _norm_toks(toks, i, cp + 1); [out.__setitem__(tgt, ((*ctrl, (f"{t.val}_cond", hdr_norm)), tuple(cur_b), _norm_toks(toks, i, tgt))) for tgt in sorted(ti for ti in targets if i + 1 <= ti < cp + 1)]; body_e = _skip_stmt_body(toks, cp + 1, e, m, is_ts); i = _finish(i, body_e, cp + 1, body_e, (t.val, hdr_norm), in_loop_sw if t.val == "with" else True); continue
            if bare and t.val == "do": body_e = _skip_stmt_body(toks, i + 1, e, m, is_ts); has_w = body_e < e and toks[body_e].kind == "id" and toks[body_e].val == "while" and (cp := _paren_ctrl(toks, body_e, e, m)) >= 0; hdr_norm, stmt_end = (_norm_toks(toks, body_e, cp + 1), cp + 1 + (cp + 1 < e and toks[cp + 1].val == ";")) if has_w else ((), body_e); i = _finish(i, stmt_end, i + 1, body_e, ("do", hdr_norm), True); continue
            if bare and t.val == "switch" and (cp := _paren_ctrl(toks, i, e, m)) >= 0 and cp + 1 < e and toks[cp + 1].val == "{" and cp + 1 in m and m[cp + 1] < e: sw_hdr, cb_i, seen_cl = _norm_toks(toks, i, cp + 1), m[cp + 1], []; [(seen_cl.append((ch_norm, _stmt_barriers(toks, cbs, cbe, m, is_ts, True))), (_walk_stmts(cbs, cbe, (*ctrl, ("switch", sw_hdr, tuple(seen_cl[:-1]), ch_norm)), tuple(cur_b), True) if has_tgt(cbs, cbe) else None)) for ch_norm, cbs, cbe in _split_switch_clauses(toks, cp + 1, cb_i, m, is_ts)]; i = _finish(i, cb_i + 1, 0, 0, (), in_loop_sw); continue
            if bare and t.val == "try" and i + 1 < e and toks[i + 1].val == "{" and i + 1 in m and m[i + 1] < e: tb_s, tb_e, cur = i + 2, m[i + 1], m[i + 1] + 1; (_walk_stmts(tb_s, tb_e, (*ctrl, ("try",)), tuple(cur_b), in_loop_sw) if has_tgt(tb_s, tb_e) else None); [((_walk_stmts(p + 1, m[p], (*ctrl, ("catch", _norm_toks(toks, cur, p), _norm_toks(toks, tb_s, tb_e)) if kw == "catch" else ("finally",)), tuple(cur_b), in_loop_sw) if has_tgt(p + 1, m[p]) else None), (cur := m[p] + 1)) for kw in ("catch", "finally") if cur < e and toks[cur].kind == "id" and toks[cur].val == kw and (p := m[cur + 1] + 1 if kw == "catch" and cur + 1 < e and toks[cur + 1].val == "(" and cur + 1 in m and m[cur + 1] < e else cur + 1) < e and toks[p].val == "{" and p in m and m[p] < e]; i = _finish(i, cur, 0, 0, (), in_loop_sw); continue
            if bare and i + 1 < e and toks[i + 1].val == ":": body_e = _skip_stmt_body(toks, i + 2, e, m, is_ts); i = _finish(i, body_e, i + 2, body_e, ("label", t.val), True); continue
            se = _stmt_end(toks, i, e, m, is_ts); stmt_e, k = max(i + 1, se + (se < e and toks[se].val == ";")), i
            while has_tgt(i, stmt_e) and k < stmt_e:
                if (cb := _extract_cb(toks, k, stmt_e, m, is_ts, True)) is not None and (k == i or toks[k - 1].val not in (".", "?.", "new")): (_walk_stmts(cb[0], cb[1], (*ctrl, ("cb", _norm_toks(toks, i, cb[0]))), tuple(cur_b), False) if has_tgt(cb[0], cb[1]) else None); k = cb[2]; continue
                (out.__setitem__(k, (ctrl, tuple(cur_b), _norm_toks(toks, i, k))) if k in targets else None); k += 1
            i = _finish(i, stmt_e, 0, 0, (), in_loop_sw)
    _walk_stmts(bs, be, (), (), False)
    return {tgt: (suite_ctx, hdr_ctx, ctrl, barriers, stmt_pfx, _collect_dep_barriers(toks, (*scope_stack, (bs, tgt, test_ps)), m, is_ts, (*hdr_syms, (len(scope_stack), frozenset(cids))))) for tgt, (ctrl, barriers, stmt_pfx) in out.items() if (cids := set()) is not None and (_extract_ctrl_ids((ctrl, barriers, stmt_pfx), cids) is None)}
def _ctrl_wrap_hdr(toks: list[Tok], idx: int, ne: int, m: dict[int, int]) -> tuple[tuple[str, str], ...]: return _norm_toks(toks, idx, cp + 1) if toks[idx].val in ("if", "for", "while", "switch", "with") and (cp := _paren_ctrl(toks, idx, ne, m)) >= 0 else (("id", toks[idx].val),)
def _scan_ts_theater_with_sites(path: str, source: str) -> tuple[list[Finding], dict[int, tuple[int, int]], dict[int, object]]:
    toks, comments = tokenize_ts(source); m, is_ts, sut_stem = match_delims(toks), is_ts_path(path), norm_mod_stem(path); findings, reasoned, only_reasoned = scan_ts_allows(path, comments); local_imports, mocked, _, _ = _collect_imports_and_mocks(toks, m, is_ts, posixpath.dirname(path.replace("\\", "/"))); mocked_local, emitted_sut, site_spans, site_ctxs = {key for _, spec, key, _ in mocked if spec.startswith(_LOCAL_PREF) and key}, set(), {}, {}
    for ln, spec, key, stem in mocked:
        if spec.startswith(_LOCAL_PREF) and len(sut_stem) >= 3 and stem == sut_stem: emitted_sut.add(key); (None if _is_allowed(ln, reasoned, only_reasoned) else findings.append(Finding(RuleId.SUT_MOCKING, Severity.ERROR, path, ln, f"mocks test target '{spec}'", "<module>")))
    if local_imports and local_imports <= mocked_local and local_imports != emitted_sut and not _is_allowed((last_ln := max(ln for ln, spec, key, _ in mocked if spec.startswith(_LOCAL_PREF) and key in local_imports)), reasoned, only_reasoned): findings.append(Finding(RuleId.SUT_MOCKING, Severity.ERROR, path, last_ln, f"all local imports mocked ({len(local_imports)}/{len(local_imports)})", "<module>"))
    blk_h = _assert_globals_mutated(toks, m, is_ts); fmut = set() if blk_h else _file_mutated_names(toks, m, is_ts); top_h = _collect_outer_helpers(toks, 0, len(toks), m, is_ts, None, fmut, blk_h); top_fns = _collect_scope_fns(toks, 0, len(toks), m, is_ts); top_hooks = _collect_hook_barriers(toks, 0, len(toks), m, is_ts, top_fns); top_cids: set[str] = set(); [_extract_ctrl_ids(h[1:], top_cids) for h in top_hooks if h[0] != "ref"]; top_suite_ctx = (("module_hooks", top_hooks),)
    def _walk(s: int, e: int, prefix: tuple[str, ...], allowed: bool, outer_h: _H_TYPE, suite_ctx: tuple, scope_stack: tuple[tuple[int, int, tuple[str, ...]], ...], hdr_syms: tuple[tuple[int, frozenset[str]], ...], cur_fns: dict[str, list[tuple[int, int]]]) -> None:
        idx = s
        while idx < e:
            if (parsed := _parse_test_call(toks, idx, m, is_ts)) is None:
                if (t_tok := toks[idx]).kind == "id" and _is_bare(toks, idx) and t_tok.val in _CTRL_KW and (ne := _non_suite_end(toks, idx, e, m, is_ts)) is not None: whdr = _ctrl_wrap_hdr(toks, idx, ne, m); wcids: set[str] = set(); _extract_ctrl_ids(whdr, wcids); _walk(idx + 1, ne, prefix, allowed, {}, (*suite_ctx, ("wrap", whdr)), scope_stack, (*hdr_syms, (len(scope_stack) - 1, frozenset(wcids))), cur_fns); idx = ne
                elif outer_h and (ne := _non_suite_end(toks, idx, e, m, is_ts)) is not None: _walk(idx + 1, ne, prefix, allowed, {}, suite_ctx, scope_stack, hdr_syms, cur_fns); idx = ne
                else: idx += 1
                continue
            hdr_idx, (kind, name, (bs, be), nxt, (ia, ps)) = idx, parsed; hdr_ln, hdr_ok, idx = toks[idx].line, allowed or _is_allowed(toks[idx].line, reasoned, only_reasoned), nxt; shdr = (_norm_toks(toks, hdr_idx, bs), _norm_toks(toks, be, nxt)); scids: set[str] = set(); _header_ctrl_ids(toks, hdr_idx, bs, scids, ps); _header_ctrl_ids(toks, be, nxt, scids, ps); next_syms = (*hdr_syms, (len(scope_stack) - 1, frozenset(scids)))
            if kind == "suite": sfns = _collect_scope_fns(toks, bs, be, m, is_ts, cur_fns); shooks = _collect_hook_barriers(toks, bs, be, m, is_ts, sfns); hc: set[str] = set(); [_extract_ctrl_ids(h[1:], hc) for h in shooks if h[0] != "ref"]; _walk(bs, be, (*prefix, name), hdr_ok, _collect_outer_helpers(toks, bs, be, m, is_ts, outer_h, fmut, blk_h, ps), (*suite_ctx, ("suite", shdr, shooks)), (*scope_stack, (bs, be, ps)), (*next_syms, (len(scope_stack), frozenset(hc))), sfns); continue
            if not hdr_ok:
                qname, hollow_spans, hollow_starts = " > ".join((*prefix, name)), [], []; mock_n, real_n, hollow = _analyze_body(toks, bs, be, m, is_ts, hollow_spans=hollow_spans, hollow_starts=hollow_starts); er, em, eth, _ = _eval_helper_asserts(toks, bs, be, m, is_ts, outer_h, hdr_idx, True, ia, ps); mock_n += em; real_n += er + eth; non_direct_ctx = (suite_ctx, shdr, _collect_dep_barriers(toks, scope_stack, m, is_ts, next_syms, skip_tests_except_last=False))
                (findings.append(mf := Finding(RuleId.MOCK_ONLY_THEATER, Severity.ERROR, path, hdr_ln, f"mock_asserts={mock_n} real_asserts=0", qname)) or site_ctxs.__setitem__(id(mf), non_direct_ctx)) if mock_n > 0 and real_n == 0 else None
                targets = {hst for hst in hollow_starts if hst is not None}; dctx = _direct_hollow_contexts(toks, bs, be, m, is_ts, targets, suite_ctx, shdr, scope_stack, ps, next_syms, cur_fns) if targets else {}
                [(findings.append(hf := Finding(RuleId.HOLLOW_ASSERTION, Severity.ERROR, path, hln, "hollow constant or tautological assertion", qname)) or (site_spans.__setitem__(id(hf), hsp) or site_ctxs.__setitem__(id(hf), dctx[hst]) if hsp is not None and hst is not None and hst in dctx else site_ctxs.__setitem__(id(hf), non_direct_ctx))) for hln, hsp, hst in zip(hollow, hollow_spans, hollow_starts) if not _is_allowed(hln, reasoned, only_reasoned)]
    _walk(0, len(toks), (), False, top_h, top_suite_ctx, ((0, len(toks), ()),), ((0, frozenset(top_cids)),), top_fns); return findings, site_spans, site_ctxs
def scan_ts_theater(path: str, source: str) -> list[Finding]:
    """Flag mock-only theater, hollow assertions, SUT mocks, and unreasoned allows in TS/JS tests."""
    return _scan_ts_theater_with_sites(path, source)[0]
