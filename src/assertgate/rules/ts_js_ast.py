"""Deterministic TS/JS/JSX/TSX rules for mock theater, hollow asserts, and SUT mocks."""
from __future__ import annotations
import posixpath
from assertgate.models import Finding, RuleId, Severity
from assertgate.rules.ts_js_lexer import Tok, _SRC_EXT_RE, is_ts_path, match_delims, norm_mod_stem, scan_ts_allows, skip_generic, split_args, tokenize_ts, unquote_str
_TEST_ROOTS, _SUITE_ROOTS = frozenset({"it", "test"}), frozenset({"describe", "suite"})
_TEST_MODS = frozenset({"only", "skip", "concurrent", "sequential", "fails", "each", "for", "runIf", "skipIf", "todo"})
_SUITE_MODS, _CALL_MODS = _TEST_MODS | {"parallel", "serial"}, frozenset({"each", "for", "runIf", "skipIf"})
_MOCK_MATCHERS = frozenset({"toHaveBeenCalled", "toHaveBeenCalledTimes", "toHaveBeenCalledWith", "toHaveBeenCalledOnce", "toHaveBeenCalledExactlyOnceWith", "toHaveBeenCalledLastWith", "toHaveBeenNthCalledWith", "toHaveBeenCalledBefore", "toHaveBeenCalledAfter", "toHaveReturned", "toHaveReturnedTimes", "toHaveReturnedWith", "toHaveLastReturnedWith", "toHaveNthReturnedWith", "toBeCalled", "toBeCalledTimes", "toBeCalledWith", "lastCalledWith", "nthCalledWith"})
_SINON_CALLS = frozenset({"called", "calledOnce", "calledTwice", "calledThrice", "notCalled", "callCount", "callOrder", "calledWith", "calledWithExactly", "calledOnceWith", "calledOnceWithExactly", "alwaysCalledWith", "alwaysCalledWithExactly", "neverCalledWith", "calledWithNew"})
_EQ_MATCHERS, _ASSERT_EQ = frozenset({"toBe", "toEqual", "toStrictEqual", "toMatchObject"}), frozenset({"equal", "strictEqual", "deepEqual", "deepStrictEqual"})
_MOCK_PROPS = frozenset({"calls", "results", "instances", "contexts", "invocationCallOrder", "lastCall", "settledResults", "callCount"})
_MOCK_ROOTS, _MOCK_METHODS = frozenset({"vi", "vitest", "jest", "mock"}), frozenset({"mock", "doMock", "unstable_mockModule", "module"})
_LOCAL_PREF, _DECL_PREV = (".", "/", "@/", "~/"), frozenset({".", "?.", "function", "class", "const", "let", "var", "import", "export"})
_IMPURE = frozenset({"(", "++", "--", "=", "new", "await", "yield", "=>"})
_CONT_OPS = frozenset({".", "?.", ",", "(", "[", "{", "=>", "+", "-", "*", "/", "&&", "||", "??", "?", ":", "=", "===", "!==", "==", "!="})
_LIT_IDS = {"true": ("bool", True), "false": ("bool", False), "null": ("null", None), "undefined": ("undef", None)}
_CLS_MODS = frozenset({"public", "private", "protected", "static", "async", "readonly", "override", "abstract", "declare", "get", "set"})
def _is_bare(toks: list[Tok], i: int) -> bool: return i == 0 or toks[i - 1].kind not in ("punc", "op") or toks[i - 1].val not in (".", "?.")
def _step(toks: list[Tok], k: int, m: dict[int, int], is_ts: bool) -> int: return m[k] + 1 if k in m else (g if is_ts and toks[k].val == "<" and (g := skip_generic(toks, k)) > k else k + 1)
def _unwrap(toks: list[Tok]) -> list[Tok]:
    while len(toks) >= 2 and toks[0].val == "(" and toks[-1].val == ")":
        d = 0
        for k, t in enumerate(toks):
            d += ((t.val == "(") - (t.val == ")")) if t.kind == "punc" else 0
            if d == 0 and k < len(toks) - 1: return toks
        if d: break
        toks = toks[1:-1]
    return toks
def _parse_num(raw: str) -> tuple[str, int | float] | None:
    try: s = raw.replace("_", ""); return ("bigint", int(s[:-1], 0)) if s.endswith("n") else ("num", int(s, 0) if s.startswith(("0x", "0X", "0b", "0B", "0o", "0O")) else (float(s) if any(c in s for c in ".eE") else int(s, 10)))
    except ValueError: return None
def _is_truthy(lit: tuple[str, object]) -> bool: return False if lit[0] in ("null", "undef") else bool(lit[1])
def _lit_val(expr: list[Tok]) -> tuple[str, object] | None:
    if not (toks := _unwrap(expr)): return None
    if len(toks) >= 2 and toks[0].kind == "op" and toks[0].val in ("+", "-", "!"):
        if (inner := _lit_val(toks[1:])) is None: return None
        return ("bool", not _is_truthy(inner)) if toks[0].val == "!" else ((inner if toks[0].val == "+" else (("num", 0) if inner[0] == "negzero" else (("negzero", 0) if inner[0] == "num" and inner[1] == 0 else (inner[0], -inner[1])))) if inner[0] in ("num", "bigint", "negzero") and isinstance(inner[1], (int, float)) else None)
    if len(toks) != 1: return None
    t = toks[0]; return _LIT_IDS.get(t.val) if t.kind == "id" else ((("str", s) if (s := unquote_str(t)) is not None else None) if t.kind == "str" else (_parse_num(t.val) if t.kind == "num" else None))
def _is_pure(expr: list[Tok]) -> bool: return bool(toks := _unwrap(expr)) and toks[0].kind in ("id", "num", "str") and not any(t.val in _IMPURE or (t.kind == "punc" and t.val in "(){};,") or t.kind in ("tpl", "regex", "jsx", "jsx_text") for t in toks)
def _norm(expr: list[Tok]) -> tuple[tuple[str, str], ...]: return tuple((t.kind, t.val) for t in _unwrap(expr))
def _is_mock_expr(expr: list[Tok]) -> bool: return any(expr[i].val == "mock" and expr[i + 1].val == "." and expr[i + 2].kind == "id" and expr[i + 2].val in _MOCK_PROPS and expr[i - 1].val == "." for i in range(1, len(expr) - 2))
def _is_hollow_eq(a: list[Tok], b: list[Tok], neg: bool = False) -> bool:
    la, lb = _lit_val(a), _lit_val(b)
    if la is not None and lb is not None: return (la != lb) if neg else (la == lb)
    return (not neg) and _is_pure(a) and _is_pure(b) and _norm(a) == _norm(b)
def _is_hollow_expect(actual: list[Tok], matcher: str, margs: list[list[Tok]], neg: bool) -> bool:
    if matcher in _EQ_MATCHERS and len(margs) == 1: return _is_hollow_eq(actual, margs[0], neg)
    if (la := _lit_val(actual)) is None: return False
    return (checks[matcher] != neg) if matcher in (checks := {"toBeTruthy": _is_truthy(la), "toBeFalsy": not _is_truthy(la), "toBeNull": la[0] == "null", "toBeUndefined": la[0] == "undef", "toBeDefined": la[0] != "undef"}) else False
def _skip_tpl(toks: list[Tok], i: int, m: dict[int, int]) -> int:
    if toks[i].kind == "str" and toks[i].val.startswith("`"): return i + 1
    while i < len(toks) and toks[i].kind == "tpl" and (i := i + 1) < len(toks) and toks[i].val == "{" and i in m: i = m[i] + 1
    return i
def _arrow_end(toks: list[Tok], k: int, e: int, m: dict[int, int], is_ts: bool, stop_nl: bool) -> int:
    if k < e and toks[k].val == "{" and k in m: return m[k] + 1
    p = k if stop_nl else e
    while p < e:
        if toks[p].val == ";": return p + 1
        if p > k and toks[p].line > toks[p - 1].line and toks[p - 1].val not in _CONT_OPS and toks[p].val not in _CONT_OPS: return p
        p = _step(toks, p, m, is_ts)
    return e
def _extract_cb(toks: list[Tok], s: int, e: int, m: dict[int, int], is_ts: bool, stop_nl: bool = False) -> tuple[int, int, int] | None:
    if (i := s + (s < e and toks[s].kind == "id" and toks[s].val == "async")) >= e: return None
    if toks[i].kind == "id" and toks[i].val == "function":
        j = i + 1 + (i + 1 < e and toks[i + 1].val == "*"); j += j < e and toks[j].kind == "id"; j = skip_generic(toks, j) if is_ts and j < e and toks[j].val == "<" else j
        if j >= e or toks[j].val != "(" or j not in m or m[j] >= e: return None
        k = m[j] + 1
        while k < e and toks[k].val != "{": k = _step(toks, k, m, is_ts)
        return (k + 1, m[k], m[k] + 1) if k < e and toks[k].val == "{" and k in m else None
    k = (m[i] + 1) if toks[i].val == "(" and i in m and m[i] < e else ((m[g] + 1) if is_ts and toks[i].val == "<" and (g := skip_generic(toks, i)) > i and g < e and toks[g].val == "(" and g in m and m[g] < e else ((i + 1) if toks[i].kind == "id" and i + 1 < e and toks[i + 1].val == "=>" else -1))
    if k < 0: return None
    while k < e and toks[k].val not in ("=>", ";", ","): k = _step(toks, k, m, is_ts)
    return None if k >= e or toks[k].val != "=>" or k + 1 >= e else ((k + 2, (nxt := _arrow_end(toks, k + 1, e, m, is_ts, stop_nl)) - 1, nxt) if toks[k + 1].val == "{" and k + 1 in m else (k + 1, (nxt := _arrow_end(toks, k + 1, e, m, is_ts, stop_nl)), nxt))
def _arg_bounds(toks: list[Tok], open_p: int, close_p: int, m: dict[int, int], is_ts: bool) -> list[tuple[int, int]]:
    out, cur, i = [], open_p + 1, open_p + 1
    while i < close_p:
        t = toks[i]
        if (i in m and t.val in ("(", "[", "{")) or (is_ts and t.kind == "op" and t.val == "<" and i < skip_generic(toks, i) <= close_p): i = _step(toks, i, m, is_ts)
        elif t.kind == "punc" and t.val == ",": out.append((cur, i)); cur = i = i + 1
        else: i += 1
    return [*out, (cur, close_p)] if cur < close_p else out
def _parse_test_call(toks: list[Tok], i: int, m: dict[int, int], is_ts: bool) -> tuple[str, str, tuple[int, int], int] | None:
    t = toks[i]
    if t.kind != "id" or t.val not in _TEST_ROOTS | _SUITE_ROOTS or (i > 0 and toks[i - 1].val in _DECL_PREV): return None
    is_suite, j, mods, allowed = t.val in _SUITE_ROOTS, i + 1, [], (_SUITE_MODS if t.val in _SUITE_ROOTS else (_TEST_MODS | {"describe"}))
    while j + 1 < len(toks) and toks[j].val == "." and toks[j + 1].kind == "id":
        mod = toks[j + 1].val
        if mod == "describe" and not is_suite: is_suite, allowed = True, _SUITE_MODS
        elif mod not in allowed: return None
        mods.append(mod); j += 2
        if mod in _CALL_MODS and j < len(toks): j = (m[j] + 1) if toks[j].val == "(" and j in m else (_skip_tpl(toks, j, m) if toks[j].kind in ("tpl", "str") and toks[j].val.startswith("`") else j)
    j = -1 if (mods and mods[-1] == "todo") else (skip_generic(toks, j) if is_ts and j < len(toks) and toks[j].val == "<" else j)
    if j < 0 or j >= len(toks) or toks[j].val != "(" or j not in m or not (args := _arg_bounds(toks, j, m[j], m, is_ts)): return None
    if len(args) == 1 and (cb := _extract_cb(toks, *args[0], m, is_ts)): return ("suite" if is_suite else "test", "<anonymous>", (cb[0], cb[1]), m[j] + 1)
    name = "" if len(args) < 2 else ((unquote_str(toks[args[0][0]]) if args[0][1] - args[0][0] == 1 else None) or " ".join(toks[k].val for k in range(*args[0]))[:40])
    return None if len(args) < 2 else next((("suite" if is_suite else "test", name, (cb[0], cb[1]), m[j] + 1) for idx in (1, 2) if idx < len(args) and (cb := _extract_cb(toks, *args[idx], m, is_ts))), None)
def _spec_from_import(toks: list[Tok], i: int, m: dict[int, int]) -> tuple[str | None, int]:
    j, has_val, only_types = i + 1, False, False
    if j < len(toks) and toks[j].val == "(" and j in m: args = split_args(toks, j, m[j], m); return (unquote_str(args[0][0]) if args and len(args[0]) == 1 else None), m[j] + 1
    if j < len(toks) and ((toks[j].kind == "id" and toks[j].val == "type" and j + 1 < len(toks) and toks[j + 1].val not in ("from", ",")) or toks[j].kind == "str"): return None, j + 1
    while j < len(toks) and toks[j].val != ";":
        if toks[j].kind == "id" and toks[j].val == "from" and j + 1 < len(toks) and toks[j + 1].kind == "str": return (None if only_types and not has_val else unquote_str(toks[j + 1])), j + 2
        if toks[j].val == "{" and j in m: items = [x for x in split_args(toks, j, m[j], m) if x]; only_types, j = bool(items) and all(it[0].kind == "id" and it[0].val == "type" and len(it) > 1 for it in items), m[j] + 1; continue
        has_val, j = has_val or toks[j].kind == "id" or toks[j].val == "*", j + 1
    return None, j
def _mod_key(spec: str, base_dir: str) -> str:
    s = _SRC_EXT_RE.sub("", spec.replace("\\", "/").split("?", 1)[0].rstrip("/")); s = s[:-6] if s.endswith("/index") and s[:-6] not in ("", "@", "~") else s
    return "" if not s else ((s[:2] + posixpath.normpath(s[2:])) if s.startswith(("@/", "~/")) else posixpath.normpath(posixpath.join(base_dir, s) if s.startswith(".") else s))
def _collect_imports_and_mocks(toks: list[Tok], m: dict[int, int], is_ts: bool, base_dir: str) -> tuple[set[str], list[tuple[int, str, str, str]]]:
    local_imports, mocked, i = set(), [], 0
    while i < len(toks):
        t = toks[i]
        if t.kind == "id" and t.val == "import" and _is_bare(toks, i):
            spec, i = _spec_from_import(toks, i, m)
            if spec and spec.startswith(_LOCAL_PREF) and (key := _mod_key(spec, base_dir)): local_imports.add(key)
        elif t.kind == "id" and t.val == "require" and _is_bare(toks, i) and i + 1 < len(toks) and toks[i + 1].val == "(" and i + 1 in m:
            args = split_args(toks, i + 1, m[i + 1], m, is_ts=is_ts); i = m[i + 1] + 1
            if args and len(args[0]) == 1 and (spec := unquote_str(args[0][0])) and spec.startswith(_LOCAL_PREF) and (key := _mod_key(spec, base_dir)): local_imports.add(key)
        elif t.kind == "id" and t.val in _MOCK_ROOTS and _is_bare(toks, i) and i + 3 < len(toks) and toks[i + 1].val == "." and toks[i + 2].val in _MOCK_METHODS and toks[i + 3].val == "(" and i + 3 in m:
            a0 = args[0] if (args := split_args(toks, i + 3, m[i + 3], m, is_ts=is_ts)) else []; i = m[i + 3] + 1
            spec = unquote_str(a0[0]) if len(a0) == 1 else (unquote_str(a0[2]) if len(a0) == 4 and a0[0].val == "import" and a0[1].val == "(" and a0[3].val == ")" else None)
            if spec: mocked.append((t.line, spec, _mod_key(spec, base_dir), norm_mod_stem(spec)))
        else: i += 1
    return local_imports, mocked
def _is_allowed(ln: int, reasoned: set[int], only_reasoned: set[int]) -> bool: return ln in reasoned or (ln - 1) in only_reasoned
def _parse_class(toks: list[Tok], i: int, end: int, m: dict[int, int], is_ts: bool, fb: str = "") -> tuple[str, str, int, int, int] | None:
    k = i + 1; nm = toks[k].val if k < end and toks[k].kind == "id" and toks[k].val not in ("extends", "implements") else fb; par = ""
    while k < end and toks[k].val not in ("{", ";", ")"): par = toks[k + 1].val if toks[k].kind == "id" and toks[k].val == "extends" and k + 1 < end and toks[k + 1].kind == "id" else par; k = _step(toks, k, m, is_ts)
    return (nm, par, k, m[k], m[k] + 1) if k < end and toks[k].val == "{" and k in m else None
def _class_members(toks: list[Tok], ob: int, cb_end: int, m: dict[int, int], is_ts: bool) -> list[tuple[str, int, int, int, int]]:
    out, p = [], ob + 1
    while p < cb_end:
        st = p
        while p < cb_end and ((toks[p].kind == "id" and toks[p].val in _CLS_MODS and p + 1 < cb_end and toks[p + 1].val not in ("(", "=", ":", ";", "{")) or toks[p].val in ("*", "#")): p += 1
        if p >= cb_end or toks[p].kind != "id": p = m[p] + 1 if p in m else p + 1; continue
        nm, q = toks[p].val, skip_generic(toks, p + 1) if is_ts and p + 1 < cb_end and toks[p + 1].val == "<" else p + 1
        if q < cb_end and toks[q].val == "(" and q in m and m[q] < cb_end:
            k = m[q] + 1
            while k < cb_end and toks[k].val not in ("{", ";"): k = _step(toks, k, m, is_ts)
            out.append((nm, st, m[k] + 1, k + 1, m[k])) if k < cb_end and toks[k].val == "{" and k in m else None; p = (m[k] + 1 if k < cb_end and toks[k].val == "{" and k in m else k + 1); continue
        q += is_ts and q < cb_end and toks[q].val in ("!", "?")
        while is_ts and q < cb_end and toks[q].val == ":":
            q += 1
            while q < cb_end and toks[q].val not in ("=", ";"): q = _step(toks, q, m, is_ts)
            break
        if q < cb_end and toks[q].val == "=" and (cb := _extract_cb(toks, q + 1, cb_end, m, is_ts, True)): out.append((nm, st, cb[2], cb[0], cb[1])); p = cb[2]; continue
        while p < cb_end and toks[p].val != ";" and not (p > st and toks[p].line > toks[p - 1].line and toks[p - 1].val not in _CONT_OPS and toks[p].val not in _CONT_OPS):
            if toks[p].val in ("{", "(", "[") and p in m: p = m[p] + 1; break
            p += 1
        else: p += p < cb_end and toks[p].val == ";"
    return out
def _analyze_body(toks: list[Tok], start: int, end: int, m: dict[int, int], is_ts: bool) -> tuple[int, int, list[int]]:
    helpers, classes, anon_skips, skips, i = {}, {}, [], [], start
    while i < end:
        t = toks[i]
        if t.kind == "id" and t.val == "class" and _is_bare(toks, i) and i + 1 < end and toks[i + 1].val not in (":", ";", ",", ")") and (cl := _parse_class(toks, i, end, m, is_ts)): (classes.__setitem__(cl[0], (cl[1], (i, cl[4]), _class_members(toks, cl[2], cl[3], m, is_ts))) if cl[0] else anon_skips.append((i, cl[4]))); skips.append((i, cl[4])); i = cl[4]; continue
        if t.kind == "id" and t.val == "function" and i + 1 < end and (cb := _extract_cb(toks, i, end, m, is_ts)) and (nm_i := i + 1 + (toks[i + 1].val == "*")) < end and toks[nm_i].kind == "id": helpers[toks[nm_i].val] = (i, cb[2], cb[0], cb[1]); skips.append((i, cb[2])); i = cb[2]; continue
        if t.kind == "id" and t.val in ("const", "let", "var") and i + 3 < end and toks[i + 1].kind == "id" and toks[i + 2].val == "=":
            if toks[i + 3].kind == "id" and toks[i + 3].val == "class" and (cl := _parse_class(toks, i + 3, end, m, is_ts, toks[i + 1].val)): classes[cl[0]] = (cl[1], (i, cl[4]), _class_members(toks, cl[2], cl[3], m, is_ts)); skips.append((i, cl[4])); i = cl[4]; continue
            if cb := _extract_cb(toks, i + 3, end, m, is_ts, True): helpers[toks[i + 1].val] = (i, cb[2], cb[0], cb[1]); skips.append((i, cb[2])); i = cb[2]; continue
        i += 1
    def _refs(s: int, e: int) -> tuple[set[str], set[str], set[str], set[str]]:
        cs, nc, rc, ms = set(), set(), set(), set()
        for k in range(s, e):
            if toks[k].kind != "id" or any(rs <= k < re_ for rs, re_ in skips if not (rs <= s and e <= re_)): continue
            v, bare = toks[k].val, _is_bare(toks, k)
            if bare and k + 1 < e and toks[k + 1].val in ("(", "<"): cs.add(v)
            if k > s and toks[k - 1].kind == "id" and toks[k - 1].val == "new": nc.add(v); rc.add(v)
            elif bare and k + 1 < e and toks[k + 1].val in (".", "?."): rc.add(v)
            if not bare and k > s and k + 1 < e and toks[k + 1].val in ("(", "<"): ms.add(v)
        return cs, nc, rc, ms
    calls, ncls, rcls, meths = _refs(start, end); active_h, active_c, active_m, changed = set(), set(), set(), True
    while changed:
        changed = False
        for nm in list(calls & helpers.keys() - active_h): active_h.add(nm); c2, n2, r2, m2 = _refs(helpers[nm][2], helpers[nm][3]); calls |= c2; ncls |= n2; rcls |= r2; meths |= m2; changed = True
        for cn in list(rcls & classes.keys() - active_c): active_c.add(cn); changed = True; (rcls.add(classes[cn][0]) if classes[cn][0] in classes else None)
        for cn in list(ncls & classes.keys()):
            if (par := classes[cn][0]) in classes and not any(mn == "constructor" for mn, *_ in classes[cn][2]) and par not in ncls: ncls.add(par); rcls.add(par); changed = True
        for cn in active_c:
            for idx, (mn, _, _, bs, be) in enumerate(classes[cn][2]):
                if (cn, idx) not in active_m and (mn in meths or (mn == "constructor" and cn in ncls)): active_m.add((cn, idx)); c2, n2, r2, m2 = _refs(bs, be); calls |= c2; ncls |= n2; rcls |= r2; meths |= m2; changed = True; (ncls.add(classes[cn][0]) or rcls.add(classes[cn][0]) if mn == "constructor" and "super" in c2 and classes[cn][0] in classes else None)
    askips, mock_n, real_n, hollow, i = [*anon_skips, *((rs, re_) for nm, (rs, re_, _, _) in helpers.items() if nm not in active_h), *(classes[cn][1] for cn in classes if cn not in active_c), *((ms, me) for cn in active_c for idx, (_, ms, me, _, _) in enumerate(classes[cn][2]) if (cn, idx) not in active_m)], 0, 0, [], start
    while i < end:
        if hit := next((re_ for rs, re_ in askips if rs <= i < re_), None): i = hit; continue
        t = toks[i]
        if t.kind == "id" and t.val == "expect" and _is_bare(toks, i):
            j = i + (3 if i + 2 < end and toks[i + 1].val == "." and toks[i + 2].val == "soft" else 1); j = skip_generic(toks, j) if is_ts and j < end and toks[j].val == "<" else j
            if j < end and toks[j].val == "(" and j in m and m[j] < end:
                actual, k, neg, matched = toks[j + 1 : m[j]], m[j] + 1, False, False
                while k + 1 < end and toks[k].val == "." and toks[k + 1].kind == "id":
                    prop = toks[k + 1].val
                    if prop in ("not", "resolves", "rejects"): neg ^= (prop == "not"); k += 2; continue
                    if k + 2 < end and toks[k + 2].val == "(" and k + 2 in m and m[k + 2] < end:
                        margs, i, matched = split_args(toks, k + 2, m[k + 2], m, is_ts=is_ts), m[k + 2] + 1, True
                        if prop in _MOCK_MATCHERS or _is_mock_expr(actual): mock_n += 1
                        elif _is_hollow_expect(actual, prop, margs, neg): hollow.append(t.line)
                        else: real_n += 1
                        break
                    k += 2
                if matched: continue
        if t.kind == "id" and t.val == "assert" and (_is_bare(toks, i) or (i >= 2 and toks[i - 1].val == "." and toks[i - 2].val in ("t", "ctx"))):
            if i + 1 < end and toks[i + 1].val == "(" and i + 1 in m and m[i + 1] < end:
                args, i = split_args(toks, i + 1, m[i + 1], m, is_ts=is_ts), m[i + 1] + 1; mock_n += bool(args and _is_mock_expr(args[0])); real_n += bool(args and not _is_mock_expr(args[0]) and not ((la := _lit_val(args[0])) and _is_truthy(la))); (hollow.append(t.line) if args and not _is_mock_expr(args[0]) and (la := _lit_val(args[0])) and _is_truthy(la) else None); continue
            if i + 3 < end and toks[i + 1].val == "." and toks[i + 2].kind == "id" and toks[i + 3].val == "(" and i + 3 in m and m[i + 3] < end:
                meth, args, i = toks[i + 2].val, split_args(toks, i + 3, m[i + 3], m, is_ts=is_ts), m[i + 3] + 1; is_m = any(_is_mock_expr(a) for a in args[:2]); is_h = (not is_m) and ((meth == "ok" and bool(args) and bool(la := _lit_val(args[0])) and _is_truthy(la)) or (meth in _ASSERT_EQ and len(args) >= 2 and _is_hollow_eq(args[0], args[1]))); mock_n += is_m; real_n += (not is_m and not is_h); (hollow.append(t.line) if is_h else None); continue
        if t.kind == "id" and t.val == "sinon" and _is_bare(toks, i) and i + 4 < end and toks[i + 1].val == "." and toks[i + 2].val == "assert" and toks[i + 3].val == "." and toks[i + 4].val in _SINON_CALLS: mock_n += 1; i += 5; continue
        i += 1
    return mock_n, real_n, hollow
def scan_ts_theater(path: str, source: str) -> list[Finding]:
    """Flag mock-only theater, hollow assertions, SUT mocks, and unreasoned allows in TS/JS tests."""
    toks, comments = tokenize_ts(source); m, is_ts, sut_stem = match_delims(toks), is_ts_path(path), norm_mod_stem(path)
    findings, reasoned, only_reasoned = scan_ts_allows(path, comments); local_imports, mocked = _collect_imports_and_mocks(toks, m, is_ts, posixpath.dirname(path.replace("\\", "/")))
    mocked_local, emitted_sut = {key for _, spec, key, _ in mocked if spec.startswith(_LOCAL_PREF) and key}, set()
    for ln, spec, key, stem in mocked:
        if spec.startswith(_LOCAL_PREF) and len(sut_stem) >= 3 and stem == sut_stem: emitted_sut.add(key); (None if _is_allowed(ln, reasoned, only_reasoned) else findings.append(Finding(RuleId.SUT_MOCKING, Severity.ERROR, path, ln, f"mocks test target '{spec}'", "<module>")))
    if local_imports and local_imports <= mocked_local and local_imports != emitted_sut and not _is_allowed((last_ln := max(ln for ln, spec, key, _ in mocked if spec.startswith(_LOCAL_PREF) and key in local_imports)), reasoned, only_reasoned): findings.append(Finding(RuleId.SUT_MOCKING, Severity.ERROR, path, last_ln, f"all local imports mocked ({len(local_imports)}/{len(local_imports)})", "<module>"))
    def _walk(s: int, e: int, prefix: tuple[str, ...], allowed: bool) -> None:
        idx = s
        while idx < e:
            if (parsed := _parse_test_call(toks, idx, m, is_ts)) is None: idx += 1; continue
            kind, name, (bs, be), nxt = parsed; hdr_ln = toks[idx].line; hdr_ok = allowed or _is_allowed(hdr_ln, reasoned, only_reasoned); idx = nxt
            if kind == "suite": _walk(bs, be, (*prefix, name), hdr_ok); continue
            if hdr_ok: continue
            qname = " > ".join((*prefix, name)); mock_n, real_n, hollow = _analyze_body(toks, bs, be, m, is_ts)
            if mock_n > 0 and real_n == 0: findings.append(Finding(RuleId.MOCK_ONLY_THEATER, Severity.ERROR, path, hdr_ln, f"mock_asserts={mock_n} real_asserts=0", qname))
            findings.extend(Finding(RuleId.HOLLOW_ASSERTION, Severity.ERROR, path, hln, "hollow constant or tautological assertion", qname) for hln in hollow if not _is_allowed(hln, reasoned, only_reasoned))
    _walk(0, len(toks), (), False); return findings
