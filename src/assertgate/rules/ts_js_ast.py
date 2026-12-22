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
def _is_bare(toks: list[Tok], i: int) -> bool: return i == 0 or toks[i - 1].kind not in ("punc", "op") or toks[i - 1].val not in (".", "?.")
def _unwrap(expr: list[Tok]) -> list[Tok]:
    toks = expr
    while len(toks) >= 2 and toks[0].val == "(" and toks[-1].val == ")":
        d = 0
        for k, t in enumerate(toks):
            d += (t.val == "(") - (t.val == ")") if t.kind == "punc" else 0
            if d == 0 and k < len(toks) - 1: return toks
        if d != 0: break
        toks = toks[1:-1]
    return toks
def _parse_num(raw: str) -> tuple[str, int | float] | None:
    s = raw.replace("_", "")
    try: return ("bigint", int(s[:-1], 0)) if s.endswith("n") else ("num", int(s, 0) if s.startswith(("0x", "0X", "0b", "0B", "0o", "0O")) else (float(s) if any(c in s for c in ".eE") else int(s, 10)))
    except ValueError: return None
def _is_truthy(lit: tuple[str, object]) -> bool: return False if lit[0] in ("null", "undef") else bool(lit[1])
def _lit_val(expr: list[Tok]) -> tuple[str, object] | None:
    toks = _unwrap(expr)
    if not toks: return None
    if len(toks) >= 2 and toks[0].kind == "op" and toks[0].val in ("+", "-", "!"):
        if (inner := _lit_val(toks[1:])) is None: return None
        return ("bool", not _is_truthy(inner)) if toks[0].val == "!" else ((inner[0], -inner[1] if toks[0].val == "-" else inner[1]) if inner[0] in ("num", "bigint") and isinstance(inner[1], (int, float)) else None)
    if len(toks) != 1: return None
    t = toks[0]
    return _LIT_IDS.get(t.val) if t.kind == "id" else ((("str", s) if (s := unquote_str(t)) is not None else None) if t.kind == "str" else (_parse_num(t.val) if t.kind == "num" else None))
def _is_pure(expr: list[Tok]) -> bool:
    toks = _unwrap(expr)
    return bool(toks) and toks[0].kind in ("id", "num", "str") and not any(t.val in _IMPURE or (t.kind == "punc" and t.val in "(){};,") or t.kind in ("tpl", "regex", "jsx", "jsx_text") for t in toks)
def _norm(expr: list[Tok]) -> tuple[tuple[str, str], ...]: return tuple((t.kind, t.val) for t in _unwrap(expr))
def _is_mock_expr(expr: list[Tok]) -> bool: return any(expr[i].val == "mock" and expr[i + 1].val == "." and expr[i + 2].kind == "id" and expr[i + 2].val in _MOCK_PROPS and expr[i - 1].val == "." for i in range(1, len(expr) - 2))
def _is_hollow_eq(a: list[Tok], b: list[Tok], neg: bool = False) -> bool:
    la, lb = _lit_val(a), _lit_val(b)
    if la is not None and lb is not None: return (la == lb) if not neg else (la[0] == "bool" and lb[0] == "bool" and la[1] != lb[1])
    return (not neg) and _is_pure(a) and _is_pure(b) and _norm(a) == _norm(b)
def _is_hollow_expect(actual: list[Tok], matcher: str, margs: list[list[Tok]], neg: bool) -> bool:
    if matcher in _EQ_MATCHERS and len(margs) == 1: return _is_hollow_eq(actual, margs[0], neg)
    if (la := _lit_val(actual)) is None: return False
    checks = {"toBeTruthy": _is_truthy(la), "toBeFalsy": not _is_truthy(la), "toBeNull": la[0] == "null", "toBeUndefined": la[0] == "undef", "toBeDefined": la[0] != "undef"}
    return (checks[matcher] != neg) if matcher in checks else False
def _skip_tpl(toks: list[Tok], i: int, m: dict[int, int]) -> int:
    if toks[i].kind == "str" and toks[i].val.startswith("`"): return i + 1
    while i < len(toks) and toks[i].kind == "tpl":
        i += 1
        if i < len(toks) and toks[i].val == "{" and i in m: i = m[i] + 1
        else: break
    return i
def _arrow_end(toks: list[Tok], k: int, e: int, m: dict[int, int], is_ts: bool, stop_nl: bool) -> int:
    if k < e and toks[k].val == "{" and k in m: return m[k] + 1
    if not stop_nl: return e
    p = k
    while p < e:
        if toks[p].val == ";": return p + 1
        if p > k and toks[p].line > toks[p - 1].line and toks[p - 1].val not in _CONT_OPS and toks[p].val not in _CONT_OPS: return p
        p = (m[p] + 1) if p in m else (g if is_ts and toks[p].val == "<" and (g := skip_generic(toks, p)) > p else p + 1)
    return e
def _extract_cb(toks: list[Tok], s: int, e: int, m: dict[int, int], is_ts: bool, stop_nl: bool = False) -> tuple[int, int, int] | None:
    if (i := s + (1 if s < e and toks[s].kind == "id" and toks[s].val == "async" else 0)) >= e: return None
    if toks[i].kind == "id" and toks[i].val == "function":
        j = i + 1 + (i + 1 < e and toks[i + 1].val == "*"); j += j < e and toks[j].kind == "id"
        j = skip_generic(toks, j) if is_ts and j < e and toks[j].val == "<" else j
        if j < e and toks[j].val == "(" and j in m and m[j] < e:
            k = m[j] + 1
            while k < e and toks[k].val != "{": k = m[k] + 1 if k in m else (g if is_ts and toks[k].val == "<" and (g := skip_generic(toks, k)) > k else k + 1)
            return (k + 1, m[k], m[k] + 1) if k < e and toks[k].val == "{" and k in m else None
        return None
    if toks[i].val == "(" and i in m and m[i] < e: k = m[i] + 1
    elif is_ts and toks[i].val == "<" and (g := skip_generic(toks, i)) > i and g < e and toks[g].val == "(" and g in m and m[g] < e: k = m[g] + 1
    elif toks[i].kind == "id" and i + 1 < e and toks[i + 1].val == "=>": k = i + 1
    else: return None
    while k < e and toks[k].val not in ("=>", ";", ","): k = m[k] + 1 if k in m else (g if is_ts and toks[k].val == "<" and (g := skip_generic(toks, k)) > k else k + 1)
    if k >= e or toks[k].val != "=>" or k + 1 >= e: return None
    nxt = _arrow_end(toks, k + 1, e, m, is_ts, stop_nl)
    return (k + 2, nxt - 1, nxt) if toks[k + 1].val == "{" and k + 1 in m else (k + 1, nxt, nxt)
def _arg_bounds(toks: list[Tok], open_p: int, close_p: int, m: dict[int, int], is_ts: bool) -> list[tuple[int, int]]:
    out, cur, i = [], open_p + 1, open_p + 1
    while i < close_p:
        t = toks[i]
        if i in m and t.val in ("(", "[", "{"): i = m[i] + 1
        elif is_ts and t.kind == "op" and t.val == "<" and i < (g := skip_generic(toks, i)) <= close_p: i = g
        elif t.kind == "punc" and t.val == ",": out.append((cur, i)); cur = i = i + 1
        else: i += 1
    return [*out, (cur, close_p)] if cur < close_p else out
def _parse_test_call(toks: list[Tok], i: int, m: dict[int, int], is_ts: bool) -> tuple[str, str, tuple[int, int], int] | None:
    t = toks[i]
    if t.kind != "id" or t.val not in _TEST_ROOTS | _SUITE_ROOTS or (i > 0 and toks[i - 1].val in _DECL_PREV): return None
    is_suite, j, mods = t.val in _SUITE_ROOTS, i + 1, []
    allowed = _SUITE_MODS if is_suite else (_TEST_MODS | {"describe"})
    while j + 1 < len(toks) and toks[j].val == "." and toks[j + 1].kind == "id":
        mod = toks[j + 1].val
        if mod == "describe" and not is_suite: is_suite, allowed = True, _SUITE_MODS
        elif mod not in allowed: return None
        mods.append(mod); j += 2
        if mod in _CALL_MODS and j < len(toks): j = (m[j] + 1) if toks[j].val == "(" and j in m else (_skip_tpl(toks, j, m) if toks[j].kind in ("tpl", "str") and toks[j].val.startswith("`") else j)
    if mods and mods[-1] == "todo": return None
    j = skip_generic(toks, j) if is_ts and j < len(toks) and toks[j].val == "<" else j
    if j >= len(toks) or toks[j].val != "(" or j not in m or not (args := _arg_bounds(toks, j, m[j], m, is_ts)): return None
    if len(args) == 1 and (cb := _extract_cb(toks, *args[0], m, is_ts)): return ("suite" if is_suite else "test", "<anonymous>", (cb[0], cb[1]), m[j] + 1)
    if len(args) < 2: return None
    name = (unquote_str(toks[args[0][0]]) if args[0][1] - args[0][0] == 1 else None) or " ".join(toks[k].val for k in range(*args[0]))[:40]
    for idx in (1, 2):
        if idx < len(args) and (cb := _extract_cb(toks, *args[idx], m, is_ts)): return ("suite" if is_suite else "test", name, (cb[0], cb[1]), m[j] + 1)
    return None
def _spec_from_import(toks: list[Tok], i: int, m: dict[int, int]) -> tuple[str | None, int]:
    j = i + 1
    if j < len(toks) and toks[j].val == "(" and j in m: args = split_args(toks, j, m[j], m); return (unquote_str(args[0][0]) if args and len(args[0]) == 1 else None), m[j] + 1
    if j < len(toks) and ((toks[j].kind == "id" and toks[j].val == "type" and j + 1 < len(toks) and toks[j + 1].val not in ("from", ",")) or toks[j].kind == "str"): return None, j + 1
    has_val = only_types = False
    while j < len(toks) and toks[j].val != ";":
        if toks[j].kind == "id" and toks[j].val == "from" and j + 1 < len(toks) and toks[j + 1].kind == "str": return (None if only_types and not has_val else unquote_str(toks[j + 1])), j + 2
        if toks[j].val == "{" and j in m: items = [x for x in split_args(toks, j, m[j], m) if x]; only_types, j = bool(items) and all(it[0].kind == "id" and it[0].val == "type" and len(it) > 1 for it in items), m[j] + 1; continue
        has_val, j = has_val or toks[j].kind == "id" or toks[j].val == "*", j + 1
    return None, j
def _mod_key(spec: str, base_dir: str) -> str:
    s = _SRC_EXT_RE.sub("", spec.replace("\\", "/").split("?", 1)[0].rstrip("/"))
    if s.endswith("/index") and s[:-6] not in ("", "@", "~"): s = s[:-6]
    if not s: return ""
    return (s[:2] + posixpath.normpath(s[2:])) if s.startswith(("@/", "~/")) else posixpath.normpath(posixpath.join(base_dir, s) if s.startswith(".") else s)
def _collect_imports_and_mocks(toks: list[Tok], m: dict[int, int], is_ts: bool, base_dir: str) -> tuple[set[str], list[tuple[int, str, str, str]]]:
    local_imports, mocked, i = set(), [], 0
    while i < len(toks):
        t = toks[i]
        if t.kind == "id" and t.val == "import" and _is_bare(toks, i):
            spec, i = _spec_from_import(toks, i, m)
            if spec and spec.startswith(_LOCAL_PREF) and (key := _mod_key(spec, base_dir)): local_imports.add(key)
        elif t.kind == "id" and t.val == "require" and _is_bare(toks, i) and i + 1 < len(toks) and toks[i + 1].val == "(" and i + 1 in m:
            args = split_args(toks, i + 1, m[i + 1], m, is_ts=is_ts)
            if args and len(args[0]) == 1 and (spec := unquote_str(args[0][0])) and spec.startswith(_LOCAL_PREF) and (key := _mod_key(spec, base_dir)): local_imports.add(key)
            i = m[i + 1] + 1
        elif t.kind == "id" and t.val in _MOCK_ROOTS and _is_bare(toks, i) and i + 3 < len(toks) and toks[i + 1].val == "." and toks[i + 2].val in _MOCK_METHODS and toks[i + 3].val == "(" and i + 3 in m:
            a0 = args[0] if (args := split_args(toks, i + 3, m[i + 3], m, is_ts=is_ts)) else []
            spec = unquote_str(a0[0]) if len(a0) == 1 else (unquote_str(a0[2]) if len(a0) == 4 and a0[0].val == "import" and a0[1].val == "(" and a0[3].val == ")" else None)
            if spec: mocked.append((t.line, spec, _mod_key(spec, base_dir), norm_mod_stem(spec)))
            i = m[i + 3] + 1
        else: i += 1
    return local_imports, mocked
def _is_allowed(ln: int, reasoned: set[int], only_reasoned: set[int]) -> bool: return ln in reasoned or (ln - 1) in only_reasoned
def _analyze_body(toks: list[Tok], start: int, end: int, m: dict[int, int], is_ts: bool) -> tuple[int, int, list[int]]:
    helpers, skips, class_skips, i = {}, [], [], start
    while i < end:
        t = toks[i]
        if t.kind == "id" and t.val == "class" and _is_bare(toks, i) and i + 1 < end and toks[i + 1].val not in (":", ";", ",", ")"):
            k = i + 1
            while k < end and toks[k].val not in ("{", ";", ")"): k = m[k] + 1 if k in m else (g if is_ts and toks[k].val == "<" and (g := skip_generic(toks, k)) > k else k + 1)
            if k < end and toks[k].val == "{" and k in m: class_skips.append((i, m[k] + 1)); skips.append((i, m[k] + 1)); i = m[k] + 1; continue
        if t.kind == "id" and t.val == "function" and i + 1 < end and (cb := _extract_cb(toks, i, end, m, is_ts)):
            nm_i = i + 1 + (toks[i + 1].val == "*")
            if nm_i < end and toks[nm_i].kind == "id": helpers[toks[nm_i].val] = (cb[0], cb[1]); skips.append((i, cb[2])); i = cb[2]; continue
        if t.kind == "id" and t.val in ("const", "let", "var") and i + 3 < end and toks[i + 1].kind == "id" and toks[i + 2].val == "=" and (cb := _extract_cb(toks, i + 3, end, m, is_ts, True)):
            helpers[toks[i + 1].val] = (cb[0], cb[1]); skips.append((i, cb[2])); i = cb[2]; continue
        i += 1
    def _called(s: int, e: int, own: str | None = None) -> set[str]:
        return {toks[k].val for k in range(s, e) if toks[k].kind == "id" and k + 1 < e and toks[k + 1].val in ("(", "<") and _is_bare(toks, k) and not any(rs <= k < re_ for rs, re_ in skips if not (rs <= s and e <= re_))} - ({own} if own else set())
    active, frontier = set(), _called(start, end) & helpers.keys()
    while frontier:
        if (nm := frontier.pop()) not in active: active.add(nm); frontier |= (_called(*helpers[nm], nm) & helpers.keys()) - active
    askips, mock_n, real_n, hollow, i = [*class_skips, *((rs, re_) for nm, (bs, be) in helpers.items() if nm not in active for rs, re_ in skips if rs <= bs and be <= re_)], 0, 0, [], start
    while i < end:
        if hit := next((re_ for rs, re_ in askips if rs <= i < re_), None): i = hit; continue
        t = toks[i]
        if t.kind == "id" and t.val == "expect" and _is_bare(toks, i):
            j = i + (3 if i + 2 < end and toks[i + 1].val == "." and toks[i + 2].val == "soft" else 1)
            j = skip_generic(toks, j) if is_ts and j < end and toks[j].val == "<" else j
            if j < end and toks[j].val == "(" and j in m and m[j] < end:
                actual, k, neg, matched = toks[j + 1 : m[j]], m[j] + 1, False, False
                while k + 1 < end and toks[k].val == "." and toks[k + 1].kind == "id":
                    prop = toks[k + 1].val
                    if prop in ("not", "resolves", "rejects"): neg ^= (prop == "not"); k += 2; continue
                    if k + 2 < end and toks[k + 2].val == "(" and k + 2 in m and m[k + 2] < end:
                        margs = split_args(toks, k + 2, m[k + 2], m, is_ts=is_ts)
                        if prop in _MOCK_MATCHERS or _is_mock_expr(actual): mock_n += 1
                        elif _is_hollow_expect(actual, prop, margs, neg): hollow.append(t.line)
                        else: real_n += 1
                        i, matched = m[k + 2] + 1, True; break
                    k += 2
                if matched: continue
        if t.kind == "id" and t.val == "assert" and (_is_bare(toks, i) or (i >= 2 and toks[i - 1].val == "." and toks[i - 2].val in ("t", "ctx"))):
            if i + 1 < end and toks[i + 1].val == "(" and i + 1 in m and m[i + 1] < end:
                args = split_args(toks, i + 1, m[i + 1], m, is_ts=is_ts)
                if args and _is_mock_expr(args[0]): mock_n += 1
                elif args and (la := _lit_val(args[0])) and _is_truthy(la): hollow.append(t.line)
                elif args: real_n += 1
                i = m[i + 1] + 1; continue
            if i + 3 < end and toks[i + 1].val == "." and toks[i + 2].kind == "id" and toks[i + 3].val == "(" and i + 3 in m and m[i + 3] < end:
                meth, args = toks[i + 2].val, split_args(toks, i + 3, m[i + 3], m, is_ts=is_ts)
                if any(_is_mock_expr(a) for a in args[:2]): mock_n += 1
                elif meth == "ok" and args and (la := _lit_val(args[0])) and _is_truthy(la): hollow.append(t.line)
                elif meth in _ASSERT_EQ and len(args) >= 2 and _is_hollow_eq(args[0], args[1]): hollow.append(t.line)
                else: real_n += 1
                i = m[i + 3] + 1; continue
        if t.kind == "id" and t.val == "sinon" and _is_bare(toks, i) and i + 4 < end and toks[i + 1].val == "." and toks[i + 2].val == "assert" and toks[i + 3].val == "." and toks[i + 4].val in _SINON_CALLS: mock_n += 1; i += 5; continue
        i += 1
    return mock_n, real_n, hollow
def scan_ts_theater(path: str, source: str) -> list[Finding]:
    """Flag mock-only theater, hollow assertions, SUT mocks, and unreasoned allows in TS/JS tests."""
    toks, comments = tokenize_ts(source)
    m, is_ts, sut_stem = match_delims(toks), is_ts_path(path), norm_mod_stem(path)
    findings, reasoned, only_reasoned = scan_ts_allows(path, comments)
    local_imports, mocked = _collect_imports_and_mocks(toks, m, is_ts, posixpath.dirname(path.replace("\\", "/")))
    mocked_local, emitted_sut = {key for _, spec, key, _ in mocked if spec.startswith(_LOCAL_PREF) and key}, set()
    for ln, spec, key, stem in mocked:
        if spec.startswith(_LOCAL_PREF) and len(sut_stem) >= 3 and stem == sut_stem:
            emitted_sut.add(key)
            if not _is_allowed(ln, reasoned, only_reasoned): findings.append(Finding(RuleId.SUT_MOCKING, Severity.ERROR, path, ln, f"mocks test target '{spec}'", "<module>"))
    if local_imports and local_imports <= mocked_local and local_imports != emitted_sut:
        last_ln = max(ln for ln, spec, key, _ in mocked if spec.startswith(_LOCAL_PREF) and key in local_imports)
        if not _is_allowed(last_ln, reasoned, only_reasoned): findings.append(Finding(RuleId.SUT_MOCKING, Severity.ERROR, path, last_ln, f"all local imports mocked ({len(local_imports)}/{len(local_imports)})", "<module>"))
    def walk_range(s: int, e: int, prefix: tuple[str, ...], allowed: bool) -> None:
        idx = s
        while idx < e:
            if (parsed := _parse_test_call(toks, idx, m, is_ts)) is None: idx += 1; continue
            kind, name, (bs, be), nxt = parsed
            hdr_ok = allowed or _is_allowed(toks[idx].line, reasoned, only_reasoned)
            if kind == "suite": walk_range(bs, be, (*prefix, name), hdr_ok)
            elif not hdr_ok:
                qname = " > ".join((*prefix, name)); mock_n, real_n, hollow = _analyze_body(toks, bs, be, m, is_ts)
                if mock_n > 0 and real_n == 0: findings.append(Finding(RuleId.MOCK_ONLY_THEATER, Severity.ERROR, path, toks[idx].line, f"mock_asserts={mock_n} real_asserts=0", qname))
                findings.extend(Finding(RuleId.HOLLOW_ASSERTION, Severity.ERROR, path, hln, "hollow constant or tautological assertion", qname) for hln in hollow if not _is_allowed(hln, reasoned, only_reasoned))
            idx = nxt
    walk_range(0, len(toks), (), False)
    return findings
