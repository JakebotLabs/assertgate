"""Deterministic TS/JS/JSX/TSX rules for mock theater, hollow asserts, and SUT mocks."""
from __future__ import annotations
import posixpath
from assertgate.models import Finding, RuleId, Severity
from assertgate.rules.ts_js_lexer import Comment, Tok, _NOISE_STEM_RE, _SKIP_DIR_SEGS, _SRC_EXT_RE, _TEST_EXT_RE, is_ts_path, match_delims, norm_mod_stem, scan_ts_allows, skip_generic, split_args, tokenize_ts, unquote_str
_TEST_ROOTS, _SUITE_ROOTS, _TEST_MODS = frozenset({"it", "test"}), frozenset({"describe", "suite"}), frozenset({"only", "skip", "concurrent", "sequential", "fails", "each", "for", "runIf", "skipIf", "todo"})
_SUITE_MODS, _CALL_MODS = _TEST_MODS | {"parallel", "serial"}, frozenset({"each", "for", "runIf", "skipIf"})
_MOCK_MATCHERS = frozenset({"toHaveBeenCalled", "toHaveBeenCalledTimes", "toHaveBeenCalledWith", "toHaveBeenCalledOnce", "toHaveBeenCalledExactlyOnceWith", "toHaveBeenCalledLastWith", "toHaveBeenNthCalledWith", "toHaveBeenCalledBefore", "toHaveBeenCalledAfter", "toHaveReturned", "toHaveReturnedTimes", "toHaveReturnedWith", "toHaveLastReturnedWith", "toHaveNthReturnedWith", "toBeCalled", "toBeCalledTimes", "toBeCalledWith", "lastCalledWith", "nthCalledWith"})
_SINON_CALLS = frozenset({"called", "calledOnce", "calledTwice", "calledThrice", "notCalled", "callCount", "callOrder", "calledWith", "calledWithExactly", "calledOnceWith", "calledOnceWithExactly", "alwaysCalledWith", "alwaysCalledWithExactly", "neverCalledWith", "calledWithNew"})
_EQ_MATCHERS, _ASSERT_EQ, _MOCK_PROPS = frozenset({"toBe", "toEqual", "toStrictEqual", "toMatchObject"}), frozenset({"equal", "strictEqual", "deepEqual", "deepStrictEqual"}), frozenset({"calls", "results", "instances", "contexts", "invocationCallOrder", "lastCall", "settledResults", "callCount"})
_MOCK_ROOTS, _MOCK_METHODS, _LOCAL_PREF = frozenset({"vi", "vitest", "jest", "mock"}), frozenset({"mock", "doMock", "unstable_mockModule", "module"}), (".", "/", "@/", "~/")
_SUPERTEST_VERBS = frozenset({"get", "post", "put", "patch", "delete", "del", "head", "options"})
_SUPERTEST_CHAIN_METHODS = frozenset({"expect", "agent", "set", "send", "query", "auth", "accept", "type", "attach", "field", "redirects", "timeout", "retry", "withCredentials", "ca", "key", "cert", "pfx", "trustLocalhost", "http2", "disableTLSCerts", "responseType", "buffer", "parse", "serialize", "use", "ok"})
_DECL_PREV, _IMPURE, _LIT_IDS = frozenset({".", "?.", "function", "class", "const", "let", "var", "import", "export"}), frozenset({"(", "++", "--", "=", "new", "await", "yield", "=>"}), {"true": ("bool", True), "false": ("bool", False), "null": ("null", None), "undefined": ("undef", None)}
_CONT_OPS, _CLS_MODS = frozenset({".", "?.", ",", "(", "[", "{", "=>", "+", "-", "*", "/", "&&", "||", "??", "?", ":", "=", "===", "!==", "==", "!="}), frozenset({"public", "private", "protected", "static", "async", "readonly", "override", "abstract", "declare", "get", "set"})
_ASSERT_IDS, _EARLY_EXIT_IDS, _CTRL_KW, _STOP_AFTER_CALL = frozenset({"expect", "assert", "sinon"}), frozenset({"return", "yield"}), frozenset({"if", "for", "while", "do", "switch", "try", "catch", "finally", "with"}), frozenset({"&&", "||", "??", "?", ":", ",", ".", "?.", "["})
_SKIP_PROP_CALLS = frozenset({"skip", "fixme", "todo"})
_MUT_PROP_CALLS = frozenset({"defineProperty", "defineProperties", "setPrototypeOf", "set"})
_ASSIGN_OPS = frozenset({"=", "+=", "-=", "*=", "/=", "%=", "**=", "&&=", "||=", "??=", "&=", "|=", "^=", "<<=", ">>=", ">>>="})
_RET_TYPE_KW = frozenset({"extends", "is", "asserts", "infer", "keyof", "typeof", "readonly", "unique", "new", "abstract"})
_H_TYPE = dict[str, tuple[int, int, bool, int, tuple[str, ...], dict, tuple] | None]
_SAFE_OBJ_MUT_CALLS = frozenset({"defineProperty", "defineProperties", "setPrototypeOf"})
_SAFE_FRESH_CTORS = frozenset({"Error", "TypeError", "RangeError", "SyntaxError", "ReferenceError", "URIError", "EvalError", "AggregateError"})
_SAFE_NODE_CTOR_EXPORTS = {
    "stream": frozenset({"PassThrough", "Readable", "Writable", "Duplex", "Transform"}),
    "node:stream": frozenset({"PassThrough", "Readable", "Writable", "Duplex", "Transform"}),
    "events": frozenset({"EventEmitter"}),
    "node:events": frozenset({"EventEmitter"}),
}
_SAFE_NODE_MOCK_PREFIXES = ("stream/", "node:stream/", "events/", "node:events/")
_MUT_ROOT_NAMES = _SAFE_FRESH_CTORS | {"Object", "Reflect"}
_TRUSTED_EXPECT_MODS = frozenset({"vitest", "@jest/globals", "@playwright/test", "jest", "chai", "bun:test"})
_NODE_ASSERT_MODS = frozenset({"assert", "node:assert", "assert/strict", "node:assert/strict"})
_WIN_EVENT_NAMES = frozenset({"window", "Event"})
_WIN_EVENT_MUT_CALLS = frozenset({
    "assign", "spyOn", "stub", "replace", "set", "defineProperty", "defineProperties", "setPrototypeOf",
})
_DEFPROP_BLOCKED_TARGETS = _ASSERT_IDS | _MOCK_ROOTS | _MUT_ROOT_NAMES | frozenset({
    "globalThis", "window", "global", "self", "process", "Deno", "module", "exports",
    "require", "Function", "Proxy", "this", "arguments", "true", "false", "null", "undefined",
})
_DEFPROP_BLOCKED_KEYS = _DEFPROP_BLOCKED_TARGETS | _MOCK_MATCHERS | _SINON_CALLS | _MOCK_PROPS | _EQ_MATCHERS | _ASSERT_EQ | _SKIP_PROP_CALLS | _MUT_PROP_CALLS | _TEST_ROOTS | _SUITE_ROOTS | frozenset({
    "prototype", "constructor", "then", "catch", "finally", "valueOf", "hasOwnProperty",
    "propertyIsEnumerable", "isPrototypeOf", "assign", "create", "getOwnPropertyNames",
    "getOwnPropertyDescriptor", "getOwnPropertyDescriptors", "getPrototypeOf", "keys",
    "values", "entries", "fromEntries", "freeze", "seal", "preventExtensions", "call",
    "apply", "bind", "length", "name", "message", "cause", "stack", "not", "resolves",
    "rejects", "soft", "poll", "only", "suite", "extend", "equals", "ok", "throws",
    "eval", "get", "set", "value", "writable", "configurable", "enumerable",
})
_TS_ONLY_PREV = frozenset({"as", "is", "|", "&", "<"})
_ARROW_PREV_KW = frozenset({"async", "return", "throw", "yield", "of", "else", "case"})
def _is_bare(toks: list[Tok], i: int) -> bool: return i == 0 or toks[i - 1].kind not in ("punc", "op") or toks[i - 1].val not in (".", "?.")
def _is_st_spec(spec: str | None) -> bool: return bool(spec) and (spec == "supertest" or spec.startswith("supertest/"))
def _skip_ts_ret_back(toks: list[Tok], k: int, rm: dict[int, int], is_ts: bool) -> int:
    if not is_ts: return k
    j = k
    while j >= 0 and toks[j].val not in (";", "{", "}", "=>", ","):
        if toks[j].val == ":": return j - 1
        j = (rm[j] - 1) if toks[j].val in (")", "]", "}") and j in rm else (j - 1)
    return k
def _arrow_or_fn_params(toks: list[Tok], end_idx: int, m: dict[int, int], rm: dict[int, int], is_ts: bool) -> list[str]:
    if end_idx < 0: return []
    t = toks[end_idx]
    if t.val == "=>":
        p = _skip_ts_ret_back(toks, end_idx - 1, rm, is_ts)
        return _pparams(toks, rm[p], p, m, is_ts) if p >= 0 and toks[p].val == ")" and p in rm else ([toks[p].val] if p >= 0 and toks[p].kind == "id" else [])
    p = end_idx if t.val == ")" and end_idx in rm else _skip_ts_ret_back(toks, end_idx, rm, is_ts)
    if p < 0 or toks[p].val != ")" or p not in rm: return []
    lp, pv = rm[p], (toks[rm[p] - 1].val if rm[p] > 0 else "")
    if pv == "catch": return [x.val for x in toks[lp + 1 : p] if x.kind == "id"]
    if pv == "for": return [toks[a].val if a == b else x.val for a, b, _, _ in _walk_decls(toks, lp + 1, p, m, is_ts)[0] for x in (toks[a : a + 1] if a == b else toks[a + 1 : b]) if x.kind == "id"] if lp + 1 < p and toks[lp + 1].val in ("const", "let", "var") else []
    if pv in ("if", "while", "switch"): return []
    if pv == "with": return ["*"]
    return _pparams(toks, lp, p, m, is_ts)
def _is_fn_hdr(toks: list[Tok], end_idx: int, rm: dict[int, int], is_ts: bool) -> bool:
    if end_idx < 0: return False
    if toks[end_idx].val == "=>": return True
    p = end_idx if toks[end_idx].val == ")" and end_idx in rm else _skip_ts_ret_back(toks, end_idx, rm, is_ts)
    return p >= 0 and toks[p].val == ")" and p in rm and (rm[p] == 0 or toks[rm[p] - 1].val not in ("if", "while", "switch", "with", "for", "catch"))
def _param_bind_idxs(toks: list[Tok], op: int, cp: int, m: dict[int, int], is_ts: bool) -> set[int]:
    idxs: set[int] = set()
    if toks[op].val == "{":
        for x, y in _arg_bounds(toks, op, cp, m, is_ts):
            if (ea := x + (x < y and toks[x].val == "...")) >= y: continue
            col = (m[ea] + 1) if toks[ea].val == "[" and ea in m and m[ea] < y else (ea + 1 if toks[ea].kind in ("id", "str", "num") else y)
            if col + 1 < y and toks[col].val == ":":
                if toks[col + 1].val in ("{", "[") and col + 1 in m and m[col + 1] < y: idxs |= _param_bind_idxs(toks, col + 1, m[col + 1], m, is_ts)
                elif toks[col + 1].kind == "id": idxs.add(col + 1)
            elif toks[ea].kind == "id": idxs.add(ea)
        return idxs
    for a, b in _arg_bounds(toks, op, cp, m, is_ts):
        j = a
        while j < b and (toks[j].val == "..." or (toks[op].val == "(" and is_ts and toks[j].kind == "id" and toks[j].val in _CLS_MODS and j + 1 < b and toks[j + 1].kind == "id")): j += 1
        if j < b and toks[j].kind == "id": idxs.add(j)
        elif j < b and toks[j].val in ("{", "[") and j in m and m[j] < b: idxs |= _param_bind_idxs(toks, j, m[j], m, is_ts)
    return idxs
# Fail-closed Supertest root boundary: unshadowed Supertest bindings are valid ONLY when
# every file-wide reference is the import/require binding itself or a direct nm(...) /
# nm.agent(...) call (rejecting all member writes, spyOn, Object.assign, aliasing, eval).
def _supertest_roots(toks: list[Tok], m: dict[int, int], is_ts: bool, mocked: list[tuple[int, str, str, str]] | None = None) -> dict[str, int]:
    if mocked is None: mocked = _collect_imports_and_mocks(toks, m, is_ts, "")[1]
    if any(_is_st_spec(spec) for _, spec, _, _ in mocked) or _assert_globals_mutated(toks, m, is_ts): return {}
    n, cands, i = len(toks), {}, 0
    while i < n:
        t = toks[i]
        if t.val in ("{", "(", "[") and i in m: i = m[i] + 1; continue
        if t.kind == "id" and t.val == "import" and _is_bare(toks, i) and not (i + 1 < n and toks[i + 1].kind == "id" and toks[i + 1].val == "type" and i + 2 < n and toks[i + 2].val not in ("from", ",")):
            if i + 3 < n and toks[i + 1].kind == "id" and toks[i + 2].val == "from" and toks[i + 3].kind == "str" and _is_st_spec(unquote_str(toks[i + 3])): cands[toks[i + 1].val] = (i + 1, False); i += 4; continue
            if i + 5 < n and toks[i + 1].val == "*" and toks[i + 2].val == "as" and toks[i + 3].kind == "id" and toks[i + 4].val == "from" and toks[i + 5].kind == "str" and _is_st_spec(unquote_str(toks[i + 5])): cands[toks[i + 3].val] = (i + 3, False); i += 6; continue
        elif t.kind == "id" and t.val in ("const", "let", "var") and _is_bare(toks, i) and i + 4 < n and toks[i + 1].kind == "id" and toks[i + 2].val == "=" and toks[i + 3].val == "require" and toks[i + 4].val == "(" and i + 4 in m:
            args = split_args(toks, i + 4, m[i + 4], m, is_ts=is_ts)
            if len(args) == 1 and len(args[0]) == 1 and _is_st_spec(unquote_str(args[0][0])):
                nxt = m[i + 4] + 1 + (2 if m[i + 4] + 2 < n and toks[m[i + 4] + 1].val == "." and toks[m[i + 4] + 2].val == "default" else 0)
                if nxt >= n or toks[nxt].val in (";", ",", "}") or toks[nxt].line > toks[nxt - 1].line: cands[toks[i + 1].val] = (i + 1, t.val != "const"); i = nxt; continue
        i += 1
    if not cands: return {}
    out, bind_idxs, i = {nm: idx for nm, (idx, _) in cands.items()}, {idx for idx, _ in cands.values()}, 0
    while i < n and out:
        t = toks[i]
        if t.val in ("{", "(", "[") and i in m: i = m[i] + 1; continue
        if t.kind == "id" and _is_bare(toks, i):
            prev, nxt_v = (toks[i - 1].val if i > 0 else ""), (toks[i + 1].val if i + 1 < n else "")
            if prev in ("delete", "++", "--") or (nxt_v in (_ASSIGN_OPS | {"++", "--"}) and not (i in bind_idxs and nxt_v == "=")): out.pop(t.val, None)
            if t.val in ("const", "let", "var"):
                for a, b, _, _ in _walk_decls(toks, i, n, m, is_ts)[0]:
                    if a == b and a not in bind_idxs: out.pop(toks[a].val, None)
                    elif a != b: [out.pop(x.val, None) for x in toks[a + 1 : b] if x.kind == "id"]
            elif t.val in ("function", "class"):
                ni = i + 1 + (t.val == "function" and i + 1 < n and toks[i + 1].val == "*")
                if ni < n and toks[ni].kind == "id": out.pop(toks[ni].val, None)
            elif t.val == "import" and i + 1 < n and toks[i + 1].val != "(":
                j = i + 1
                while j < n and toks[j].val != ";" and toks[j].val != "from":
                    if toks[j].kind == "id" and j not in bind_idxs and toks[j].val not in ("type", "as"): out.pop(toks[j].val, None)
                    j += 1
        i += 1
    if not out: return {}
    rm = {v: k for k, v in m.items()}; decl_idxs: set[int] = set()
    for i, t in enumerate(toks):
        if t.kind == "id" and _is_bare(toks, i) and t.val in ("const", "let", "var"):
            for a, b, _, _ in _walk_decls(toks, i, n, m, is_ts)[0]: decl_idxs.add(a) if a == b else decl_idxs.update(_param_bind_idxs(toks, a, b, m, is_ts))
        elif t.kind == "id" and _is_bare(toks, i) and t.val in ("function", "class"):
            ni = i + 1 + (t.val == "function" and i + 1 < n and toks[i + 1].val == "*")
            if ni < n and toks[ni].kind == "id": decl_idxs.add(ni)
        elif t.val == "=>":
            p = _skip_ts_ret_back(toks, i - 1, rm, is_ts)
            if p >= 0 and toks[p].val == ")" and p in rm: decl_idxs |= _param_bind_idxs(toks, rm[p], p, m, is_ts)
            elif p >= 0 and toks[p].kind == "id": decl_idxs.add(p)
        elif t.val == "{" and i in m and i > 0:
            p = (i - 1) if toks[i - 1].val == ")" and (i - 1) in rm else _skip_ts_ret_back(toks, i - 1, rm, is_ts)
            if p >= 0 and toks[p].val == ")" and p in rm and (toks[rm[p] - 1].val if rm[p] > 0 else "") not in ("if", "while", "switch", "with", "for"):
                decl_idxs |= _param_bind_idxs(toks, rm[p], p, m, is_ts)
    for i, t in enumerate(toks):
        if not out: break
        if t.kind != "id" or t.val not in out or i == out[t.val] or i in decl_idxs or not _is_bare(toks, i): continue
        if i > 0 and toks[i - 1].val in ("{", ",") and i + 1 < n and toks[i + 1].val == ":": continue
        if _is_st_shadowed(toks, i, m, rm, is_ts, t.val, out[t.val]): continue
        prev = toks[i - 1].val if i > 0 else ""
        p1 = skip_generic(toks, i + 1) if is_ts and i + 1 < n and toks[i + 1].val == "<" else i + 1
        ok_call = prev not in ("new", "delete", "++", "--") and (
            (p1 < n and toks[p1].val == "(")
            or (i + 3 < n and toks[i + 1].val == "." and toks[i + 2].kind == "id" and toks[i + 2].val == "agent" and (p2 := skip_generic(toks, i + 3) if is_ts and toks[i + 3].val == "<" else i + 3) < n and toks[p2].val == "(")
        )
        if not ok_call: out.pop(t.val, None)
    return out
def _is_st_shadowed(toks: list[Tok], root_idx: int, m: dict[int, int], rm: dict[int, int], is_ts: bool, nm: str, bind_idx: int) -> bool:
    blocks = [(k, m[k]) for k in range(root_idx) if toks[k].val == "{" and k in m and m[k] > root_idx]
    for ob, cb in blocks:
        ps = _arrow_or_fn_params(toks, ob - 1, m, rm, is_ts)
        if nm in ps or "*" in ps: return True
        j = ob + 1
        while j < cb:
            t = toks[j]
            if t.val == "{" and j in m: j = m[j] + 1; continue
            if t.kind == "id" and _is_bare(toks, j):
                if t.val in ("const", "let", "var") and any((a == b and a != bind_idx and toks[a].val == nm) or (a != b and any(x.kind == "id" and x.val == nm for x in toks[a + 1 : b])) for a, b, _, _ in _walk_decls(toks, j, cb, m, is_ts)[0]): return True
                if t.val in ("function", "class") and (ni := j + 1 + (t.val == "function" and j + 1 < cb and toks[j + 1].val == "*")) < cb and toks[ni].kind == "id" and toks[ni].val == nm: return True
            j += 1
    k = root_idx - 1
    while k >= 0 and toks[k].val not in (";", "{", "}"):
        if toks[k].val == "=>":
            if nm in _arrow_or_fn_params(toks, k, m, rm, is_ts): return True
            k -= 1; continue
        if toks[k].val == ",":
            k -= 1
            while k >= 0 and toks[k].val not in ("(", "[", ";", "{", "}"):
                k = (rm[k] - 1) if toks[k].val in (")", "]", "}") and k in rm else (k - 1)
            if k < 0 or toks[k].val in (";", "{", "}"): break
            k -= 1; continue
        k = (rm[k] - 1) if toks[k].val in (")", "]", "}") and k in rm else (k - 1)
    f_lo, f_hi = next(((ob + 1, cb) for ob, cb in reversed(blocks) if _is_fn_hdr(toks, ob - 1, rm, is_ts)), (0, len(toks)))
    j = f_lo
    while j < f_hi:
        t = toks[j]
        if t.val == "{" and j in m and _is_fn_hdr(toks, j - 1, rm, is_ts): j = m[j] + 1; continue
        if t.kind == "id" and _is_bare(toks, j) and t.val in ("function", "class") and (cb := (_extract_cb(toks, j, f_hi, m, is_ts) if t.val == "function" else _parse_class(toks, j, f_hi, m, is_ts))) is not None: j = cb[2] if t.val == "function" else cb[4]; continue
        if t.kind == "id" and _is_bare(toks, j) and t.val == "var" and any((a == b and a != bind_idx and toks[a].val == nm) or (a != b and any(x.kind == "id" and x.val == nm for x in toks[a + 1 : b])) for a, b, _, _ in _walk_decls(toks, j, f_hi, m, is_ts)[0]): return True
        j += 1
    return False
def _is_chained_expect(toks: list[Tok], i: int, s: int, e: int, m: dict[int, int], rm: dict[int, int], st_roots: dict[str, int] | None, is_ts: bool = False) -> bool:
    if not st_roots or i < s + 2 or toks[i].kind != "id" or toks[i].val != "expect": return False
    if toks[i - 1].val != "." or toks[i - 2].val != ")" or i + 1 >= e or toks[i + 1].val != "(" or i + 1 not in m or m[i + 1] >= e: return False
    k = m[i + 1] + 1
    while k + 1 < e and toks[k].val == "." and toks[k + 1].kind == "id":
        prop = toks[k + 1].val
        if prop in ("not", "resolves", "rejects"): k += 2; continue
        if prop in _MOCK_MATCHERS and k + 2 < e and toks[k + 2].val == "(": return False
        break
    cur, saw_verb = i, False
    while cur >= s + 2 and toks[cur - 1].val == "." and toks[cur - 2].val == ")" and cur - 2 in rm and rm[cur - 2] >= s:
        op = rm[cur - 2]
        if op >= s + 2 and toks[op - 1].kind == "id" and toks[op - 2].val == ".":
            meth = toks[op - 1].val
            if meth in _SUPERTEST_VERBS: saw_verb = True
            elif meth not in _SUPERTEST_CHAIN_METHODS: return False
            if op - 3 >= s and toks[op - 3].val == ")" and op - 3 in rm and rm[op - 3] >= s: cur = op - 1; continue
            if meth == "agent" and op - 3 >= s and toks[op - 3].kind == "id" and _is_bare(toks, op - 3) and not (op - 4 >= s and toks[op - 4].val == "new"):
                nm = toks[op - 3].val
                return saw_verb and nm in st_roots and not _is_st_shadowed(toks, op - 3, m, rm, is_ts, nm, st_roots[nm])
            return False
        if op >= s + 1 and toks[op - 1].kind == "id" and _is_bare(toks, op - 1) and not (op - 2 >= s and toks[op - 2].val == "new"):
            nm = toks[op - 1].val
            return saw_verb and nm in st_roots and not _is_st_shadowed(toks, op - 1, m, rm, is_ts, nm, st_roots[nm])
        return False
    return False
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
_MIXED_OBJ_MATCHERS = frozenset({"toEqual", "toStrictEqual", "toMatchObject"})
_WILDCARD_MATCHERS = frozenset({"anything", "any", "objectContaining", "arrayContaining", "stringContaining", "stringMatching", "not"})
_CAST_STOP_OPS = frozenset({"?", ":", ",", "&&", "||", "??", "==", "!=", "===", "!==", "+", "-", "*", "/", "%", "**", "=", "+=", "-=", "*=", "/=", "%=", "**=", "&&=", "||=", "??="})
def _is_mock_expr(expr: list[Tok]) -> bool: return any(expr[i].val == "mock" and expr[i + 1].val == "." and expr[i + 2].kind == "id" and expr[i + 2].val in _MOCK_PROPS and expr[i - 1].val == "." for i in range(1, len(expr) - 2))
def _has_mock_prop(expr: list[Tok]) -> bool:
    return any(
        (expr[i].kind == "id" and expr[i].val == "mock" and expr[i - 1].val in (".", "?."))
        or (expr[i].kind == "str" and unquote_str(expr[i]) == "mock" and expr[i - 1].val == "[")
        for i in range(1, len(expr))
    )
def _has_wildcard_expected(expr: list[Tok]) -> bool:
    rm = {v: k for k, v in match_delims(expr).items()}
    for i in range(1, len(expr) - 1):
        p = expr[i]
        if not ((p.val in (".", "?.") and expr[i + 1].kind == "id" and expr[i + 1].val in _WILDCARD_MATCHERS) or (p.val == "[" and expr[i + 1].kind == "str" and unquote_str(expr[i + 1]) in _WILDCARD_MATCHERS)): continue
        j = i - 1
        while j >= 0 and expr[j].val == ")": j = rm[j] if j in rm else j - 1
        if j >= 0 and expr[j].val == "(":
            base = _strip_ts_casts(expr[j : i], True)
            if len(base) == 1 and base[0].kind == "id" and base[0].val == "expect": return True
        elif j >= 0 and expr[j].kind == "id" and expr[j].val == "expect" and _is_bare(expr, j): return True
    return False
def _is_cast_tail(tail: list[Tok]) -> bool:
    if not tail: return False
    om, gd, i = match_delims(tail), 0, 0
    while i < len(tail):
        t = tail[i]
        if t.val in ("(", "[", "{") and i in om: i = om[i] + 1; continue
        if t.kind == "op" and t.val == "<": gd += 1; i += 1; continue
        if t.kind == "op" and t.val in (">", ">>", ">>>") and gd > 0: gd = max(0, gd - len(t.val)); i += 1; continue
        if gd == 0 and t.val in _CAST_STOP_OPS: return False
        i += 1
    return gd == 0
def _strip_ts_casts(expr: list[Tok], is_ts: bool) -> list[Tok]:
    toks = _unwrap(expr)
    while is_ts and toks:
        if toks[-1].kind == "op" and toks[-1].val == "!": toks = _unwrap(toks[:-1]); continue
        om, cut, i = match_delims(toks), -1, 0
        while i < len(toks):
            t = toks[i]
            if t.val in ("(", "[", "{") and i in om: i = om[i] + 1; continue
            if t.kind == "id" and t.val in ("as", "satisfies") and _is_bare(toks, i): cut = i; break
            i += 1
        if cut > 0 and _is_cast_tail(toks[cut + 1 :]): toks = _unwrap(toks[:cut]); continue
        break
    return toks
def _parse_plain_obj(expr: list[Tok], is_ts: bool) -> dict[str, list[Tok]] | None:
    toks = _strip_ts_casts(expr, is_ts)
    if len(toks) < 2 or toks[0].val != "{" or toks[-1].val != "}": return None
    om = match_delims(toks)
    if om.get(0) != len(toks) - 1: return None
    out: dict[str, list[Tok]] = {}
    if len(toks) == 2: return out
    for item in split_args(toks, 0, len(toks) - 1, om, is_ts=is_ts):
        if len(item) == 1 and item[0].kind == "id": key, val = item[0].val, item
        elif len(item) >= 3 and item[1].val == ":" and (item[0].kind == "id" or (item[0].kind == "str" and unquote_str(item[0]) is not None)):
            key, val = (item[0].val if item[0].kind == "id" else str(unquote_str(item[0]))), item[2:]
        else: return None
        if key == "__proto__" or key in out: return None
        out[key] = val
    return out
def _parse_plain_arr(expr: list[Tok], is_ts: bool) -> list[list[Tok]] | None:
    toks = _strip_ts_casts(expr, is_ts)
    if len(toks) < 2 or toks[0].val != "[" or toks[-1].val != "]": return None
    om = match_delims(toks)
    if om.get(0) != len(toks) - 1: return None
    if len(toks) == 2: return []
    items, cur, i = [], [], 1
    while i < len(toks) - 1:
        t = toks[i]
        if t.val == ",":
            if not cur: return None
            items.append(cur); cur = []; i += 1; continue
        if not cur and t.val == "...": return None
        if t.val in ("(", "[", "{") and i in om and om[i] < len(toks) - 1: cur.extend(toks[i : om[i] + 1]); i = om[i] + 1; continue
        if is_ts and t.kind == "op" and t.val == "<" and i < (j := skip_generic(toks, i)) <= len(toks) - 1: cur.extend(toks[i:j]); i = j; continue
        cur.append(t); i += 1
    if cur: items.append(cur)
    return items
def _is_trivial_ternary(toks: list[Tok], is_ts: bool) -> bool:
    om, q_idx, c_idx, nest, i = match_delims(toks), -1, -1, 0, 0
    while i < len(toks):
        t = toks[i]
        if t.val in ("(", "[", "{") and i in om: i = om[i] + 1; continue
        if t.val == "?":
            if q_idx < 0: q_idx = i
            else: nest += 1
        elif t.val == ":" and q_idx >= 0:
            if nest == 0: c_idx = i; break
            nest -= 1
        i += 1
    if q_idx < 0 or c_idx < 0: return False
    cond, tv, fv = _strip_ts_casts(toks[:q_idx], is_ts), _strip_ts_casts(toks[q_idx + 1 : c_idx], is_ts), _strip_ts_casts(toks[c_idx + 1 :], is_ts)
    return _lit_val(cond) is not None or _is_hollow_eq(tv, fv)
def _has_real_val(av: list[Tok], ev: list[Tok], is_ts: bool, prop: str, depth: int = 0) -> bool:
    if depth > 6 or not av or not ev or _has_mock_prop(av) or _has_wildcard_expected(ev): return False
    sa, se = _strip_ts_casts(av, is_ts), _strip_ts_casts(ev, is_ts)
    if not sa or not se or _lit_val(sa) is not None or _is_hollow_eq(sa, se) or _is_trivial_ternary(sa, is_ts): return False
    if sa[0].val == "{":
        return (ao := _parse_plain_obj(sa, is_ts)) is not None and (eo := _parse_plain_obj(se, is_ts)) is not None and any(k in eo and _has_real_val(v, eo[k], is_ts, prop, depth + 1) for k, v in ao.items())
    if sa[0].val == "[":
        return (aa := _parse_plain_arr(sa, is_ts)) is not None and (ea := _parse_plain_arr(se, is_ts)) is not None and any(i < len(ea) and _has_real_val(v, ea[i], is_ts, prop, depth + 1) for i, v in enumerate(aa))
    if prop == "toMatchObject" and se[0].val == "{":
        return (eo := _parse_plain_obj(se, is_ts)) is not None and bool(eo) and any(_has_real_val(sa, ev_item, is_ts, prop, depth + 1) for ev_item in eo.values())
    return True
def _has_real_obj_prop(actual: list[Tok], prop: str, margs: list[list[Tok]], neg: bool, is_ts: bool, is_rr: bool) -> bool:
    if neg or is_rr or prop not in _MIXED_OBJ_MATCHERS or len(margs) != 1: return False
    ao, eo = _parse_plain_obj(actual, is_ts), _parse_plain_obj(margs[0], is_ts)
    return ao is not None and eo is not None and any(k in eo and _has_real_val(v, eo[k], is_ts, prop, 1) for k, v in ao.items())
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
def _skip_ts_ret_fwd(toks: list[Tok], p: int, e: int, m: dict[int, int], is_ts: bool, allow_arrow: bool = False) -> int:
    if not (is_ts and p < e and toks[p].val == ":"): return p
    st, p, want, gd = p, p + 1, True, 0
    while p < e:
        tv = toks[p].val
        if gd > 0:
            if tv in ("{", "[", "("):
                if p not in m: return e
                p = m[p] + 1
            elif tv in (")", "]", "}", ";"): break
            elif toks[p].kind == "op" and tv == "<": gd += 1; p += 1
            elif toks[p].kind == "op" and tv in (">", ">>", ">>>"): gd = max(0, gd - len(tv)); want = gd > 0; p += 1
            else: p += 1
        elif tv in (";", ")", "]", "}") or (not want and (tv in ("{", ",", "=") or (allow_arrow and tv == "=>") or (p > st + 1 and toks[p].line > toks[p - 1].line and tv not in (_CONT_OPS | {"|", "&"}) and toks[p - 1].val not in (_CONT_OPS | {"|", "&"})))): break
        elif toks[p].kind == "op" and tv == "<": gd, p = 1, p + 1
        elif tv in ("|", "&", "?", ":", ".", "?.") or (tv == "=>" and not allow_arrow) or (toks[p].kind == "id" and toks[p].val in _RET_TYPE_KW): want, p = True, p + 1
        elif tv not in ("{", "[", "(") or p in m: want, p = False, _step(toks, p, m, is_ts)
        else: return e
    return p
def _extract_cb(toks: list[Tok], s: int, e: int, m: dict[int, int], is_ts: bool, stop_nl: bool = False) -> tuple[int, int, int, list[str], bool] | None:
    if (i := s + (is_a := s < e and toks[s].kind == "id" and toks[s].val == "async")) >= e: return None
    if toks[i].kind == "id" and toks[i].val == "function":
        j = i + 1 + (i + 1 < e and toks[i + 1].val == "*"); j += j < e and toks[j].kind == "id"; j = skip_generic(toks, j) if is_ts and j < e and toks[j].val == "<" else j
        if j >= e or toks[j].val != "(" or j not in m or m[j] >= e: return None
        k, ps = m[j] + 1, _pparams(toks, j, m[j], m, is_ts)
        if is_ts and k < e and toks[k].val == ":": k = _skip_ts_ret_fwd(toks, k, e, m, is_ts, False)
        else:
            while k < e and toks[k].val != "{": k = _step(toks, k, m, is_ts)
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
def _to_pass_cb(toks: list[Tok], open_p: int, close_p: int, m: dict[int, int], is_ts: bool) -> tuple[int, int, int, list[str], bool] | None:
    if not (bounds := _arg_bounds(toks, open_p, close_p, m, is_ts)) or len(bounds) > 2: return None
    a, b = bounds[0]
    while a < b and toks[a].val == "(" and a in m and m[a] == b - 1: a, b = a + 1, b - 1
    if a >= b or (cb := _extract_cb(toks, a, b, m, is_ts)) is None: return None
    return cb if cb[2] == b else None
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
_PAREN_CTRL_KW = frozenset({"if", "for", "while", "switch", "with"})
_NON_METHOD_KW = _PAREN_CTRL_KW | frozenset({"catch", "case"})
_METHOD_PREV = frozenset({"{", ",", ";", "}", "async", "static", "get", "set", "*", "]", "function"})
def _is_iife_brace(toks: list[Tok], close_b: int, end: int) -> bool:
    if close_b + 1 < end and toks[close_b + 1].val == "(": return True
    return close_b + 2 < end and toks[close_b + 1].val == ")" and toks[close_b + 2].val == "("
def _prev_non_generic(toks: list[Tok], p: int, start: int) -> int:
    if p >= start and toks[p].kind == "op" and toks[p].val in (">", ">>", ">>>"):
        gd = len(toks[p].val); p -= 1
        while p >= start and gd > 0:
            if toks[p].kind == "op" and toks[p].val in (">", ">>", ">>>"): gd += len(toks[p].val)
            elif toks[p].kind == "op" and toks[p].val == "<": gd -= 1
            p -= 1
    return p
def _is_fn_or_method_hdr(toks: list[Tok], op: int, start: int) -> bool:
    p = _prev_non_generic(toks, op - 1, start)
    if p >= start and toks[p].kind == "id" and toks[p].val == "function": return True
    if p > start and toks[p].val == "*" and toks[p - 1].kind == "id" and toks[p - 1].val == "function": return True
    return p >= start and toks[p].kind == "id" and toks[p].val not in _NON_METHOD_KW and (p == start or toks[p - 1].val in _METHOD_PREV)
def _skip_ts_ret_hdr(toks: list[Tok], end_i: int, start: int, m: dict[int, int], rm: dict[int, int], is_ts: bool, before_arrow: bool) -> int:
    if not is_ts or end_i < start or toks[end_i].val in (":", ";", ",", "=", "{", "=>"): return end_i
    j, gd, target = end_i, 0, end_i + 1
    while j >= start:
        tv = toks[j].val
        if tv in (";", "{", "(", "[") or (gd == 0 and tv in (",", "=")): break
        if tv == "=>":
            if before_arrow or gd > 0 or j - 1 < start or toks[j - 1].val != ")": break
            j -= 1; continue
        if tv == ":" and gd == 0:
            if j < end_i and j - 1 >= start and toks[j - 1].val == ")" and j - 1 in rm and (lp := rm[j - 1]) >= start:
                hdr_ok = (_can_be_arrow(toks, lp) and _is_ts_type_colon(toks, j, m, rm, is_ts)) if before_arrow else _is_fn_or_method_hdr(toks, lp, start)
                if hdr_ok and _skip_ts_ret_fwd(toks, j, target + 1, m, is_ts, allow_arrow=before_arrow) == target:
                    return j - 1
            j -= 1; continue
        if tv in (")", "]", "}"):
            if j in rm and rm[j] >= start: j = rm[j] - 1; continue
            break
        if toks[j].kind == "op" and tv in (">", ">>", ">>>"): gd += len(tv)
        elif toks[j].kind == "op" and tv == "<" and gd > 0: gd -= 1
        j -= 1
    return end_i
def _arrow_params_before(toks: list[Tok], arrow_i: int, start: int, m: dict[int, int], rm: dict[int, int], is_ts: bool) -> tuple[str, ...]:
    p = _skip_ts_ret_hdr(toks, arrow_i - 1, start, m, rm, is_ts, True)
    if p >= start and toks[p].kind == "id": return (toks[p].val,)
    if p >= start and toks[p].val == ")" and p in rm and rm[p] >= start: return tuple(_pparams(toks, rm[p], p, m, is_ts))
    return ()
def _brace_frame(toks: list[Tok], k: int, start: int, end: int, m: dict[int, int], rm: dict[int, int], is_ts: bool) -> tuple[str, tuple[str, ...]]:
    if k <= start or k not in m or m[k] >= end: return ("block", ())
    if toks[k - 1].val == "=>":
        return ("block", ()) if _is_iife_brace(toks, m[k], end) else ("fn", _arrow_params_before(toks, k - 1, start, m, rm, is_ts))
    if toks[k - 1].kind == "id" and toks[k - 1].val == "catch": return ("catch", ())
    p_end = _skip_ts_ret_hdr(toks, k - 1, start, m, rm, is_ts, False)
    if p_end >= start and toks[p_end].val == ")" and p_end in rm and rm[p_end] >= start:
        op = rm[p_end]; ps = tuple(_pparams(toks, op, p_end, m, is_ts)); p = _prev_non_generic(toks, op - 1, start)
        if p >= start and toks[p].kind == "id" and toks[p].val == "catch": return ("catch", ps)
        if _is_iife_brace(toks, m[k], end): return ("block", ())
        if _is_fn_or_method_hdr(toks, op, start): return ("fn", ps)
    return ("block", ())
def _has_var_decl(toks: list[Tok], bs: int, be: int, m: dict[int, int], recv: str, stop_i: int) -> bool:
    def _pat_has(s: int, e: int, in_pat: bool = False) -> bool:
        k = s
        while k < e:
            if toks[k].val == "=":
                k += 1
                while k < e and toks[k].val not in (",", ";"):
                    if toks[k].val in ("(", "[", "{") and k in m: k = m[k] + 1
                    else: k += 1
                continue
            if toks[k].val in ("{", "[") and k in m and m[k] < e:
                if _pat_has(k + 1, m[k], True): return True
                k = m[k] + 1; continue
            if toks[k].kind == "id" and toks[k].val == recv and (k == s or toks[k - 1].val in (",", ":", "{", "[", "...")):
                nxt = toks[k + 1].val if k + 1 < e else ""
                if nxt in ("", "=", ",", ";", "}", "]", "of", "in") or (not in_pat and nxt == ":") or (k + 1 < e and toks[k + 1].line > toks[k].line): return True
            k += 1
        return False
    i = bs; lim = min(be, stop_i)
    while i < lim:
        if toks[i].val == "{" and i in m: i = m[i] + 1; continue
        if toks[i].kind == "id" and toks[i].val in ("const", "let", "var") and _is_bare(toks, i):
            j = i + 1
            while j < be and toks[j].val != ";":
                if toks[j].val in ("(", "[", "{") and j in m: j = m[j] + 1
                elif j > i + 1 and toks[j].line > toks[j - 1].line and toks[j - 1].val not in _CONT_OPS and toks[j].val not in _CONT_OPS: break
                else: j += 1
            if _pat_has(i + 1, j): return True
            i = j; continue
        i += 1
    return False
def _is_stmt_start(toks: list[Tok], p: int, bs: int, rm: dict[int, int]) -> bool:
    if p <= bs: return True
    prev = toks[p - 1]
    if prev.val in (";", "}"): return True
    if prev.val in ("else", "try", "finally", "do", "?", ":", "=>", "&&", "||", "??"): return False
    if prev.val == ")" and p - 1 in rm and (op := rm[p - 1]) > bs and ((toks[op - 1].kind == "id" and toks[op - 1].val in _PAREN_CTRL_KW) or (op - 2 >= bs and toks[op - 1].val == "await" and toks[op - 2].val == "for")): return False
    return toks[p].line > prev.line and prev.val not in _CONT_OPS
def _has_direct_plan(toks: list[Tok], bs: int, be: int, m: dict[int, int], rm: dict[int, int], is_ts: bool, recv: str) -> bool:
    i = bs
    while i < be:
        if toks[i].val in ("{", "(", "[") and i in m: i = m[i] + 1; continue
        if toks[i].kind == "id" and toks[i].val == recv and _is_bare(toks, i) and _is_stmt_start(toks, i, bs, rm):
            if i + 3 < be and toks[i + 1].val == "." and toks[i + 2].kind == "id" and toks[i + 2].val == "plan" and toks[i + 3].val == "(" and i + 3 in m and m[i + 3] < be:
                pargs = split_args(toks, i + 3, m[i + 3], m, is_ts=is_ts)
                if len(pargs) == 1 and len(pargs[0]) == 1 and pargs[0][0].kind == "num" and pargs[0][0].val.isdigit() and int(pargs[0][0].val) >= 1: return True
                i = m[i + 3] + 1; continue
        i += 1
    return False
def _has_nested_assert_fail(toks: list[Tok], bs: int, be: int, m: dict[int, int], rm: dict[int, int], is_ts: bool, recv: str) -> bool:
    def _scan(s: int, e: int, in_fn: bool) -> bool:
        i = s
        while i < e:
            if toks[i].val == "{" and i in m and m[i] < e:
                kind, ps = _brace_frame(toks, i, s, e, m, rm, is_ts)
                if not (kind in ("fn", "catch") and recv in ps) and not _has_var_decl(toks, i + 1, m[i], m, recv, m[i]):
                    if _scan(i + 1, m[i], in_fn or kind == "fn"): return True
                i = m[i] + 1; continue
            if in_fn and toks[i].kind == "id" and toks[i].val == recv and _is_bare(toks, i):
                if i + 5 < e and toks[i + 1].val == "." and toks[i + 2].val == "assert" and toks[i + 3].val == "." and toks[i + 4].val == "fail" and toks[i + 5].val == "(": return True
            i += 1
        return False
    return _scan(bs, be, False)
def _is_planned_node_ok(toks: list[Tok], start: int, end: int, m: dict[int, int], rm: dict[int, int], is_ts: bool, target_i: int, recv: str, cb_params: tuple[str, ...]) -> bool:
    if recv not in ("t", "ctx") or target_i < start + 2 or not _is_bare(toks, target_i - 2): return False
    frames: list[tuple[int, int, str, tuple[str, ...]]] = [(start, end, "fn", cb_params)]
    k = start
    while k < target_i:
        if toks[k].val == "{" and k in m and k < target_i < m[k]:
            kind, ps = _brace_frame(toks, k, start, end, m, rm, is_ts)
            frames.append((k + 1, m[k], kind, ps))
        k += 1
    inner_s = frames[-1][0]
    p_aw = target_i - 2 - (target_i - 3 >= inner_s and toks[target_i - 3].kind == "id" and toks[target_i - 3].val == "await")
    in_nested = False
    if p_aw > inner_s and toks[p_aw - 1].val == "=>":
        if recv in _arrow_params_before(toks, p_aw - 1, inner_s, m, rm, is_ts): return False
        in_nested = True
    own_idx = -1
    for fi in range(len(frames) - 1, -1, -1):
        fbs, fbe, kind, ps = frames[fi]
        if kind == "catch" and recv in ps: return False
        if kind == "fn" and recv in ps: own_idx = fi; break
        if kind in ("fn", "catch"): in_nested = True
    if own_idx < 0: return False
    own_s, own_e, _, _ = frames[own_idx]
    for fbs, fbe, _, _ in frames[own_idx:]:
        if _has_var_decl(toks, fbs, fbe, m, recv, target_i): return False
    if not _has_direct_plan(toks, own_s, own_e, m, rm, is_ts, recv): return False
    return in_nested or _has_nested_assert_fail(toks, own_s, own_e, m, rm, is_ts, recv)
def _analyze_body(toks: list[Tok], start: int, end: int, m: dict[int, int], is_ts: bool, st_roots: dict[str, int] | None = None, hollow_spans: list[tuple[int, int]] | None = None, *, _depth: int = 0, _cb_params: tuple[str, ...] = ()) -> tuple[int, int, list[int]]:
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
        while i < e:
            if hit := next((re_ for rs, re_ in sk if rs <= i < re_), None): i = hit; continue
            if (t := toks[i]).kind == "id" and t.val == "expect" and _is_bare(toks, i) and (j := skip_generic(toks, j0) if is_ts and (j0 := i + (3 if i + 2 < e and toks[i + 1].val == "." and toks[i + 2].val == "soft" else 1)) < e and toks[j0].val == "<" else i + (3 if i + 2 < e and toks[i + 1].val == "." and toks[i + 2].val == "soft" else 1)) < e and toks[j].val == "(" and j in m and m[j] < e:
                actual, k, neg, is_rr, matched = toks[j + 1 : m[j]], m[j] + 1, False, False, False
                while k + 1 < e and toks[k].val == "." and toks[k + 1].kind == "id":
                    if (prop := toks[k + 1].val) in ("not", "resolves", "rejects"): neg ^= (prop == "not"); is_rr |= prop in ("resolves", "rejects"); k += 2; continue
                    if k + 2 < e and toks[k + 2].val == "(" and k + 2 in m and m[k + 2] < e:
                        margs, i, matched = split_args(toks, k + 2, m[k + 2], m, is_ts=is_ts), m[k + 2] + 1, True
                        if prop == "toPass" and not neg and not is_rr and _depth < 8 and (cb := _to_pass_cb(toks, j, m[j], m, is_ts)) is not None:
                            mk_i, rl_i, hl_i = _analyze_body(toks, cb[0], cb[1], m, is_ts, st_roots, hollow_spans, _depth=_depth + 1)
                            if mk_i or rl_i or hl_i:
                                mock_n += mk_i; real_n += rl_i; hollow.extend(hl_i); break
                        raw_m = prop in _MOCK_MATCHERS or _is_mock_expr(actual)
                        mixed_r = raw_m and prop not in _MOCK_MATCHERS and _is_mock_expr(actual) and _has_real_obj_prop(actual, prop, margs, neg, is_ts, is_rr)
                        is_h = (not raw_m) and _is_hollow_expect(actual, prop, margs, neg)
                        mock_n += raw_m and not mixed_r; real_n += mixed_r or ((not raw_m) and (not is_h))
                        if is_h: hollow.append(t.line); (hollow_spans.append((t.line, toks[i - 1].line)) if hollow_spans is not None else None)
                        break
                    k += 2
                if matched: continue
            if _is_chained_expect(toks, i, s, e, m, rm, st_roots, is_ts):
                bounds = _arg_bounds(toks, i + 1, m[i + 1], m, is_ts)
                if not bounds or any(_extract_cb(toks, a, b, m, is_ts) is not None for a, b in bounds): i += 1; continue
                args, i = split_args(toks, i + 1, m[i + 1], m, is_ts=is_ts), m[i + 1] + 1
                is_m = any(_is_mock_expr(a) for a in args)
                is_h = (not is_m) and len(args) == 1 and _lit_val(args[0]) == ("bool", True)
                mock_n += is_m; real_n += (not is_m and not is_h)
                if is_h:
                    hollow.append(t.line)
                    if hollow_spans is not None: hollow_spans.append((t.line, toks[i - 1].line))
                continue
            if t.kind == "id" and t.val == "assert" and (_is_bare(toks, i) or (i >= 2 and toks[i - 1].val == "." and toks[i - 2].val in ("t", "ctx"))) and i + 1 < e and toks[i + 1].val == "(" and i + 1 in m and m[i + 1] < e: st_ln = t.line if i < 2 or _is_bare(toks, i) else toks[i - 2].line; args, i = split_args(toks, i + 1, m[i + 1], m, is_ts=is_ts), m[i + 1] + 1; mock_n += bool(args and _is_mock_expr(args[0])); is_h = bool(args and not _is_mock_expr(args[0]) and (la := _lit_val(args[0])) and _is_truthy(la)); real_n += bool(args and not _is_mock_expr(args[0]) and not is_h); ((hollow.append(t.line), (hollow_spans.append((st_ln, toks[i - 1].line)) if hollow_spans is not None else None)) if is_h else None); continue
            if t.kind == "id" and t.val == "assert" and (_is_bare(toks, i) or (i >= 2 and toks[i - 1].val == "." and toks[i - 2].val in ("t", "ctx"))) and i + 3 < e and toks[i + 1].val == "." and toks[i + 2].kind == "id" and toks[i + 3].val == "(" and i + 3 in m and m[i + 3] < e:
                ti = i; st_ln = t.line if i < 2 or _is_bare(toks, i) else toks[i - 2].line; meth, args, i = toks[i + 2].val, split_args(toks, i + 3, m[i + 3], m, is_ts=is_ts), m[i + 3] + 1; is_m = any(_is_mock_expr(a) for a in args[:2]); is_h = (not is_m) and ((meth == "ok" and bool(args) and bool(la := _lit_val(args[0])) and _is_truthy(la)) or (meth in _ASSERT_EQ and len(args) >= 2 and _is_hollow_eq(args[0], args[1]))); mock_n += is_m; real_n += (not is_m and not is_h)
                if is_h and not (meth == "ok" and ti >= s + 2 and toks[ti - 1].val == "." and _is_planned_node_ok(toks, s, e, m, rm, is_ts, ti, toks[ti - 2].val, _cb_params if s == start and e == end else ())):
                    hollow.append(t.line)
                    if hollow_spans is not None: hollow_spans.append((st_ln, toks[i - 1].line))
                continue
            if t.kind == "id" and t.val == "sinon" and _is_bare(toks, i) and i + 4 < e and toks[i + 1].val == "." and toks[i + 2].val == "assert" and toks[i + 3].val == "." and toks[i + 4].val in _SINON_CALLS: mock_n += 1; i += 5; continue
            i += 1
    return mock_n, real_n, hollow
def _test_line_spans(path: str, source: str, *, _parsed: tuple[list[Tok], list[Comment], dict[int, int]] | None = None) -> dict[str, list[tuple[int, int]]]:
    if _parsed is None: toks, _ = tokenize_ts(source); m = match_delims(toks)
    else: toks, _, m = _parsed
    is_ts = is_ts_path(path); spans: dict[str, list[tuple[int, int]]] = {}
    def _walk(s: int, e: int, prefix: tuple[str, ...]) -> None:
        idx = s
        while idx < e:
            if (p := _parse_test_call(toks, idx, m, is_ts)) is None: idx += 1; continue
            kind, name, (bs, be), nxt, _ = p; hdr_ln, end_ln, idx = toks[idx].line, toks[nxt - 1].line, nxt
            if kind == "suite": _walk(bs, be, (*prefix, name))
            else: spans.setdefault(" > ".join((*prefix, name)), []).append((hdr_ln, end_ln))
    _walk(0, len(toks), ()); return spans
def _ts_mock_context(path: str, source: str, *, _parsed: tuple[list[Tok], list[Comment], dict[int, int]] | None = None) -> tuple[set[int], dict[int, list[tuple[int, int]]]]:
    if _parsed is None: toks, _ = tokenize_ts(source); m = match_delims(toks)
    else: toks, _, m = _parsed
    is_ts = is_ts_path(path)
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
def _pat_ids(toks: list[Tok], a: int, b: int) -> set[str]:
    return {toks[j].val for j in range(a, b + 1) if toks[j].kind == "id" and (j == b or toks[j + 1].val != ":")}
def _encl_brace(toks: list[Tok], k: int) -> int:
    d = 0
    while k >= 0:
        tk = toks[k]
        if tk.kind == "punc" and tk.val in "})]": d += 1
        elif tk.kind == "punc" and tk.val in "{([":
            if d == 0: return k
            d -= 1
        k -= 1
    return -1
def _is_ts_type_colon(toks: list[Tok], c_idx: int, m: dict[int, int], rm: dict[int, int], is_ts: bool) -> bool:
    if not is_ts or c_idx <= 0 or toks[c_idx].val != ":": return False
    d, k, n = 0, c_idx - 1, len(toks)
    while k >= 0:
        tk = toks[k]
        if tk.kind == "punc" and tk.val in "})]": d += 1
        elif tk.kind == "punc" and tk.val in "{([":
            if d == 0: break
            d -= 1
        elif d == 0 and tk.kind == "op" and tk.val == "?" and k < c_idx - 1: return False
        elif d == 0 and tk.val in (";", "=", "=>"): break
        k -= 1
    def _is_tb() -> bool:
        eb = k if k >= 0 and toks[k].val == "{" else _encl_brace(toks, k)
        return eb >= 0 and toks[eb].val == "{" and eb in m and ((eb >= 2 and toks[eb - 1].kind == "id" and toks[eb - 2].kind == "id" and toks[eb - 2].val == "interface") or (eb >= 3 and toks[eb - 1].val == "=" and toks[eb - 2].kind == "id" and toks[eb - 3].kind == "id" and toks[eb - 3].val == "type") or (eb >= 1 and toks[eb - 1].val == ":" and _is_ts_type_colon(toks, eb - 1, m, rm, is_ts)))
    if toks[c_idx - 1].val == ")" and (c_idx - 1) in rm:
        lp = rm[c_idx - 1]
        if lp > 0 and (toks[lp - 1].val in _CTRL_KW or toks[lp - 1].val == "case"): return False
        if _can_be_arrow(toks, lp) and (ea := _skip_ts_ret_fwd(toks, c_idx, n, m, is_ts, True)) < n and toks[ea].val == "=>": return True
        q, er = _prev_before_generic(toks, lp), _skip_ts_ret_fwd(toks, c_idx, n, m, is_ts, False)
        is_fn_kw = q >= 0 and toks[q].kind == "id" and ((toks[q].val == "function" and _is_bare(toks, q)) or (q > 0 and toks[q - 1].kind == "id" and _is_bare(toks, q - 1) and toks[q - 1].val in ("function", "declare", "abstract")) or (q >= 2 and toks[q - 1].val == "*" and toks[q - 2].kind == "id" and toks[q - 2].val == "function" and _is_bare(toks, q - 2)))
        hdr_ok = is_fn_kw or ((k < 0 or toks[k].val in (";", "{")) and ((lp > 0 and toks[lp - 1].val in ("{", ";", ",", "<", "]")) or (q >= 0 and toks[q].kind == "id" and toks[q].val not in _CTRL_KW and toks[q].val != "case" and (q == 0 or toks[q - 1].val not in (".", "?.")))))
        return hdr_ok and ((er < n and toks[er].val == "{") or ((is_fn_kw or _is_tb()) and (er >= n or toks[er].val in (";", ",", "}") or toks[er].line > toks[er - 1].line)))
    is_fn_p = k >= 0 and toks[k].val == "(" and k in m and ((toks[k - 1].val if k > 0 else "") == "catch" or ((toks[k - 1].val if k > 0 else "") not in _CTRL_KW and m[k] + 1 < n and toks[m[k] + 1].val in ("=>", "{", ":")))
    if toks[c_idx - 1].val in ("}", "]") and (c_idx - 1) in rm:
        po = rm[c_idx - 1]
        return (po > 0 and toks[po - 1].kind == "id" and toks[po - 1].val in ("const", "let", "var") and _is_bare(toks, po - 1)) or (is_fn_p and (po == k + 1 or toks[po - 1].val in (",", "...")))
    id_i = c_idx - 2 if toks[c_idx - 1].val == "?" and c_idx >= 2 else c_idx - 1
    if id_i < 0 or toks[id_i].kind != "id": return False
    if (id_i > 0 and toks[id_i - 1].kind == "id" and toks[id_i - 1].val in ("const", "let", "var") and _is_bare(toks, id_i - 1)) or (is_fn_p and (id_i == k + 1 or toks[id_i - 1].val in ("(", ",", "...") or (toks[id_i - 1].kind == "id" and toks[id_i - 1].val in _CLS_MODS))): return True
    return _is_tb()
def _expect_any_obj_safe(toks: list[Tok], m: dict[int, int], is_ts: bool) -> bool:
    trusted_imp: set[int] = set(); trusted_mods: set[str] = set(); n, i = len(toks), 0
    while i < n:
        t = toks[i]; bare = t.kind == "id" and _is_bare(toks, i)
        if bare and t.val == "import" and i + 1 < n and toks[i + 1].val not in ("(", ".") and toks[i + 1].kind != "str":
            j, imp_ok, is_type_imp = i + 1, set(), (toks[i + 1].kind == "id" and toks[i + 1].val == "type")
            while j < n and toks[j].val not in (";", "from") and not (j > i + 1 and toks[j].line > toks[j - 1].line and toks[j - 1].val != ","):
                if toks[j].val == "{" and j in m:
                    cb, k = m[j], j + 1
                    while k < cb:
                        if toks[k].val == ",": k += 1; continue
                        end = k
                        while end < cb and toks[end].val != ",": end += 1
                        seg = toks[k:end]
                        if len(seg) == 1 and seg[0].kind == "id" and seg[0].val == "expect": imp_ok.add(k)
                        elif any(x.kind == "id" and x.val == "expect" for x in seg) and not (len(seg) >= 3 and seg[0].kind == "id" and seg[0].val == "expect" and seg[1].val == "as"):
                            return False
                        k = end + 1
                    j = cb + 1
                else:
                    if toks[j].kind == "id" and toks[j].val == "expect" and (j + 1 >= n or toks[j + 1].val != "as"): return False
                    j += 1
            if imp_ok:
                if is_type_imp or j + 1 >= n or toks[j].val != "from" or toks[j + 1].kind != "str" or (spec := unquote_str(toks[j + 1])) not in _TRUSTED_EXPECT_MODS: return False
                trusted_imp.update(imp_ok); trusted_mods.add(spec)
            i = j; continue
        if bare and t.val in ("const", "let", "var") and i + 1 < n:
            if any("expect" in _pat_ids(toks, a, b) for a, b, _, _ in _walk_decls(toks, i, n, m, is_ts)[0]): return False
            i += 1; continue
        if t.val in ("{", "[") and i in m and m[i] + 1 < n and toks[m[i] + 1].val in (_ASSIGN_OPS | {"of", "in"}) and "expect" in _pat_ids(toks, i + 1, m[i] - 1): return False
        if t.val == "(" and i in m:
            prev = toks[i - 1].val if i > 0 else ""
            if (prev == "catch" or (prev not in _CTRL_KW and m[i] + 1 < n and (toks[m[i] + 1].val in ("=>", "{") or (is_ts and toks[m[i] + 1].val == ":")))) and any(toks[pi].val == "expect" for pi in _param_bind_idxs(toks, i, m[i], m, is_ts)): return False
        elif bare and t.val in ("function", "class"):
            ni = i + 1 + (t.val == "function" and i + 1 < n and toks[i + 1].val == "*")
            if ni < n and toks[ni].kind == "id" and toks[ni].val == "expect": return False
        elif bare and t.val == "expect" and i not in trusted_imp:
            prev, nxt_v = (toks[i - 1].val if i > 0 else ""), (toks[i + 1].val if i + 1 < n else "")
            if prev in ("delete", "++", "--"): return False
            if nxt_v == "(": i += 1; continue
            if nxt_v == "<":
                g = skip_generic(toks, i + 1) if is_ts else -1
                if g <= i + 1 or g >= n or toks[g].val != "(": return False
                i += 1; continue
            if nxt_v == "." and i + 2 < n and toks[i + 2].kind == "id":
                if toks[i + 2].val == "extend" or (toks[i + 2].val == "any" and (i + 3 >= n or toks[i + 3].val != "(")): return False
                j = i + 1
                while j < n:
                    if toks[j].val in (".", "?.") and j + 1 < n and toks[j + 1].kind == "id": j += 2
                    elif toks[j].val == "[" and j in m: j = m[j] + 1
                    elif toks[j].val == "?." and j + 1 < n and toks[j + 1].val == "[" and j + 1 in m: j = m[j + 1] + 1
                    else: break
                if j < n and toks[j].val in (_ASSIGN_OPS | {"++", "--"}): return False
                i += 1; continue
            return False
        i += 1
    if trusted_mods and any(spec in trusted_mods for _, spec, _, _ in _collect_imports_and_mocks(toks, m, is_ts, "")[1]):
        return False
    return True
def _mut_roots_unsafe(toks: list[Tok], m: dict[int, int], is_ts: bool) -> set[str]:
    bad: set[str] = set(); any_obj_seen, rm, n, i = False, {v: k for k, v in m.items()}, len(toks), 0
    while i < n:
        t = toks[i]; bare = t.kind == "id" and _is_bare(toks, i)
        if bare and t.val == "import" and i + 1 < n and toks[i + 1].val not in ("(", ".") and toks[i + 1].kind != "str":
            j = i + 1
            while j < n and toks[j].val not in (";", "from") and not (j > i + 1 and toks[j].line > toks[j - 1].line and toks[j - 1].val != ","):
                if toks[j].val == "{" and j in m: bad.update(x.val for k, x in enumerate(toks[j + 1 : m[j]], j + 1) if x.kind == "id" and x.val in _MUT_ROOT_NAMES and (k + 1 >= m[j] or toks[k + 1].val != "as")); j = m[j] + 1
                else: (bad.add(toks[j].val) if toks[j].kind == "id" and toks[j].val in _MUT_ROOT_NAMES and (j + 1 >= n or toks[j + 1].val != "as") else None); j += 1
            i = j; continue
        if bare and t.val in ("const", "let", "var") and i + 1 < n:
            ds, _ = _walk_decls(toks, i, n, m, is_ts)
            for a, b, _, _ in ds: bad.update(_pat_ids(toks, a, b) & _MUT_ROOT_NAMES)
            i += 1; continue
        if t.val in ("{", "[") and i in m and m[i] + 1 < n and toks[m[i] + 1].val in (_ASSIGN_OPS | {"of", "in"}):
            bad.update(_pat_ids(toks, i + 1, m[i] - 1) & _MUT_ROOT_NAMES)
        elif t.val == "(" and i in m:
            prev = toks[i - 1].val if i > 0 else ""
            if prev == "catch" or (prev not in _CTRL_KW and m[i] + 1 < n and (toks[m[i] + 1].val in ("=>", "{") or (is_ts and toks[m[i] + 1].val == ":"))):
                bad.update(toks[pi].val for pi in _param_bind_idxs(toks, i, m[i], m, is_ts) if toks[pi].val in _MUT_ROOT_NAMES)
        elif bare and t.val in ("function", "class"):
            ni = i + 1 + (t.val == "function" and i + 1 < n and toks[i + 1].val == "*")
            if ni < n and toks[ni].kind == "id" and toks[ni].val in _MUT_ROOT_NAMES: bad.add(toks[ni].val)
        elif bare and t.val in _MUT_ROOT_NAMES:
            prev, nxt_v = (toks[i - 1].val if i > 0 else ""), (toks[i + 1].val if i + 1 < n else "")
            type_ok = prev in ("instanceof", "typeof", "extends") or (is_ts and (prev in _TS_ONLY_PREV or (prev == ":" and _is_ts_type_colon(toks, i - 1, m, rm, is_ts))))
            any_obj_ok = (
                t.val == "Object"
                and i >= 4
                and prev == "("
                and nxt_v == ")"
                and m.get(i - 1) == i + 1
                and toks[i - 2].kind == "id"
                and toks[i - 2].val == "any"
                and toks[i - 3].val == "."
                and toks[i - 4].kind == "id"
                and toks[i - 4].val == "expect"
                and _is_bare(toks, i - 4)
                and not (i >= 5 and toks[i - 5].kind == "id" and toks[i - 5].val == "new")
            )
            if any_obj_ok:
                any_obj_seen = True
            elif prev in ("delete", "++", "--") or nxt_v in (_ASSIGN_OPS | {"++", "--", "of", "in"}) or (i + 1 < n and toks[i + 1].val == "=>" and prev != ".") or (t.val in ("Object", "Reflect") and nxt_v not in (".", "?.") and not type_ok): bad.add(t.val)
            elif i + 1 < n and toks[i + 1].val in (".", "?."):
                j = i + 1
                while j < n:
                    if toks[j].val in (".", "?.") and j + 1 < n and toks[j + 1].kind == "id": j += 2
                    elif toks[j].val == "[" and j in m: j = m[j] + 1
                    elif toks[j].val == "?." and j + 1 < n and toks[j + 1].val == "[" and j + 1 in m: j = m[j + 1] + 1
                    else: break
                if prev == "delete" or (j < n and toks[j].val in (_ASSIGN_OPS | {"++", "--"})): bad.add(t.val)
            k = i - 1
            while k >= 0 and toks[k].val == "(": k -= 1
            if k >= 2 and toks[k - 1].val == "." and toks[k].val in ("assign", "spyOn", "stub", "replace"):
                safe_assign_create = (
                    t.val == "Object"
                    and toks[k].val == "assign"
                    and k == i - 2
                    and i + 3 < n
                    and toks[i + 1].val == "."
                    and toks[i + 2].kind == "id"
                    and toks[i + 2].val == "create"
                    and toks[i + 3].val == "("
                    and i + 3 in m
                    and m[i + 3] + 1 < n
                    and toks[m[i + 3] + 1].val in (",", ")")
                )
                if not safe_assign_create:
                    bad.add(t.val)
        i += 1
    if any_obj_seen and not _expect_any_obj_safe(toks, m, is_ts): bad.add("Object")
    return bad
def _safe_node_ctors(toks: list[Tok], m: dict[int, int], is_ts: bool) -> set[str]:
    mocked = _collect_imports_and_mocks(toks, m, is_ts, "")[1]
    if any(spec in _SAFE_NODE_CTOR_EXPORTS or spec.startswith(_SAFE_NODE_MOCK_PREFIXES) for _, spec, _, _ in mocked):
        return set()
    rm, n, cands, dup, i = {v: k for k, v in m.items()}, len(toks), {}, set(), 0
    while i < n:
        t = toks[i]
        if t.val in ("{", "(", "[") and i in m:
            i = m[i] + 1; continue
        if t.kind == "id" and t.val == "import" and _is_bare(toks, i):
            if i + 4 < n and toks[i + 1].val == "{" and i + 1 in m and (cb := m[i + 1]) + 2 < n and toks[cb + 1].kind == "id" and toks[cb + 1].val == "from" and toks[cb + 2].kind == "str":
                spec = unquote_str(toks[cb + 2])
                allowed = _SAFE_NODE_CTOR_EXPORTS.get(spec or "")
                k = i + 2
                while k < cb:
                    if toks[k].val == ",":
                        k += 1; continue
                    if toks[k].kind == "id" and toks[k].val == "type" and k + 1 < cb and toks[k + 1].kind == "id" and toks[k + 1].val not in ("as", ","):
                        nm_i = k + 3 if k + 3 < cb and toks[k + 2].val == "as" else k + 1
                        if nm_i < cb and toks[nm_i].kind == "id": dup.add(toks[nm_i].val)
                        k = nm_i + 1; continue
                    if toks[k].kind == "id":
                        orig = toks[k].val
                        loc_i = k + 2 if k + 2 < cb and toks[k + 1].val == "as" and toks[k + 2].kind == "id" else k
                        loc = toks[loc_i].val
                        if allowed and orig in allowed and loc not in _MUT_ROOT_NAMES and loc not in _ASSERT_IDS and loc not in cands:
                            cands[loc] = loc_i
                        else:
                            dup.add(loc)
                        k = loc_i + 1; continue
                    k += 1
                i = cb + 3; continue
            j = i + 1
            while j < n and toks[j].val not in (";", "from"):
                if toks[j].kind == "id" and toks[j].val not in ("type", "as"): dup.add(toks[j].val)
                j += 1
            i = j + 1; continue
        i += 1
    for nm in dup: cands.pop(nm, None)
    if not cands: return set()
    bind_idxs = set(cands.values())
    for i, t in enumerate(toks):
        if not cands: break
        bare = t.kind == "id" and _is_bare(toks, i)
        if bare and t.val in ("const", "let", "var") and i + 1 < n:
            for a, b, _, _ in _walk_decls(toks, i, n, m, is_ts)[0]:
                for nm in _pat_ids(toks, a, b): cands.pop(nm, None)
        elif t.val in ("{", "[") and i in m and m[i] + 1 < n and toks[m[i] + 1].val in (_ASSIGN_OPS | {"of", "in"}):
            for nm in _pat_ids(toks, i + 1, m[i] - 1): cands.pop(nm, None)
        elif t.val == "(" and i in m:
            prev = toks[i - 1].val if i > 0 else ""
            if prev == "catch" or (prev not in _CTRL_KW and m[i] + 1 < n and (toks[m[i] + 1].val in ("=>", "{") or (is_ts and toks[m[i] + 1].val == ":"))):
                for pi in _param_bind_idxs(toks, i, m[i], m, is_ts): cands.pop(toks[pi].val, None)
        elif bare and t.val in ("function", "class"):
            ni = i + 1 + (t.val == "function" and i + 1 < n and toks[i + 1].val == "*")
            if ni < n and toks[ni].kind == "id": cands.pop(toks[ni].val, None)
        elif bare and t.val in cands and i not in bind_idxs:
            prev, nxt_v = (toks[i - 1].val if i > 0 else ""), (toks[i + 1].val if i + 1 < n else "")
            if prev in ("{", ",") and nxt_v == ":": continue
            ok_new = prev == "new" and ((i + 1 in m and (m[i + 1] + 1 >= n or toks[m[i + 1] + 1].val not in (".", "?.", "["))) if nxt_v == "(" else nxt_v not in (".", "?.", "["))
            ok_type = prev in ("instanceof", "typeof", "extends") or (is_ts and (prev in _TS_ONLY_PREV or (prev == ":" and _is_ts_type_colon(toks, i - 1, m, rm, is_ts))))
            ok_inst = i >= 3 and prev == "(" and toks[i - 2].val == "toBeInstanceOf" and toks[i - 3].val == "." and nxt_v == ")"
            if not (ok_new or ok_type or ok_inst): cands.pop(t.val, None)
    return set(cands)
def _is_fresh_expr(toks: list[Tok], a: int, b: int, m: dict[int, int], is_ts: bool, bad_roots: set[str], fresh_names: dict[str, bool] | None = None, safe_node_ctors: set[str] | None = None, fresh_factories: dict[str, bool] | None = None) -> bool:
    while a < b and toks[a].val == "(" and a in m and m[a] == b - 1: a += 1; b -= 1
    if a >= b: return False
    if toks[a].val in ("{", "[") and a in m and m[a] == b - 1: return True
    if fresh_names is not None and b - a == 1 and toks[a].kind == "id": return bool(fresh_names.get(toks[a].val))
    if toks[a].kind == "id" and _is_bare(toks, a):
        if fresh_factories is not None and b - a == 3 and toks[a + 1].val == "(" and m.get(a + 1) == b - 1 and fresh_factories.get(toks[a].val):
            return True
        if toks[a].val == "Object" and "Object" not in bad_roots and a + 3 < b and toks[a + 1].val == "." and toks[a + 2].val in ("create", "assign") and toks[a + 3].val == "(" and m.get(a + 3) == b - 1:
            cargs = _arg_bounds(toks, a + 3, m[a + 3], m, is_ts)
            if toks[a + 2].val == "assign":
                return bool(cargs) and cargs[0][0] < cargs[0][1] and toks[cargs[0][0]].val != "..." and _is_fresh_expr(toks, cargs[0][0], cargs[0][1], m, is_ts, bad_roots, fresh_names, safe_node_ctors, fresh_factories)
            if len(cargs) in (1, 2) and cargs[0][0] < cargs[0][1]:
                p0, p1 = cargs[0]
                while p0 < p1 and toks[p0].val == "(" and p0 in m and m[p0] == p1 - 1: p0 += 1; p1 -= 1
                return (p1 - p0 == 1 and toks[p0].val == "null") or (p0 < p1 and toks[p0].val == "{" and m.get(p0) == p1 - 1)
        if toks[a].val == "new" and a + 1 < b and toks[a + 1].kind == "id" and ((toks[a + 1].val in _SAFE_FRESH_CTORS and toks[a + 1].val not in bad_roots) or (safe_node_ctors is not None and toks[a + 1].val in safe_node_ctors)):
            return b - a == 2 or (a + 2 < b and toks[a + 2].val == "(" and m.get(a + 2) == b - 1)
    return False
def _is_fresh_factory_rhs(toks: list[Tok], a: int, b: int, m: dict[int, int], is_ts: bool, bad_roots: set[str], safe_node_ctors: set[str]) -> bool:
    if a + 2 >= b or toks[a].val != "(" or m.get(a) != a + 1: return False
    p = _skip_ts_ret_fwd(toks, a + 2, b, m, is_ts, allow_arrow=True)
    if p + 1 >= b or toks[p].val != "=>": return False
    bs = p + 1
    if toks[bs].val == "{" and m.get(bs) == b - 1:
        be = b - 1 - (b - 2 > bs and toks[b - 2].val == ";")
        return bs + 2 < be and toks[bs + 1].kind == "id" and toks[bs + 1].val == "return" and _is_fresh_expr(toks, bs + 2, be, m, is_ts, bad_roots, None, safe_node_ctors, None)
    return _is_fresh_expr(toks, bs, b, m, is_ts, bad_roots, None, safe_node_ctors, None)
def _prev_before_generic(toks: list[Tok], op: int) -> int:
    q = op - 1
    if q >= 0 and toks[q].kind == "op" and toks[q].val in (">", ">>", ">>>"):
        gd, bd, q = len(toks[q].val), 0, q - 1
        while q >= 0 and gd > 0:
            tv = toks[q].val
            if toks[q].kind == "punc" and tv in "})]": bd += 1
            elif toks[q].kind == "punc" and tv in "{([":
                if bd == 0: break
                bd -= 1
            elif bd == 0 and toks[q].kind == "op": gd += len(tv) if tv in (">", ">>", ">>>") else (-1 if tv == "<" else 0)
            q -= 1
    return q
def _can_be_arrow(toks: list[Tok], op: int) -> bool:
    q = _prev_before_generic(toks, op)
    return q < 0 or not (toks[q].val in ("]", "*") or (toks[q].kind == "id" and toks[q].val not in _ARROW_PREV_KW and not (toks[q].val == "default" and q > 0 and toks[q - 1].kind == "id" and toks[q - 1].val == "export" and _is_bare(toks, q - 1))))
def _fn_body_after_paren(toks: list[Tok], op: int, cp: int, e: int, m: dict[int, int], is_ts: bool) -> tuple[int, int, bool] | None:
    if (p := _skip_ts_ret_fwd(toks, cp + 1, e, m, is_ts, _can_be_arrow(toks, op))) >= e: return None
    if toks[p].val == "=>":
        return (p + 2, m[p + 1], True) if (bs := p + 1) < e and toks[bs].val == "{" and bs in m and m[bs] < e else (bs, _stmt_end(toks, bs, e, m, is_ts, True), False)
    return (p + 1, m[p], True) if toks[p].val == "{" and p in m and m[p] < e else None
def _is_safe_enum_flag_defprop(toks: list[Tok], args: list[tuple[int, int]], m: dict[int, int]) -> bool:
    if len(args) != 3:
        return False
    (a0, b0), (a1, b1), (a2, b2) = args
    if b0 - a0 != 1 or toks[a0].kind != "id" or toks[a0].val in _DEFPROP_BLOCKED_TARGETS:
        return False
    if b1 - a1 != 1 or toks[a1].kind != "str" or toks[a1].val[0] not in ("'", '"'):
        return False
    key = unquote_str(toks[a1])
    if not key or "\\" in key or not key.isascii() or not key.isidentifier() or key in _DEFPROP_BLOCKED_KEYS or key.startswith(("__", "to", "assert")):
        return False
    if b2 - a2 not in (5, 6) or toks[a2].val != "{" or m.get(a2) != b2 - 1:
        return False
    if b2 - a2 == 6 and toks[b2 - 2].val != ",":
        return False
    k_tok, col_tok, v_tok = toks[a2 + 1], toks[a2 + 2], toks[a2 + 3]
    return k_tok.kind == "id" and k_tok.val == "enumerable" and col_tok.val == ":" and v_tok.kind == "id" and v_tok.val in ("true", "false")
def _safe_obj_mut_sites(toks: list[Tok], m: dict[int, int], is_ts: bool, bad_roots: set[str]) -> set[int]:
    safe_node_ctors = _safe_node_ctors(toks, m, is_ts)
    n, var_names, reassigned, c_ids, safe = len(toks), set(), set(), set(), set(); ci = 0
    while ci < n:
        t = toks[ci]
        if t.kind == "id" and _is_bare(toks, ci) and t.val in ("const", "var") and ci + 1 < n:
            ds, _ = _walk_decls(toks, ci, n, m, is_ts)
            for a, b, vs, _ in ds: (c_ids.add(a) if t.val == "const" and a == b and vs >= 0 else (var_names.update(_pat_ids(toks, a, b)) if t.val == "var" else None))
            ci += 1
        else: ci += 1
    for i, t in enumerate(toks):
        if t.val in ("{", "[") and i in m and m[i] + 1 < n and toks[m[i] + 1].val in (_ASSIGN_OPS | {"of", "in"}): reassigned.update(_pat_ids(toks, i + 1, m[i] - 1))
        elif t.kind == "id" and _is_bare(toks, i):
            prev, nxt_v = (toks[i - 1].val if i > 0 else ""), (toks[i + 1].val if i + 1 < n else "")
            if prev in ("delete", "++", "--") or (nxt_v in (_ASSIGN_OPS | {"++", "--"}) and not (i in c_ids and nxt_v == "=")) or nxt_v in ("of", "in"): reassigned.add(t.val)
    def _scan(s: int, e: int, outer: dict[str, bool], f_outer: dict[str, bool]) -> None:
        env, f_env, cnt, fresh_c, fac_c, pending_c = dict(outer), dict(f_outer), {}, {}, {}, []; k = s
        while k < e:
            t = toks[k]; bare = t.kind == "id" and _is_bare(toks, k)
            if bare and t.val in ("const", "let", "var") and k + 1 < e:
                ds, k = _walk_decls(toks, k, e, m, is_ts)
                for a, b, vs, ve in ds:
                    for nm in _pat_ids(toks, a, b): cnt[nm] = cnt.get(nm, 0) + 1; env[nm] = False; f_env[nm] = False
                    if t.val == "const" and a == b and vs >= 0 and (nm := toks[a].val) not in var_names and nm not in reassigned and nm not in _ASSERT_IDS and nm not in _MUT_ROOT_NAMES and nm not in safe_node_ctors:
                        if _is_fresh_factory_rhs(toks, vs, ve, m, is_ts, bad_roots, safe_node_ctors): fac_c[nm] = True
                        else: pending_c.append((nm, vs, ve))
                continue
            if bare and t.val in ("function", "class"):
                ni = k + 1 + (t.val == "function" and k + 1 < e and toks[k + 1].val == "*")
                if ni < e and toks[ni].kind == "id": env[toks[ni].val] = False; f_env[toks[ni].val] = False
            k = (m[k] + 1) if t.val in ("{", "(", "[") and k in m and m[k] < e else (k + 1)
        for nm in fac_c:
            if cnt.get(nm) == 1: f_env[nm] = True
        for nm, vs, ve in pending_c:
            if cnt.get(nm) == 1 and _is_fresh_expr(toks, vs, ve, m, is_ts, bad_roots, None, safe_node_ctors, f_env): fresh_c[nm] = True
        for nm in fresh_c:
            if cnt.get(nm) == 1: env[nm] = True
        k = s
        while k < e:
            t = toks[k]; bare = t.kind == "id" and _is_bare(toks, k)
            if bare and t.val == "for" and (p := k + 1 + (k + 1 < e and toks[k + 1].val == "await")) < e and toks[p].val == "(" and p in m and m[p] < e:
                fenv, ffenv, j = dict(env), dict(f_env), p + 1
                while j < m[p]:
                    if toks[j].kind == "id" and _is_bare(toks, j) and toks[j].val in ("const", "let", "var") and j + 1 < m[p]:
                        ds, j = _walk_decls(toks, j, m[p], m, is_ts)
                        for a, b, _, _ in ds:
                            for nm in _pat_ids(toks, a, b): fenv[nm] = False; ffenv[nm] = False
                    else: j += 1
                _scan(p + 1, m[p], fenv, ffenv); be = _skip_stmt_body(toks, m[p] + 1, e, m, is_ts); _scan(m[p] + 1, be, fenv, ffenv); k = be; continue
            if bare and t.val == "catch" and k + 1 < e and toks[k + 1].val == "(" and k + 1 in m and m[k + 1] < e and (cp := m[k + 1]) + 1 < e and toks[cp + 1].val == "{" and cp + 1 in m and m[cp + 1] < e:
                sh = {toks[pi].val: False for pi in _param_bind_idxs(toks, k + 1, cp, m, is_ts)}; _scan(cp + 2, m[cp + 1], {**env, **sh}, {**f_env, **sh}); k = m[cp + 1] + 1; continue
            if bare and k + 1 < e and toks[k + 1].val == "=>":
                benv, bfenv, bs = {**env, t.val: False}, {**f_env, t.val: False}, k + 2
                if bs < e and toks[bs].val == "{" and bs in m and m[bs] < e: _scan(bs + 1, m[bs], benv, bfenv); k = m[bs] + 1; continue
                be = _stmt_end(toks, bs, e, m, is_ts, True); _scan(bs, be, benv, bfenv); k = be; continue
            if t.val == "(" and k in m and m[k] < e:
                prev = toks[k - 1].val if k > 0 else ""
                if prev not in _CTRL_KW and (fb := _fn_body_after_paren(toks, k, m[k], e, m, is_ts)) is not None:
                    sh = {toks[pi].val: False for pi in _param_bind_idxs(toks, k, m[k], m, is_ts)}
                    _scan(fb[0], fb[1], {**env, **sh}, {**f_env, **sh}); k = fb[1] + int(fb[2]); continue
            if t.kind == "id" and t.val in _SAFE_OBJ_MUT_CALLS and k >= 2 and toks[k - 1].val == "." and toks[k - 2].val in ("Object", "Reflect") and _is_bare(toks, k - 2) and toks[k - 2].val not in bad_roots and k + 1 < e and toks[k + 1].val == "(" and k + 1 in m and m[k + 1] < e:
                args = _arg_bounds(toks, k + 1, m[k + 1], m, is_ts)
                if len(args) >= 2 and (_is_fresh_expr(toks, args[0][0], args[0][1], m, is_ts, bad_roots, env, safe_node_ctors, f_env) or (t.val == "defineProperty" and _is_safe_enum_flag_defprop(toks, args, m))): safe.add(k)
            if t.val == "{" and k in m and m[k] < e: _scan(k + 1, m[k], env, f_env); k = m[k] + 1; continue
            k += 1
    _scan(0, n, {}, {}); return safe
def _is_new_window_event_site(toks: list[Tok], i: int, m: dict[int, int]) -> bool:
    n = len(toks)
    if (
        i < 1
        or i + 3 >= n
        or toks[i].val != "window"
        or toks[i - 1].kind != "id"
        or toks[i - 1].val != "new"
        or not _is_bare(toks, i - 1)
        or (i >= 2 and toks[i - 2].val == "delete")
        or toks[i + 1].val != "."
        or toks[i + 2].kind != "id"
        or toks[i + 2].val != "Event"
        or toks[i + 3].val != "("
        or i + 3 not in m
    ):
        return False
    cp = m[i + 3]
    return cp + 1 >= n or toks[cp + 1].val not in (_ASSIGN_OPS | {".", "?.", "[", "(", "++", "--"})
def _window_event_safe(toks: list[Tok], m: dict[int, int], is_ts: bool) -> bool:
    n, i = len(toks), 0
    while i < n:
        t = toks[i]; bare = t.kind == "id" and _is_bare(toks, i)
        if bare and t.val == "import" and i + 1 < n and toks[i + 1].val not in ("(", ".") and toks[i + 1].kind != "str":
            j = i + 1
            while j < n and toks[j].val not in (";", "from") and not (j > i + 1 and toks[j].line > toks[j - 1].line and toks[j - 1].val != ","):
                if toks[j].val == "{" and j in m:
                    cb, k = m[j], j + 1
                    while k < cb:
                        if toks[k].val == ",": k += 1; continue
                        end = k
                        while end < cb and toks[end].val != ",": end += 1
                        seg = toks[k:end]
                        if seg and seg[0].kind == "id" and seg[0].val == "type": seg = seg[1:]
                        if len(seg) >= 3 and seg[1].kind == "id" and seg[1].val == "as":
                            if seg[2].kind == "id" and seg[2].val in _WIN_EVENT_NAMES: return False
                        elif any(x.kind == "id" and x.val in _WIN_EVENT_NAMES for x in seg):
                            return False
                        k = end + 1
                    j = cb + 1
                else:
                    if toks[j].kind == "id" and toks[j].val in _WIN_EVENT_NAMES and (j + 1 >= n or toks[j + 1].val != "as"):
                        return False
                    j += 1
            i = j; continue
        if bare and t.val in ("const", "let", "var") and i + 1 < n:
            if any(_pat_ids(toks, a, b) & _WIN_EVENT_NAMES for a, b, _, _ in _walk_decls(toks, i, n, m, is_ts)[0]): return False
            i += 1; continue
        if t.val in ("{", "[") and i in m and m[i] + 1 < n and toks[m[i] + 1].val in (_ASSIGN_OPS | {"of", "in"}) and (_pat_ids(toks, i + 1, m[i] - 1) & _WIN_EVENT_NAMES):
            return False
        if t.val == "(" and i in m:
            prev = toks[i - 1].val if i > 0 else ""
            if (prev == "catch" or (prev not in _CTRL_KW and m[i] + 1 < n and (toks[m[i] + 1].val in ("=>", "{") or (is_ts and toks[m[i] + 1].val == ":")))) and any(toks[pi].val in _WIN_EVENT_NAMES for pi in _param_bind_idxs(toks, i, m[i], m, is_ts)):
                return False
        elif bare and t.val in ("function", "class"):
            ni = i + 1 + (t.val == "function" and i + 1 < n and toks[i + 1].val == "*")
            if ni < n and toks[ni].kind == "id" and toks[ni].val in _WIN_EVENT_NAMES: return False
        elif t.kind == "id" and t.val in _WIN_EVENT_MUT_CALLS and i > 0 and toks[i - 1].val == "." and i + 1 < n and toks[i + 1].val == "(" and i + 1 in m:
            if any(toks[k].kind == "id" and toks[k].val in _WIN_EVENT_NAMES and _is_bare(toks, k) for k in range(i + 2, m[i + 1])):
                return False
        elif bare and t.val == "self":
            prev, nxt_v = (toks[i - 1].val if i > 0 else ""), (toks[i + 1].val if i + 1 < n else "")
            if not (prev in ("{", ",") and nxt_v == ":"):
                return False
        elif bare and t.val in _WIN_EVENT_NAMES:
            prev, nxt_v = (toks[i - 1].val if i > 0 else ""), (toks[i + 1].val if i + 1 < n else "")
            if prev in ("delete", "++", "--") or nxt_v in (_ASSIGN_OPS | {"++", "--", "of", "in"}) or (nxt_v == "=>" and prev != "."):
                return False
            if t.val == "Event" and (nxt_v in (".", "?.") or nxt_v == "[" or (prev not in ("instanceof", "typeof", "extends", "new") and not (prev in ("{", ",") and nxt_v == ":"))):
                return False
        i += 1
    return True
def _is_safe_node_assert_as(toks: list[Tok], i: int, m: dict[int, int]) -> bool:
    if toks[i].val != "assert" or i < 3 or toks[i - 1].val != "as": return False
    n = len(toks)
    if toks[i - 2].val == "*" and toks[i - 3].kind == "id" and toks[i - 3].val == "import" and _is_bare(toks, i - 3):
        return i + 2 < n and toks[i + 1].kind == "id" and toks[i + 1].val == "from" and toks[i + 2].kind == "str" and unquote_str(toks[i + 2]) in _NODE_ASSERT_MODS
    if toks[i - 2].kind == "id" and toks[i - 2].val == "strict" and toks[i - 3].val in ("{", ",") and i + 1 < n and toks[i + 1].val in (",", "}"):
        p = i - 3
        while p >= 0 and toks[p].val not in ("{", ";", "}"): p -= 1
        if p >= 1 and toks[p].val == "{" and p in m and m[p] > i and toks[p - 1].kind == "id" and toks[p - 1].val == "import" and _is_bare(toks, p - 1):
            cb = m[p]
            return cb + 2 < n and toks[cb + 1].kind == "id" and toks[cb + 1].val == "from" and toks[cb + 2].kind == "str" and unquote_str(toks[cb + 2]) in _NODE_ASSERT_MODS
    return False
def _assert_globals_mutated(toks: list[Tok], m: dict[int, int], is_ts: bool = False) -> bool:
    _da = lambda a, b: any(x.kind == "id" and x.val in _ASSERT_IDS and _is_bare(toks[a:b], j) and (a + j + 1 >= b or toks[a + j + 1].val != ":") for j, x in enumerate(toks[a:b]))
    safe_mut: set[int] | None = None
    win_event_ok: bool | None = None
    for i, t in enumerate(toks):
        if t.val in ("{", "[") and i in m and m[i] + 1 < len(toks) and toks[m[i] + 1].val in (_ASSIGN_OPS | {"of", "in"}) and _da(i + 1, m[i]): return True
        if t.kind != "id": continue
        prev = toks[i - 1].val if i > 0 else ""
        if t.val in _MUT_PROP_CALLS and i >= 2 and toks[i - 1].val == "." and toks[i - 2].val in ("Object", "Reflect"):
            if safe_mut is None: safe_mut = _safe_obj_mut_sites(toks, m, is_ts, _mut_roots_unsafe(toks, m, is_ts))
            if i not in safe_mut: return True
            continue
        if t.val in ("globalThis", "window", "global") and _is_bare(toks, i) and i + 1 < len(toks) and toks[i + 1].val in (".", "["):
            if _is_new_window_event_site(toks, i, m):
                if win_event_ok is None: win_event_ok = _window_event_safe(toks, m, is_ts)
                if win_event_ok: continue
            return True
        if (t.val in ("eval", "with") and _is_bare(toks, i) and i + 1 < len(toks) and toks[i + 1].val == "(") or (t.val == "Function" and prev == "new") or (t.val == "stubGlobal" and i >= 2 and toks[i - 1].val == "." and toks[i - 2].val in _MOCK_ROOTS) or (t.val == "assign" and i >= 2 and i + 1 < len(toks) and toks[i - 1].val == "." and toks[i - 2].val == "Object" and _is_bare(toks, i - 2) and toks[i + 1].val == "(" and i + 1 in m and any(x.kind == "id" and x.val in ("globalThis", "window", "global") for x in toks[i + 2 : m[i + 1]])) or (t.val in _ASSERT_IDS and (((prev == "as") and not _is_safe_node_assert_as(toks, i, m)) or (_is_bare(toks, i) and (prev in ("function", "class", "const", "let", "var", "delete", "++", "--") or (i >= 2 and prev == "*" and toks[i - 2].val == "function") or (i + 1 < len(toks) and toks[i + 1].val in (_ASSIGN_OPS | {"++", "--"})) or (prev == "(" and i >= 2 and toks[i - 2].val in ("for", "await") and i + 1 < len(toks) and toks[i + 1].val in ("of", "in")))))) or (t.val in _ASSERT_IDS and i >= 1 and i + 2 < len(toks) and toks[i - 1].val == "." and toks[i + 1].val == "extend") or (t.val == "extend" and i >= 2 and toks[i - 1].val == "." and toks[i - 2].val == "expect") or (t.val in ("const", "let", "var") and _is_bare(toks, i) and any((a == b and toks[a].val in _ASSERT_IDS) or (a < b and _da(a + 1, b)) for a, b, _, _ in _walk_decls(toks, i, len(toks), m, is_ts)[0])): return True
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
def _has_global_exit(toks: list[Tok], a: int, b: int) -> bool:
    return any(toks[k].kind == "id" and _is_bare(toks, k) and toks[k].val == "globalThis" and toks[k + 1].val == "." and toks[k + 2].val in ("process", "Deno") and toks[k + 3].val == "." and toks[k + 4].val == "exit" for k in range(a, b - 4))
def _try_catch_throw_body(toks: list[Tok], i: int, e: int, m: dict[int, int], is_ts: bool) -> tuple[int, int, tuple[str, ...]] | None:
    if i + 1 >= e or toks[i + 1].val != "{" or i + 1 not in m or (tb_end := m[i + 1]) >= e: return None
    if _has_early_exit(toks, i + 2, tb_end, m, is_ts) or _has_global_exit(toks, i + 2, tb_end): return None
    if (c_kw := tb_end + 1) >= e or toks[c_kw].kind != "id" or not _is_bare(toks, c_kw) or toks[c_kw].val != "catch": return None
    c_params: list[str] = []; cb_open = c_kw + 1
    if cb_open < e and toks[cb_open].val == "(" and cb_open in m and m[cb_open] < e:
        d = 0
        for tk in toks[cb_open + 1 : m[cb_open]]:
            if is_ts and d == 0 and tk.val == ":": break
            d += (tk.val in "({[") - (tk.val in ")}]") if tk.kind == "punc" else 0
            if tk.kind == "id": c_params.append(tk.val)
        cb_open = m[cb_open] + 1
    if cb_open >= e or toks[cb_open].val != "{" or cb_open not in m or (cb_end := m[cb_open]) >= e: return None
    if _has_global_exit(toks, cb_open + 1, cb_end): return None
    nxt = cb_end + 1
    while nxt < e and toks[nxt].val == ";": nxt += 1
    if nxt >= e or toks[nxt].kind != "id" or not _is_bare(toks, nxt) or toks[nxt].val != "throw": return None
    if nxt + 1 >= e or toks[nxt + 1].line != toks[nxt].line or toks[nxt + 1].val == ";": return None
    k = cb_open + 1; has_ret = False
    while k < cb_end:
        while k < cb_end and toks[k].val == ";": k += 1
        if k >= cb_end or (tk := toks[k]).val == "}": break
        br = tk.kind == "id" and _is_bare(toks, k)
        if br and k + 1 < cb_end and toks[k + 1].val == ":": k += 2; continue
        if br and tk.val == "return": has_ret = True; break
        if br and tk.val in ("throw", "yield", "break", "continue"): break
        if br and ((tk.val in ("process", "Deno") and k + 2 < cb_end and toks[k + 1].val == "." and toks[k + 2].val == "exit") or (tk.val in ("t", "ctx", "context", "test", "it", "this") and k + 2 < cb_end and toks[k + 1].val == "." and toks[k + 2].val in _SKIP_PROP_CALLS)): break
        if br and tk.val in ("function", "class") and ((cb := _extract_cb(toks, k, cb_end, m, is_ts)) is not None or (tk.val == "class" and (cl := _parse_class(toks, k, cb_end, m, is_ts)))): k = cb[2] if cb is not None else cl[4]; continue
        if (br and tk.val in _CTRL_KW) or (tk.val == "{" and k in m and m[k] < cb_end):
            sk = _skip_stmt_body(toks, k, cb_end, m, is_ts) if br else m[k] + 1
            if _has_early_exit(toks, k + (not br), sk - (not br), m, is_ts): break
            k = sk; continue
        se = _stmt_end(toks, k, cb_end, m, is_ts)
        if _has_early_exit(toks, k, se, m, is_ts): break
        k = max(k + 1, se + (se < cb_end and toks[se].val == ";"))
    return (cb_open + 1, cb_end, tuple(c_params)) if has_ret else None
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
        if not is_test and bare and t.val == "try" and (tc := _try_catch_throw_body(toks, i, e, m, is_ts)) is not None:
            cs, ce, c_ps = tc; c_set = frozenset(c_ps)
            c_fr = (*frames[:-1], (frames[-1][0], frames[-1][1], frames[-1][2], tuple((pn, at) for pn, at in frames[-1][3] if pn not in c_set))) if (spans is not None and frames and c_set) else frames
            _add_c(_eval_helper_asserts(toks, cs, ce, m, is_ts, helpers, hdr_idx, False, is_async_fn, tuple(shadow | c_set), seen, deliv, spans, c_fr)); break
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
                    if ep >= 0 and (ep >= e or toks[ep].val not in _STOP_AFTER_CALL):
                        raw_m = prop in _MOCK_MATCHERS or _is_mock_expr(actual)
                        mixed_r = raw_m and prop not in _MOCK_MATCHERS and _is_mock_expr(actual) and _has_real_obj_prop(actual, prop, margs, neg, is_ts, is_rej or is_res)
                        is_h = (not raw_m) and _is_hollow_expect(actual, prop, margs, neg)
                        is_th = prop in ("toThrow", "toThrowError", "toThrowErrorMatchingSnapshot", "toThrowErrorMatchingInlineSnapshot") and not neg
                        cnt, sp = (int(mixed_r or ((not raw_m) and (not is_h) and (not is_th))), int(raw_m and not mixed_r), int(is_rej or is_th), int((prop not in _MOCK_MATCHERS) and is_h)), (p, s, e, frames)
                        (_add_c(cnt, sp) if (not (is_rej or is_res) or (is_async_fn and had_aw) or (is_ret and deliv)) else (pend.__setitem__(bind_nm, ["c", cnt, False, sp]) if bind_nm is not None and not had_aw and _clean_end(ep) else None))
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
def _norm_parent_seg(key: str) -> str:
    segs = [p for p in key.split("/") if p and p not in (".", "..", "@", "~")]
    while segs and segs[-1] in _SKIP_DIR_SEGS: segs.pop()
    for seg in reversed(segs[:-1]):
        if seg not in _SKIP_DIR_SEGS: return _NOISE_STEM_RE.sub("", seg).lower()
    return ""
def _index_sut_key(path: str) -> str | None:
    norm = posixpath.normpath(path.replace("\\", "/"))
    if _SRC_EXT_RE.sub("", _TEST_EXT_RE.sub("", posixpath.basename(norm))).lower() != "index": return None
    is_abs, dirs = norm.startswith("/"), [p for p in posixpath.dirname(norm).split("/") if p and p != "."]
    while dirs and dirs[-1] in _SKIP_DIR_SEGS: dirs.pop()
    return (("/" if is_abs else "") + "/".join(dirs)) if dirs else None
def _is_other_index_mod(key: str, sut_stem: str, index_sut_key: str | None, local_imports: set[str], mocked_local: set[str]) -> bool:
    if (
        not index_sut_key
        or key == index_sut_key
        or key.startswith(index_sut_key + "/")
        or (not index_sut_key.startswith("/") and "/" in index_sut_key and key.endswith("/" + index_sut_key))
        or index_sut_key not in local_imports
        or index_sut_key in mocked_local
    ):
        return False
    spec_parent = _norm_parent_seg(key)
    return bool(spec_parent) and spec_parent != sut_stem and spec_parent != _norm_parent_seg(index_sut_key)
def _unwrap_tok_parens(toks: list[Tok], a: int, b: int, m: dict[int, int]) -> tuple[int, int]:
    while a < b and toks[a].val == "(" and a in m and m[a] == b - 1: a, b = a + 1, b - 1
    return a, b
def _is_orig_spread(toks: list[Tok], es: int, ee: int, m: dict[int, int], is_ts: bool, orig: str) -> bool:
    if es >= ee or toks[es].kind != "op" or toks[es].val != "...": return False
    q, eq = _unwrap_tok_parens(toks, es + 1, ee, m)
    if q >= eq or toks[q].kind != "id" or toks[q].val != "await": return False
    q, eq = _unwrap_tok_parens(toks, q + 1, eq, m)
    if q >= eq or toks[q].kind != "id" or toks[q].val != orig: return False
    q += 1
    if is_ts and q < eq and toks[q].kind == "op" and toks[q].val == "<":
        if (q2 := skip_generic(toks, q)) == q or q2 >= eq: return False
        q = q2
    return q + 1 < eq and toks[q].val == "(" and q in m and m[q] == eq - 1 and m[q] == q + 1
def _has_top_colon(toks: list[Tok], s: int, e: int, m: dict[int, int]) -> bool:
    k = s
    while k < e:
        if k in m and toks[k].val in ("(", "[", "{"): k = m[k] + 1
        elif toks[k].val == ":": return True
        else: k += 1
    return False
def _obj_prop_bounds(toks: list[Tok], open_b: int, close_b: int, m: dict[int, int], is_ts: bool) -> list[tuple[int, int]]:
    out, cur, i = [], open_b + 1, open_b + 1
    while i < close_b:
        if i in m and toks[i].val in ("(", "[", "{"): i = m[i] + 1
        elif is_ts and toks[i].kind == "op" and toks[i].val == "<" and i < (g := skip_generic(toks, i)) <= close_b and not _has_top_colon(toks, i + 1, g, m): i = g
        elif toks[i].kind == "punc" and toks[i].val == ",": out.append((cur, i)); cur = i = i + 1
        else: i += 1
    return [*out, (cur, close_b)] if cur < close_b else out
def _preserving_orig_overrides(toks: list[Tok], a: int, b: int, m: dict[int, int], is_ts: bool) -> set[str] | None:
    a, b = _unwrap_tok_parens(toks, a, b, m)
    if a >= b or toks[a].kind != "id" or toks[a].val != "async": return None
    p = a + 1
    if p >= b: return None
    if toks[p].kind == "id": orig, p = toks[p].val, p + 1
    elif toks[p].val == "(" and p in m and m[p] < b:
        cp = m[p]
        if p + 1 >= cp or toks[p + 1].kind != "id": return None
        orig, q, d = toks[p + 1].val, p + 2, 0
        if q < cp:
            if not is_ts or toks[q].kind != "punc" or toks[q].val != ":": return None
            k = q + 1
            while k < cp:
                if toks[k].kind == "punc" and toks[k].val in "([{": d += 1
                elif toks[k].kind == "punc" and toks[k].val in ")]}": d -= 1
                elif d == 0 and toks[k].kind == "op" and toks[k].val == "<" and k < (k2 := skip_generic(toks, k)) <= cp: k = k2; continue
                elif d == 0 and toks[k].val in (",", "="): return None
                k += 1
        p = cp + 1
    else: return None
    if orig in ("eval", "arguments"): return None
    if is_ts and p < b and toks[p].kind == "punc" and toks[p].val == ":":
        p, d = p + 1, 0
        while p < b and not (d == 0 and toks[p].kind == "op" and toks[p].val == "=>"):
            if toks[p].kind == "punc" and toks[p].val in "([{": d += 1
            elif toks[p].kind == "punc" and toks[p].val in ")]}": d -= 1
            elif d == 0 and toks[p].kind == "op" and toks[p].val == "<" and p < (p2 := skip_generic(toks, p)) <= b: p = p2; continue
            elif d == 0 and toks[p].val in (";", "="): return None
            p += 1
    if p >= b or toks[p].kind != "op" or toks[p].val != "=>": return None
    p, b = _unwrap_tok_parens(toks, p + 1, b, m)
    if p >= b or toks[p].val != "{" or p not in m or m[p] != b - 1: return None
    overridden: set[str] = set(); orig_spreads = 0
    for es, ee in _obj_prop_bounds(toks, p, m[p], m, is_ts):
        if es >= ee: continue
        if toks[es].kind == "op" and toks[es].val == "...":
            if not _is_orig_spread(toks, es, ee, m, is_ts, orig): return None
            orig_spreads += 1
            if orig_spreads > 1: return None
            continue
        if toks[es].kind == "id" and toks[es].val in ("get", "set", "async") and es + 1 < ee and toks[es + 1].val not in (":", "(", "<"):
            ks = es + 1 + (toks[es + 1].val == "*" and es + 2 < ee)
        elif toks[es].val == "*" and es + 1 < ee: ks = es + 1
        else: ks = es
        if ks >= ee: return None
        if toks[ks].kind == "id": key_name = toks[ks].val
        elif toks[ks].kind == "str" and toks[ks].val[0] in ("'", '"'): key_name = unquote_str(toks[ks])
        else: return None
        if not key_name or "\\" in key_name or key_name == "__proto__": return None
        nxt = ks + 1
        if nxt == ee:
            if ks != es or toks[ks].kind != "id" or key_name == orig: return None
        elif toks[nxt].val not in (":", "(", "<"): return None
        elif any(toks[k].kind == "id" and toks[k].val == orig and toks[k - 1].val not in (".", "?.") for k in range(nxt, ee)): return None
        overridden.add(key_name)
    return overridden if orig_spreads == 1 else None
def _collect_preserved_local_mocks(toks: list[Tok], m: dict[int, int], is_ts: bool, base_dir: str) -> set[str]:
    imported: dict[str, set[str]] = {}; factories: dict[str, list[tuple[int, int] | None]] = {}; disq: set[str] = set(); i = 0
    while i < len(toks):
        t = toks[i]
        if t.kind == "id" and t.val == "import" and _is_bare(toks, i):
            j = i + 1
            if j < len(toks) and toks[j].val == "(" and j in m:
                args, nxt = split_args(toks, j, m[j], m), m[j] + 1
                if args and len(args[0]) == 1 and (spec := unquote_str(args[0][0])) and spec.startswith(_LOCAL_PREF) and (key := _mod_key(spec, base_dir)): disq.add(key)
            elif j < len(toks) and ((toks[j].kind == "id" and toks[j].val == "type" and j + 1 < len(toks) and toks[j + 1].val not in ("from", ",")) or toks[j].kind == "str"):
                _, nxt = _spec_from_import(toks, i, m)
            elif j < len(toks) and toks[j].val == "{" and j in m and (k := m[j] + 1) + 1 < len(toks) and toks[k].kind == "id" and toks[k].val == "from" and toks[k + 1].kind == "str":
                spec, nxt = unquote_str(toks[k + 1]), k + 2
                if spec and spec.startswith(_LOCAL_PREF) and (key := _mod_key(spec, base_dir)):
                    for it in split_args(toks, j, m[j], m):
                        if not it: continue
                        if it[0].kind == "id" and it[0].val == "type" and ((len(it) == 2 and it[1].kind == "id" and it[1].val != "as") or (len(it) == 4 and it[1].kind == "id" and it[2].kind == "id" and it[2].val == "as" and it[3].kind == "id")): continue
                        if len(it) == 1 and it[0].kind == "id": imported.setdefault(key, set()).add(it[0].val)
                        elif len(it) == 3 and it[0].kind == "id" and it[1].kind == "id" and it[1].val == "as" and it[2].kind == "id": imported.setdefault(key, set()).add(it[0].val)
                        else: disq.add(key)
            else:
                spec, nxt = _spec_from_import(toks, i, m)
                if spec and spec.startswith(_LOCAL_PREF) and (key := _mod_key(spec, base_dir)): disq.add(key)
            i = nxt
        elif t.kind == "id" and t.val == "require" and _is_bare(toks, i) and i + 1 < len(toks) and toks[i + 1].val == "(" and i + 1 in m:
            args, nxt = split_args(toks, i + 1, m[i + 1], m, is_ts=is_ts), m[i + 1] + 1
            if args and len(args[0]) == 1 and (spec := unquote_str(args[0][0])) and spec.startswith(_LOCAL_PREF) and (key := _mod_key(spec, base_dir)): disq.add(key)
            i = nxt
        elif t.kind == "id" and t.val in _MOCK_ROOTS and _is_bare(toks, i) and i + 3 < len(toks) and toks[i + 1].val == "." and toks[i + 2].val in _MOCK_METHODS and toks[i + 3].val == "(" and i + 3 in m:
            bounds, nxt = _arg_bounds(toks, i + 3, m[i + 3], m, is_ts), m[i + 3] + 1
            a0 = toks[bounds[0][0] : bounds[0][1]] if bounds else []
            if (spec := unquote_str(a0[0]) if len(a0) == 1 else (unquote_str(a0[2]) if len(a0) == 4 and a0[0].val == "import" and a0[1].val == "(" and a0[3].val == ")" else None)) and spec.startswith(_LOCAL_PREF) and (key := _mod_key(spec, base_dir)):
                factories.setdefault(key, []).append(bounds[1] if len(bounds) == 2 else None)
            i = nxt
        else: i += 1
    out: set[str] = set()
    for key, f_list in factories.items():
        if key in disq or not (names := imported.get(key)) or not f_list: continue
        if all(fb is not None and (ov := _preserving_orig_overrides(toks, fb[0], fb[1], m, is_ts)) is not None and not (ov & names) for fb in f_list): out.add(key)
    return out
_TEST_DIR_SEGS = _SKIP_DIR_SEGS - {"src"}
def _norm_key_segs(key: str) -> list[str]:
    segs = [p for p in key.split("/") if p and p not in (".", "..", "@", "~") and p not in _SKIP_DIR_SEGS]
    return [_NOISE_STEM_RE.sub("", p).lower() for p in segs]
def _named_sut_key(path: str) -> str | None:
    norm = posixpath.normpath(path.replace("\\", "/"))
    raw_stem = _SRC_EXT_RE.sub("", _TEST_EXT_RE.sub("", posixpath.basename(norm)))
    if not raw_stem or raw_stem.lower() == "index": return None
    is_abs, dirs = norm.startswith("/"), [p for p in posixpath.dirname(norm).split("/") if p and p != "."]
    while dirs and dirs[-1] in _TEST_DIR_SEGS: dirs.pop()
    return (("/" if is_abs else "") + "/".join((*dirs, raw_stem))) if dirs else None
def _is_other_named_mod(key: str, sut_stem: str, named_sut_key: str | None, local_imports: set[str], mocked_local: set[str]) -> bool:
    if not named_sut_key or not key or sut_stem in _SKIP_DIR_SEGS or named_sut_key not in local_imports or named_sut_key in mocked_local:
        return False
    if key.startswith(("@/", "~/")) and ".." in key[2:].split("/"):
        return False
    k_low, s_low = key.lower(), named_sut_key.lower()
    if k_low == s_low or k_low.startswith(s_low + "/"):
        return False
    spec_parent, sut_parent = _norm_parent_seg(key), _norm_parent_seg(named_sut_key)
    if not spec_parent or not sut_parent or spec_parent == sut_stem or spec_parent == sut_parent:
        return False
    k_segs, s_segs = _norm_key_segs(key), _norm_key_segs(named_sut_key)
    if not k_segs or len(s_segs) < 2:
        return False
    if (len(k_segs) <= len(s_segs) and s_segs[-len(k_segs) :] == k_segs) or (len(s_segs) <= len(k_segs) and k_segs[-len(s_segs) :] == s_segs):
        return False
    tail = (sut_parent, sut_stem)
    return not any((k_segs[i], k_segs[i + 1]) == tail for i in range(len(k_segs) - 1))
def _scan_ts_theater_with_sites(path: str, source: str, *, _parsed: tuple[list[Tok], list[Comment], dict[int, int]] | None = None) -> tuple[list[Finding], dict[int, tuple[int, int]]]:
    """Scan TS/JS tests and return findings alongside per-finding hollow assertion line spans."""
    if _parsed is None: toks, comments = tokenize_ts(source); m = match_delims(toks)
    else: toks, comments, m = _parsed
    is_ts, sut_stem, index_sut_key, named_sut_key, base_dir = is_ts_path(path), norm_mod_stem(path), _index_sut_key(path), _named_sut_key(path), posixpath.dirname(path.replace("\\", "/"))
    findings, reasoned, only_reasoned = scan_ts_allows(path, comments); local_imports, mocked, _, _ = _collect_imports_and_mocks(toks, m, is_ts, base_dir)
    site_spans: dict[int, tuple[int, int]] = {}
    mocked_local, emitted_sut = {key for _, spec, key, _ in mocked if spec.startswith(_LOCAL_PREF) and key}, set()
    for ln, spec, key, stem in mocked:
        if spec.startswith(_LOCAL_PREF) and len(sut_stem) >= 3 and stem == sut_stem and not _is_other_index_mod(key, sut_stem, index_sut_key, local_imports, mocked_local) and not _is_other_named_mod(key, sut_stem, named_sut_key, local_imports, mocked_local): emitted_sut.add(key); (None if _is_allowed(ln, reasoned, only_reasoned) else findings.append(Finding(RuleId.SUT_MOCKING, Severity.ERROR, path, ln, f"mocks test target '{spec}'", "<module>")))
    mocked_all = mocked_local - (_collect_preserved_local_mocks(toks, m, is_ts, base_dir) if local_imports and local_imports <= mocked_local and local_imports != emitted_sut else set())
    if local_imports and local_imports <= mocked_all and local_imports != emitted_sut and not _is_allowed((last_ln := max(ln for ln, spec, key, _ in mocked if spec.startswith(_LOCAL_PREF) and key in local_imports)), reasoned, only_reasoned): findings.append(Finding(RuleId.SUT_MOCKING, Severity.ERROR, path, last_ln, f"all local imports mocked ({len(local_imports)}/{len(local_imports)})", "<module>"))
    blk_h = _assert_globals_mutated(toks, m, is_ts); fmut = set() if blk_h else _file_mutated_names(toks, m, is_ts); top_h = _collect_outer_helpers(toks, 0, len(toks), m, is_ts, None, fmut, blk_h); st_roots = _supertest_roots(toks, m, is_ts, mocked)
    def _walk(s: int, e: int, prefix: tuple[str, ...], allowed: bool, outer_h: _H_TYPE) -> None:
        idx = s
        while idx < e:
            if (parsed := _parse_test_call(toks, idx, m, is_ts)) is None: ((_walk(idx + 1, ne, prefix, allowed, {}), (idx := ne)) if outer_h and (ne := _non_suite_end(toks, idx, e, m, is_ts)) is not None else (idx := idx + 1)); continue
            hdr_idx, (kind, name, (bs, be), nxt, (ia, ps)) = idx, parsed; hdr_ln, hdr_ok, idx = toks[idx].line, allowed or _is_allowed(toks[idx].line, reasoned, only_reasoned), nxt
            if kind == "suite": _walk(bs, be, (*prefix, name), hdr_ok, _collect_outer_helpers(toks, bs, be, m, is_ts, outer_h, fmut, blk_h, ps)); continue
            if not hdr_ok:
                hollow_spans: list[tuple[int, int]] = []
                qname, (mock_n, real_n, hollow) = " > ".join((*prefix, name)), _analyze_body(toks, bs, be, m, is_ts, st_roots, hollow_spans, _cb_params=tuple(ps))
                er, em, eth, _ = _eval_helper_asserts(toks, bs, be, m, is_ts, outer_h, hdr_idx, True, ia, ps); mock_n += em; real_n += er + eth
                if mock_n > 0 and real_n == 0: findings.append(Finding(RuleId.MOCK_ONLY_THEATER, Severity.ERROR, path, hdr_ln, f"mock_asserts={mock_n} real_asserts=0", qname))
                for hln, hsp in zip(hollow, hollow_spans):
                    if not _is_allowed(hln, reasoned, only_reasoned):
                        hf = Finding(RuleId.HOLLOW_ASSERTION, Severity.ERROR, path, hln, "hollow constant or tautological assertion", qname)
                        findings.append(hf); site_spans[id(hf)] = hsp
    _walk(0, len(toks), (), False, top_h); return findings, site_spans
def scan_ts_theater(path: str, source: str, *, _parsed: tuple[list[Tok], list[Comment], dict[int, int]] | None = None) -> list[Finding]:
    """Flag mock-only theater, hollow assertions, SUT mocks, and unreasoned allows in TS/JS tests."""
    return _scan_ts_theater_with_sites(path, source, _parsed=_parsed)[0]
