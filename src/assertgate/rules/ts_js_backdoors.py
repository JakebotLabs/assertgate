"""Deterministic TS/JS/JSX/TSX rules for src/ test-env backdoors and empty catch blocks."""
from __future__ import annotations
from collections import Counter
from assertgate.models import Finding, RuleId, Severity
from assertgate.rules.ts_js_ast import _CLS_MODS, _CONT_OPS, _arg_bounds, _extract_cb, _is_allowed, _is_bare, _step, _unwrap
from assertgate.rules.ts_js_lexer import Tok, is_ts_path, match_delims, scan_ts_allows, skip_generic, split_args, tokenize_ts, unquote_str
_TEST_ENV_VARS, _PROC_MODS, _ENV_ROLES, _ROOT_ROLES = frozenset({"VITEST", "VITEST_WORKER_ID", "VITEST_POOL_ID", "JEST_WORKER_ID", "BUN_TEST"}), frozenset({"process", "node:process"}), frozenset({"env", "env_copy", "vite_env"}), frozenset({"process", "globalThis", "Deno", "Bun"})
_CMP_OPS, _SEP_VALS = frozenset({"===", "!==", "==", "!="}), frozenset({";", ",", "&&", "||", "??", "?", ":", "=", "=>", "return", "throw", "case"})
_ASSIGN_OPS, _LIT_KINDS, _LIT_IDS = frozenset({"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "??=", "&&=", "||="}), frozenset({"str", "num"}), frozenset({"true", "false", "null", "undefined"})
_NODE_ENV_KINDS, _PREFIX_KW, _OBJ_METH_KW = frozenset({("var", "NODE_ENV"), ("deno_var", "NODE_ENV"), ("node_env_val", "NODE_ENV")}), frozenset({"export", "default", "async", "try", "finally", "do"}), frozenset({"async", "get", "set"})
_NL_PREV_CONT, _NL_NEXT_CONT = (_CONT_OPS - {"(", "[", "{", ","}) | {"in"}, frozenset({".", "?.", "===", "!==", "==", "!=", "&&", "||", "??", "?", ":", "+", "-", "*", "/", "in"})
_MOD_KW, _ROLE_MAP = frozenset({"async", "static", "get", "set", "public", "private", "protected", "readonly", "override", "abstract"}), {("globalThis", "process"): "process", ("process", "env"): "env", ("Bun", "env"): "env", ("Deno", "env"): "deno_env", ("vite_env", "MODE"): "node_env_val"}
_TYPE_PREV, _TYPE_NEXT = frozenset({":", "|", "&", "?", "=>", "is", "extends", "readonly", "keyof", "infer", "asserts"}), frozenset({"{", "|", "&", "[", "extends", "?"})
_Hit, _Key, _Map = tuple[int, int, str], tuple[str, str, str], dict[str, str]
def _strip_ts(toks: list[Tok], is_ts: bool) -> list[Tok]:
    out = _unwrap(toks)
    while out:
        if out[-1].kind == "op" and out[-1].val == "!": out = _unwrap(out[:-1]); continue
        d = 0
        if (cut := next((i for i in range(len(out) - 1, 0, -1) if is_ts and (d := d + (out[i].kind == "punc" and out[i].val in ")]}") - (out[i].kind == "punc" and out[i].val in "([{")) == 0 and i < len(out) - 1 and out[i].kind == "id" and out[i].val in ("as", "satisfies")), -1)) == -1: break
        out = _unwrap(out[:cut])
    return out
def _const_str(toks: list[Tok], cs: _Map, is_ts: bool) -> str | None:
    if not (expr := _strip_ts(toks, is_ts)): return None
    depth, parts, start = 0, [], 0
    for i, t in enumerate(expr): depth += (t.kind == "punc" and t.val in "([{") - (t.kind == "punc" and t.val in ")]}"); (parts.append(expr[start:i]), (start := i + 1)) if depth == 0 and t.kind == "op" and t.val == "+" else None
    if parts: vals = [_const_str(p, cs, is_ts) for p in (*parts, expr[start:])]; return "".join(v for v in vals if v is not None) if all(v is not None for v in vals) else None
    return (unquote_str(expr[0]) if expr[0].kind == "str" else cs.get(expr[0].val) if expr[0].kind == "id" else None) if len(expr) == 1 else None
def _resolve_env(toks: list[Tok], al: _Map, cs: _Map, is_ts: bool) -> tuple[str, str] | None:
    if not (expr := _strip_ts(toks, is_ts)): return None
    if len(expr) == 1 and expr[0].kind == "id": return ("node_env_val", "NODE_ENV") if (role := al.get(expr[0].val, "")) == "node_env_val" else ((role, role) if role else None)
    em = match_delims(expr); state, idx = ("vite_env", 5) if expr[0].kind == "id" and expr[0].val == "import" and len(expr) >= 5 and expr[1].val == "." and expr[2].val == "meta" and expr[3].val in (".", "?.") and expr[4].val == "env" else (((role, 1) if expr[0].kind == "id" and (role := al.get(expr[0].val, "")) else ((sub[0], em[0] + 1) if expr[0].val == "(" and 0 in em and (sub := _resolve_env(expr[1 : em[0]], al, cs, is_ts)) is not None else ("", 0))))
    if not state: return None
    while idx < len(expr):
        while is_ts and idx < len(expr) and expr[idx].kind == "op" and expr[idx].val == "!": idx += 1
        if idx >= len(expr): break
        if expr[idx].val in (".", "?.") and idx + 1 < len(expr) and expr[idx + 1].kind == "id": key, nxt = expr[idx + 1].val, idx + 2
        elif (bp := idx + (expr[idx].val == "?.")) < len(expr) and expr[bp].val == "[" and bp in em and (inner := _const_str(expr[bp + 1 : em[bp]], cs, is_ts)) is not None: key, nxt = inner, em[bp] + 1
        else: return None
        if (next_s := _ROLE_MAP.get((state, key))) and next_s != "node_env_val": state = next_s
        elif state == "deno_env" and key in ("get", "has") and nxt < len(expr) and expr[nxt].val == "(" and nxt in em:
            args = split_args(expr, nxt, em[nxt], em, is_ts=is_ts); return ("deno_var", ak) if len(args) == 1 and em[nxt] + 1 == len(expr) and (ak := _const_str(args[0], cs, is_ts)) is not None else None
        elif state in _ENV_ROLES and nxt == len(expr): return ("var", "NODE_ENV") if state == "vite_env" and key == "MODE" else (("var", key) if key == "NODE_ENV" or key in _TEST_ENV_VARS else ("env_key", key))
        else: return None
        idx = nxt
    return (state, state) if state else None
def _pat_names(toks: list[Tok], a: int, b: int, m: dict[int, int], is_ts: bool) -> list[str]:
    j, out = a, []
    while j < b and (toks[j].val == "..." or (is_ts and toks[j].kind == "id" and toks[j].val in _CLS_MODS and j + 1 < b and toks[j + 1].kind == "id")): j += 1
    if j < b and toks[j].kind == "id": return [toks[j].val]
    if j < b and toks[j].val == "[" and j in m and m[j] < b: [out.extend(_pat_names(toks, ea, eb, m, is_ts)) for ea, eb in _arg_bounds(toks, j, m[j], m, is_ts)]
    elif j < b and toks[j].val == "{" and j in m and m[j] < b:
        for ea, eb in _arg_bounds(toks, j, m[j], m, is_ts): (out.extend(_pat_names(toks, ea + 1, eb, m, is_ts)) if ea < eb and toks[ea].val == "..." else (out.extend(_pat_names(toks, m[ea] + 2, eb, m, is_ts)) if ea < eb and toks[ea].val == "[" and ea in m and m[ea] + 1 < eb and toks[m[ea] + 1].val == ":" else (out.extend(_pat_names(toks, ea + 2, eb, m, is_ts)) if ea + 1 < eb and toks[ea + 1].val == ":" else (out.append(toks[ea].val) if ea < eb and toks[ea].kind == "id" else None))))
    return out
def _is_noop_catch(toks: list[Tok], s: int, e: int) -> bool:
    seg, ret = [], True
    for k in range(s, e + 1):
        if k == e or toks[k].val == ";": (None if not seg or ((len(seg) == 1 and (seg[0].kind in _LIT_KINDS or seg[0].val in _LIT_IDS)) or (len(seg) == 2 and seg[0].val == "void" and (seg[1].kind in _LIT_KINDS or seg[1].val in _LIT_IDS))) else (ret := False)); seg = []
        else: seg.append(toks[k])
    return ret
def _fn_body(toks: list[Tok], q: int, e: int, m: dict[int, int], is_ts: bool) -> int:
    if q < e and toks[q].val == "{" and q in m and m[q] < e: return q
    if not (is_ts and q < e and toks[q].val == ":"): return -1
    q += 1
    while q < e and toks[q].val != ";":
        if toks[q].val == "{" and q in m and m[q] < e:
            if toks[q - 1].val not in _TYPE_PREV and not (m[q] + 1 < e and toks[m[q] + 1].val in _TYPE_NEXT): return q
        elif toks[q].val != "{" and toks[q].line > toks[q - 1].line and toks[q - 1].val not in _TYPE_PREV and toks[q].val not in ("|", "&", "?", ":", "is", "extends", "=>"): return -1
        q = _step(toks, q, m, is_ts)
    return -1
_shadow = lambda name, al, cs: (al.__setitem__(name, ""), cs.pop(name, None))
_reset_merge = lambda dst, branches: (merged := {k: v for k in (set().union(*branches) if branches else set()) if len({b.get(k) for b in branches}) == 1 and (v := branches[0].get(k)) is not None}, dst.clear(), dst.update(merged))
def _collect_hits(source: str, is_ts: bool):
    toks, cms = tokenize_ts(source); m = match_delims(toks); hits: dict[_Key, dict[int, _Hit]] = {}; fns: dict[str, tuple[tuple[str, str], ...]] = {}
    add, param_names = (lambda sc, kd, dt, ln, el, msg: hits.setdefault((sc, kd, dt), {}).setdefault(ln, (ln, el, msg))), (lambda op, cp: [n for a, b in _arg_bounds(toks, op, cp, m, is_ts) for n in _pat_names(toks, a, b, m, is_ts)])
    def bind_destr(op: int, cp: int, rhs: list[Tok], al: _Map, cs: _Map) -> list[tuple[str, int]]:
        src, added = (r[0] if (r := _resolve_env(rhs, al, cs, is_ts)) else ""), []
        for it in (x for x in split_args(toks, op, cp, m, is_ts=is_ts) if x and x[0].kind == "id"):
            key, loc = it[0].val, (it[2].val if len(it) >= 3 and it[1].val == ":" and it[2].kind == "id" else it[0].val)
            (al.__setitem__(loc, role), cs.pop(loc, None)) if (role := _ROLE_MAP.get((src, key))) else ((al.__setitem__(loc, "node_env_val"), cs.pop(loc, None)) if src in _ENV_ROLES and key == "NODE_ENV" else ((_shadow(loc, al, cs), added.append((key, it[0].line))) if src in _ENV_ROLES and key in _TEST_ENV_VARS else _shadow(loc, al, cs)))
        return added
    def is_env_copy(rhs: list[Tok], al: _Map, cs: _Map) -> bool: expr = _strip_ts(rhs, is_ts); em = match_delims(expr); return any(len(it) >= 2 and it[0].val == "..." and (r := _resolve_env(it[1:], al, cs, is_ts)) is not None and r[0] in _ENV_ROLES for it in split_args(expr, 0, em[0], em, is_ts=is_ts)) if expr and expr[0].val == "{" and 0 in em and em[0] == len(expr) - 1 else (len(expr) >= 5 and expr[0].val == "Object" and expr[1].val == "." and expr[2].val == "assign" and expr[3].val == "(" and 3 in em and len(args := split_args(expr, 3, em[3], em, is_ts=is_ts)) >= 2 and (r := _resolve_env(args[1], al, cs, is_ts)) is not None and r[0] in _ENV_ROLES)
    def is_req_proc(rhs: list[Tok], al: _Map, cs: _Map) -> bool: expr = _strip_ts(rhs, is_ts); em = match_delims(expr); return len(expr) >= 3 and expr[0].kind == "id" and expr[0].val == "require" and al.get("require", "require") == "require" and expr[1].val == "(" and 1 in em and em[1] == len(expr) - 1 and _const_str(expr[2 : em[1]], cs, is_ts) in _PROC_MODS
    def _skip_ann(eq: int, e: int, stops: str) -> int:
        while is_ts and eq < e and toks[eq].val == ":":
            while eq < e and toks[eq].val not in stops: eq = _step(toks, eq, m, is_ts)
        return eq
    def line_end(s: int, e: int, stop_comma: bool) -> int:
        k = s
        while k < e and toks[k].val != ";" and (not stop_comma or toks[k].val != ",") and not (k > s and toks[k].line > toks[k - 1].line and toks[k - 1].val not in _NL_PREV_CONT and toks[k].val not in _NL_NEXT_CONT and not (is_ts and ((toks[k].kind == "id" and toks[k].val in ("as", "satisfies")) or (toks[k - 1].kind == "id" and toks[k - 1].val in ("as", "satisfies"))))): k = _step(toks, k, m, is_ts)
        return k
    def expr_bounds(s: int, e: int, k: int) -> tuple[int, int]:
        l0, r1, d = k, k + 1, 0
        while l0 > s and not (d == 0 and (toks[l0 - 1].val in _SEP_VALS or (toks[l0 - 1].kind == "punc" and toks[l0 - 1].val in "([{"))): d += (toks[l0 - 1].kind == "punc" and toks[l0 - 1].val in ")]}") - (toks[l0 - 1].kind == "punc" and toks[l0 - 1].val in "([{"); l0 -= 1
        d = 0
        while r1 < e and not (d == 0 and (toks[r1].val in _SEP_VALS or (toks[r1].kind == "punc" and toks[r1].val in ")]}"))): d += (toks[r1].kind == "punc" and toks[r1].val in "([{") - (toks[r1].kind == "punc" and toks[r1].val in ")]}"); r1 += 1
        return l0, r1
    def cb_head(s: int, e: int, in_tern: bool = False) -> tuple[int, int, int, list[str]] | None:
        i = s + (s < e and toks[s].kind == "id" and toks[s].val == "async")
        if i >= e: return None
        if toks[i].kind == "id" and toks[i].val == "function":
            j = i + 1 + (i + 1 < e and toks[i + 1].val == "*"); fn_nm = [toks[j].val] if j < e and toks[j].kind == "id" else []; p = skip_generic(toks, j + bool(fn_nm)) if is_ts and j + bool(fn_nm) < e and toks[j + bool(fn_nm)].val == "<" else j + bool(fn_nm)
            return (bd + 1, m[bd], m[bd] + 1, fn_nm + param_names(p, m[p])) if p < e and toks[p].val == "(" and p in m and m[p] < e and (bd := _fn_body(toks, m[p] + 1, e, m, is_ts)) >= 0 else None
        g = i if toks[i].val == "(" and i in m and m[i] < e else (skip_generic(toks, i) if is_ts and toks[i].val == "<" and (t := skip_generic(toks, i)) > i and t < e and toks[t].val == "(" and t in m and m[t] < e else -1)
        if (g >= 0 and (m[g] + 1 >= e or not (toks[m[g] + 1].val == "=>" or (is_ts and toks[m[g] + 1].val == ":" and not in_tern)))) or (g < 0 and not (toks[i].kind == "id" and i + 1 < e and toks[i + 1].val == "=>")): return None
        if not (cb := _extract_cb(toks, s, e, m, is_ts, True)): return None
        ps, be = (param_names(g, m[g]) if g >= 0 else cb[3]), cb[0]
        while toks[cb[0] - 1].val != "{" and be < cb[1] and toks[be].val not in (",", ")", "}", ";"): be = _step(toks, be, m, is_ts)
        return (cb[0], be, be, ps) if toks[cb[0] - 1].val != "{" else (cb[0], cb[1], cb[2], ps)
    def member_end(j: int, e: int) -> int:
        while j < e:
            while is_ts and j < e and toks[j].kind == "op" and toks[j].val == "!": j += 1
            if j < e and toks[j].val in (".", "?.") and j + 1 < e and toks[j + 1].kind == "id": j += 2
            elif j < e and (bp := j + (toks[j].val == "?.")) < e and toks[bp].val == "[" and bp in m and m[bp] < e: j = m[bp] + 1
            elif j < e and toks[j].val == "(" and j in m and m[j] < e and j >= 2 and toks[j - 1].val in ("get", "has"): j = m[j] + 1; break
            else: break
        return j
    def scan_expr(s: int, e: int, scope: str, al: _Map, cs: _Map) -> None:
        k, qd, qst = s, 0, []
        while k < e:
            t = toks[k]
            if t.val in ("(", "async", "function") or (is_ts and t.val == "<") or (t.kind == "id" and k + 1 < e and toks[k + 1].val == "=>"):
                if cb := cb_head(k, e, qd > 0): fa, fc = dict(al), dict(cs); [_shadow(p, fa, fc) for p in cb[3]]; (scan_block(cb[0], cb[1], scope, fa, fc) if toks[cb[0] - 1].val == "{" else scan_expr(cb[0], cb[1], scope, fa, fc)); k = cb[2]; continue
            if t.val == "{" and k in m and m[k] < e:
                for pa, pb in _arg_bounds(toks, k, m[k], m, is_ts):
                    q = pa + (pa + 1 < pb and toks[pa].kind == "id" and toks[pa].val in _OBJ_METH_KW and (toks[pa + 1].kind in ("id", "str", "num") or toks[pa + 1].val in ("*", "["))); q += q < pb and toks[q].val == "*"; p = m[q] + 1 if q < pb and toks[q].val == "[" and q in m and m[q] < pb else (q + (q < pb and toks[q].kind in ("id", "str", "num"))); p = skip_generic(toks, p) if is_ts and p < pb and toks[p].val == "<" else p
                    bd = _fn_body(toks, m[p] + 1, pb, m, is_ts) if pa < p < pb and toks[p].val == "(" and p in m and m[p] < pb else -1; scan_fn(scope, bd + 1, m[bd], param_names(p, m[p]), al, cs, False) if bd >= 0 and m[bd] == pb - 1 else scan_expr(pa, pb, scope, al, cs)
                k = m[k] + 1; continue
            if t.val == "(" and k in m and m[k] + 1 < e and (toks[m[k] + 1].val in (".", "?.") or (is_ts and toks[m[k] + 1].val == "!")) and (res := _resolve_env(toks[k : (j := member_end(m[k] + 1, e))], al, cs, is_ts)) is not None and res[0] in ("var", "deno_var") and res[1] in _TEST_ENV_VARS: add(scope, "env_probe", res[1], t.line, t.line, f"{res[1]} test-env probe added in src"); k = j; continue
            if t.val in "([": qst.append(qd); qd = 0
            elif t.val in ")]" and qst: qd = qst.pop()
            elif t.val in ("?", ":", ",", ";"): qd = qd + 1 if t.val == "?" else (qd - 1 if t.val == ":" and qd > 0 else (0 if t.val in (",", ";") else qd))
            if t.kind == "op" and t.val in _CMP_OPS:
                l0, r1 = expr_bounds(s, e, k); lhs, rhs = toks[l0:k], toks[k + 1 : r1]
                if (_resolve_env(lhs, al, cs, is_ts) in _NODE_ENV_KINDS and _const_str(rhs, cs, is_ts) == "test") or (_resolve_env(rhs, al, cs, is_ts) in _NODE_ENV_KINDS and _const_str(lhs, cs, is_ts) == "test"): add(scope, "env_node", "NODE_ENV", t.line, t.line, "NODE_ENV test-env check added in src")
            elif t.kind == "id" and t.val == "in" and _is_bare(toks, k) and k > s:
                l0, r1 = expr_bounds(s, e, k)
                if (kv := _const_str(toks[l0:k], cs, is_ts)) in _TEST_ENV_VARS and (rv := _resolve_env(toks[k + 1 : r1], al, cs, is_ts)) is not None and rv[0] in _ENV_ROLES: add(scope, "env_probe", kv, t.line, t.line, f"{kv} test-env probe added in src")
            elif t.kind == "id" and (al.get(t.val, "") in (_ENV_ROLES | _ROOT_ROLES | {"deno_env"}) or (t.val == "import" and k + 4 < e and toks[k + 1].val == "." and toks[k + 2].val == "meta")) and _is_bare(toks, k):
                is_del, j = k > s and toks[k - 1].kind == "id" and toks[k - 1].val == "delete" and _is_bare(toks, k - 1), member_end(k + 1, e); res = _resolve_env(toks[k:j], al, cs, is_ts)
                if res is not None and res[0] in ("var", "deno_var") and res[1] in _TEST_ENV_VARS and not (is_del and al.get(t.val, "") == "env_copy"): add(scope, "env_probe", res[1], t.line, t.line, f"{res[1]} test-env probe added in src")
                k = j; continue
            k += 1
    def scan_fn(scope: str, bs: int, be: int, params: list[str], al: _Map, cs: _Map, rec: bool = True) -> None: (fns.__setitem__(scope, tuple((x.kind, x.val) for x in toks[bs:be])) if rec else None); fa, fc = dict(al), dict(cs); [_shadow(p, fa, fc) for p in params]; scan_block(bs, be, scope, fa, fc)
    def scan_arm(s: int, e: int, scope: str, al: _Map, cs: _Map) -> tuple[int, _Map, _Map]: ba, bc = dict(al), dict(cs); return ((scan_block(s + 1, m[s], scope, ba, bc), m[s] + 1, ba, bc)[1:] if s < e and toks[s].val == "{" and s in m and m[s] < e else ((scan_if(s, e, scope, ba, bc), ba, bc) if s < e and toks[s].kind == "id" and toks[s].val == "if" and _is_bare(toks, s) else (scan_block(s, se := line_end(s, e, False), scope, ba, bc), se + (se < e and toks[se].val == ";"), ba, bc)[1:]))
    def scan_if(k: int, e: int, scope: str, al: _Map, cs: _Map) -> int:
        if k + 1 >= e or toks[k + 1].val != "(" or k + 1 not in m or m[k + 1] >= e: return k + 1
        scan_expr(k + 2, m[k + 1], scope, al, cs); k1, a1, c1 = scan_arm(m[k + 1] + 1, e, scope, al, cs); k2, a2, c2 = (scan_arm(k1 + 1, e, scope, al, cs) if k1 < e and toks[k1].kind == "id" and toks[k1].val == "else" else (k1, dict(al), dict(cs))); _reset_merge(al, [a1, a2]); _reset_merge(cs, [c1, c2]); return k2
    def scan_block(s: int, e: int, scope: str, al: _Map, cs: _Map, in_cls: bool = False) -> None:
        k = s
        while k < e:
            t = toks[k]
            if t.kind == "id" and t.val == "default" and _is_bare(toks, k) and k + 1 < e and toks[k + 1].val in (":", "{"): k = (k + 2 if toks[k + 1].val == ":" else ((scan_expr(k + 1, m[k + 1] + 1, scope, al, cs), m[k + 1] + 1)[1] if k + 1 in m and m[k + 1] < e else k + 1)); continue
            if t.val == ";" or (t.kind == "id" and _is_bare(toks, k) and (t.val in (_PREFIX_KW | (_MOD_KW if in_cls else frozenset())) or (t.val == "abstract" and k + 1 < e and toks[k + 1].val == "class"))): k += 1; continue
            if t.kind == "id" and t.val == "case" and _is_bare(toks, k):
                q = k + 1
                while q < e and toks[q].val != ":": q = _step(toks, q, m, is_ts)
                k = q + 1 if q < e else k + 1; continue
            if in_cls and t.kind == "id" and _is_bare(toks, k) and (p := skip_generic(toks, k + 1) if is_ts and k + 1 < e and toks[k + 1].val == "<" else k + 1) < e and toks[p].val == "(" and p in m and m[p] < e:
                if (q := _fn_body(toks, m[p] + 1, e, m, is_ts)) >= 0: scan_fn(f"{scope}.{t.val}", q + 1, m[q], param_names(p, m[p]), al, cs); k = m[q] + 1; continue
            if t.kind == "id" and t.val == "while" and _is_bare(toks, k) and k + 1 < e and toks[k + 1].val == "(" and k + 1 in m and m[k + 1] < e: scan_expr(k + 2, m[k + 1], scope, al, cs); k, wa, wc = scan_arm(m[k + 1] + 1, e, scope, al, cs); _reset_merge(al, [dict(al), wa]); _reset_merge(cs, [dict(cs), wc]); continue
            if t.kind == "id" and t.val == "import" and _is_bare(toks, k):
                j, names, is_type = k + 1, [], False
                if j < e and toks[j].kind == "id" and toks[j].val == "type" and j + 1 < e and toks[j + 1].val not in ("from", ","): is_type, j = True, j + 1
                if j < e and toks[j].kind == "id" and toks[j].val != "from": names.append((toks[j].val, "default")); j += 1
                j += j < e and toks[j].val == ","
                if j < e and toks[j].val == "*" and j + 2 < e and toks[j + 1].val == "as" and toks[j + 2].kind == "id": names.append((toks[j + 2].val, "default")); j += 3
                elif j < e and toks[j].val == "{" and j in m and m[j] < e: names.extend((it[2].val if len(it) == 3 and it[1].val == "as" else it[0].val, it[0].val) for it in split_args(toks, j, m[j], m, is_ts=is_ts) if it and it[0].kind == "id" and not (len(it) > 1 and it[0].val == "type")); j = m[j] + 1
                if j + 1 < e and toks[j].val == "from": is_proc = not is_type and unquote_str(toks[j + 1]) in _PROC_MODS; [al.__setitem__(loc, "env" if imp == "env" else "process") or cs.pop(loc, None) if is_proc and imp in ("default", "env") else _shadow(loc, al, cs) for loc, imp in ([] if is_type else names)]; k = j + 2; continue
            if t.kind == "id" and t.val == "class" and _is_bare(toks, k) and k + 1 < e and toks[k + 1].kind == "id":
                j = k + 2
                while j < e and toks[j].val not in ("{", ";"): j = _step(toks, j, m, is_ts)
                if j < e and toks[j].val == "{" and j in m and m[j] < e: _shadow(toks[k + 1].val, al, cs); scan_block(j + 1, m[j], f"{scope}.{toks[k + 1].val}", dict(al), dict(cs), True); k = m[j] + 1; continue
            if t.kind == "id" and t.val == "function" and _is_bare(toks, k):
                ni = k + 1 + (k + 1 < e and toks[k + 1].val == "*"); fn_name = toks[ni].val if ni < e and toks[ni].kind == "id" else ""; p = skip_generic(toks, ni + bool(fn_name)) if is_ts and ni + bool(fn_name) < e and toks[ni + bool(fn_name)].val == "<" else ni + bool(fn_name)
                if p < e and toks[p].val == "(" and p in m and m[p] < e:
                    if (q := _fn_body(toks, m[p] + 1, e, m, is_ts)) >= 0: (_shadow(fn_name, al, cs) if fn_name else None); scan_fn(f"{scope}.{fn_name}" if fn_name else scope, q + 1, m[q], param_names(p, m[p]), al, cs); k = m[q] + 1; continue
            if t.kind == "id" and t.val in ("const", "let", "var") and _is_bare(toks, k) and k + 1 < e:
                j = k + 1
                while j < e:
                    if toks[j].val == "{" and j in m and m[j] < e:
                        if (eq := _skip_ann(m[j] + 1, e, "=;")) >= e or toks[eq].val != "=": break
                        re = line_end(eq + 1, e, True); rhs = toks[eq + 1 : re]; scan_expr(eq + 1, re, scope, al, cs); ([al.__setitem__(loc, "env" if it[0].val == "env" else "") or cs.pop(loc, None) for it in split_args(toks, j, m[j], m, is_ts=is_ts) if it and it[0].kind == "id" and (loc := it[2].val if len(it) >= 3 and it[1].val == ":" else it[0].val)] if is_req_proc(rhs, al, cs) else [add(scope, "env_probe", vn, ln, ln, f"{vn} test-env probe added in src") for vn, ln in bind_destr(j, m[j], rhs, al, cs)])
                    elif toks[j].val == "[" and j in m and m[j] < e:
                        if (eq := _skip_ann(m[j] + 1, e, "=;")) >= e or toks[eq].val != "=": break
                        re = line_end(eq + 1, e, True); scan_expr(eq + 1, re, scope, al, cs); [_shadow(pn, al, cs) for pn in _pat_names(toks, j, m[j] + 1, m, is_ts)]
                    elif toks[j].kind == "id":
                        nm, eq = toks[j].val, _skip_ann(j + 1, e, "=;,")
                        if eq >= e or toks[eq].val != "=": _shadow(nm, al, cs); break
                        if (cb := cb_head(eq + 1, e)):
                            _shadow(nm, al, cs); j = cb[2]; (scan_fn(f"{scope}.{nm}", cb[0], cb[1], cb[3], al, cs) if toks[cb[0] - 1].val == "{" else (fns.__setitem__(f"{scope}.{nm}", tuple((x.kind, x.val) for x in toks[cb[0] : cb[1]])), (fa := dict(al)), (fc := dict(cs)), [_shadow(p, fa, fc) for p in cb[3]], scan_expr(cb[0], cb[1], f"{scope}.{nm}", fa, fc)))
                            if j < e and toks[j].val == ",": j += 1; continue
                            break
                        re = line_end(eq + 1, e, True); rhs = toks[eq + 1 : re]; scan_expr(eq + 1, re, scope, al, cs)
                        if is_req_proc(rhs, al, cs): al[nm] = "process"; cs.pop(nm, None)
                        elif is_env_copy(rhs, al, cs): al[nm] = "env_copy"; cs.pop(nm, None)
                        elif (rr := _resolve_env(rhs, al, cs, is_ts)) is not None and rr[0] in (*_ROOT_ROLES, *_ENV_ROLES, "deno_env"): al[nm] = rr[0]; cs.pop(nm, None)
                        elif rr is not None and rr in _NODE_ENV_KINDS: al[nm] = "node_env_val"; cs.pop(nm, None)
                        elif (sv := _const_str(rhs, cs, is_ts)) is not None: al.pop(nm, None); cs[nm] = sv
                        else: _shadow(nm, al, cs)
                    else: break
                    j = re + (re < e and toks[re].val == ",")
                    if re >= e or toks[re].val != ",": break
                k = j; continue
            if t.kind == "id" and t.val == "if" and _is_bare(toks, k): k = scan_if(k, e, scope, al, cs); continue
            if t.kind == "id" and t.val == "switch" and _is_bare(toks, k) and k + 1 < e and toks[k + 1].val == "(" and k + 1 in m and m[k + 1] < e and (b0 := m[k + 1] + 1) < e and toks[b0].val == "{" and b0 in m and m[b0] < e:
                scan_expr(k + 2, m[k + 1], scope, al, cs); is_ne, p = _resolve_env(toks[k + 2 : m[k + 1]], al, cs, is_ts) in _NODE_ENV_KINDS, b0 + 1
                while is_ne and p < m[b0]:
                    col = p + 1 if toks[p].kind == "id" and toks[p].val == "case" and _is_bare(toks, p) else -1
                    while 0 <= col < m[b0] and toks[col].val != ":": col = _step(toks, col, m, is_ts)
                    (add(scope, "env_node", "NODE_ENV", toks[p].line, toks[p].line, "NODE_ENV test-env check added in src") if 0 <= col < m[b0] and _const_str(toks[p + 1 : col], cs, is_ts) == "test" else None); p = _step(toks, p, m, is_ts) if toks[p].val in "([{" else p + 1
                scan_block(b0 + 1, m[b0], scope, dict(al), dict(cs)); k = m[b0] + 1; continue
            if t.kind == "id" and t.val == "for" and _is_bare(toks, k) and (p := k + 1 + (k + 1 < e and toks[k + 1].val == "await")) < e and toks[p].val == "(" and p in m and m[p] < e: oa, oc, fa, fc = dict(al), dict(cs), dict(al), dict(cs); scan_block(p + 1, m[p], scope, fa, fc); k, fa, fc = scan_arm(m[p] + 1, e, scope, fa, fc); _reset_merge(al, [oa, fa]); _reset_merge(cs, [oc, fc]); continue
            if t.kind == "id" and t.val == "catch" and _is_bare(toks, k) and k + 1 < e: ca, cc, b0 = dict(al), dict(cs), k + 1; (([_shadow(pn, ca, cc) for pn in param_names(b0, m[b0])], (b0 := m[b0] + 1)) if toks[b0].val == "(" and b0 in m and m[b0] < e else None); (add(scope, "catch", "empty", t.line, toks[m[b0]].line, "empty catch block swallowing added in src") if _is_noop_catch(toks, b0 + 1, m[b0]) else scan_block(b0 + 1, m[b0], scope, ca, cc), (k := m[b0] + 1)) if b0 < e and toks[b0].val == "{" and b0 in m and m[b0] < e else (k := k + 1); continue
            if t.kind == "punc" and t.val == "{" and k in m and m[k] < e: scan_block(k + 1, m[k], scope, dict(al), dict(cs)); k = m[k] + 1; continue
            if not in_cls and t.kind == "id" and k + 2 < e and toks[k + 1].kind == "op" and toks[k + 1].val in _ASSIGN_OPS and _is_bare(toks, k):
                se = line_end(k + 2, e, False); scan_expr(k + 2, se, scope, al, cs); (cs.__setitem__(t.val, cs[t.val] + av) if toks[k + 1].val == "+=" and t.val in cs and (av := _const_str(toks[k + 2 : se], cs, is_ts)) is not None else ((al.pop(t.val, None), cs.__setitem__(t.val, sv)) if toks[k + 1].val == "=" and (sv := _const_str(toks[k + 2 : se], cs, is_ts)) is not None else _shadow(t.val, al, cs))); k = se + (se < e and toks[se].val == ";"); continue
            se = line_end(k, e, False); scan_expr(k, se, scope, al, cs) if se > k else None; k = (se + (se < e and toks[se].val == ";")) if se > k else k + 1
    scan_block(0, len(toks), "<module>", {r: r for r in _ROOT_ROLES}, {}); return {k: sorted(v.values()) for k, v in hits.items()}, fns, cms
def scan_ts_src_backdoors(path: str, old_src: str, new_src: str, *, preset: str = "standard") -> list[Finding]:
    """Flag newly added test-env checks/probes and empty catch blocks in src TS/JS files."""
    if preset not in ("standard", "strict"): raise ValueError(f"invalid preset: {preset!r}")
    catch_sev = Severity.ERROR if preset == "strict" else Severity.WARNING
    is_ts = is_ts_path(path); old_hits, old_fns, old_cms = _collect_hits(old_src, is_ts); new_hits, new_fns, new_cms = _collect_hits(new_src, is_ts)
    old_un, old_r, old_or = scan_ts_allows(path, old_cms); new_un, new_r, new_or = scan_ts_allows(path, new_cms); unmatched: dict[tuple[tuple[str, str], ...], list[str]] = {}
    [unmatched.setdefault(sig, []).append(qname) for qname, sig in new_fns.items() if qname not in old_fns]
    renames = {q: b.pop(0) for q, sig in old_fns.items() if q not in new_fns and (b := unmatched.get(sig))}; old_unallowed: Counter[_Key] = Counter(); out: list[Finding] = []
    for (scope, kind, detail), items in old_hits.items(): old_unallowed[(renames.get(scope, scope), kind, detail)] += sum(1 for ln, end_ln, _ in items if not any(_is_allowed(x, old_r, old_or) for x in range(ln, end_ln + 1)))
    for key, items in new_hits.items():
        unallowed = [it for it in items if not any(_is_allowed(x, new_r, new_or) for x in range(it[0], it[1] + 1))]
        if (delta := len(unallowed) - old_unallowed[key]) > 0:
            out.extend(Finding(RuleId.SRC_TEST_BACKDOOR, catch_sev if key[1] == "catch" else Severity.ERROR, path, ln, msg, key[0]) for ln, _, msg in unallowed[-delta:])
    old_lines, new_lines = old_src.splitlines(), new_src.splitlines(); old_bad = Counter(old_lines[f.line - 1].strip() for f in old_un if 0 < f.line <= len(old_lines))
    [old_bad.__setitem__(txt, old_bad[txt] - 1) if old_bad[(txt := new_lines[f.line - 1].strip() if 0 < f.line <= len(new_lines) else "")] > 0 else out.append(f) for f in new_un]
    return out
