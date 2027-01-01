"""Deterministic TS/JS/JSX/TSX rules for test tampering and process.exit(0)."""
from __future__ import annotations
from collections import Counter
import math, re
from assertgate.models import Finding, RuleId, Severity
from assertgate.rules.ts_js_ast import _ASSERT_EQ, _ASSERT_IDS, _CALL_MODS, _DECL_PREV, _EQ_MATCHERS, _H_TYPE, _MOCK_MATCHERS, _NODE_ASSERT_MODS, _SAFE_FRESH_CTORS, _SINON_CALLS, _SUITE_MODS, _SUITE_ROOTS, _TEST_MODS, _TEST_ROOTS, _arg_bounds, _assert_globals_mutated, _collect_outer_helpers, _eval_helper_asserts, _extract_cb, _file_mutated_names, _is_allowed, _is_bare, _is_chained_expect, _is_hollow_eq, _is_hollow_expect, _is_mock_expr, _is_truthy, _lit_val, _non_suite_end, _param_bind_idxs, _parse_num, _skip_stmt_body, _skip_tpl, _skip_ts_ret_back, _step, _supertest_roots, _to_pass_cb, _unwrap, _walk_decls
from assertgate.rules.ts_js_lexer import Comment, Tok, is_ts_path, match_delims, scan_ts_allows, skip_generic, split_args, tokenize_ts, unquote_str
_SKIP_TEST_A, _SKIP_SUITE_A, _SKIP_MODS, _OPT_KEYS = frozenset({"xit", "xtest", "fit", "ftest"}), frozenset({"xdescribe", "xsuite", "fdescribe", "fsuite"}), frozenset({"skip", "only", "fixme", "todo"}), frozenset({"skip", "only", "todo"})
_STRONG_M = frozenset({"toBe", "toEqual", "toStrictEqual", "toMatchObject", "toHaveLength", "toHaveProperty", "toHaveText", "toHaveValue", "toBeNull", "toBeUndefined", "toBeNaN", "toBeEmpty", "toMatchSnapshot", "toMatchInlineSnapshot"})
_NULL_M, _THROWS_M = {"toBeNull": "L:null:None", "toBeUndefined": "L:undef:None"}, frozenset({"toThrow", "toThrowError", "toThrowErrorMatchingSnapshot", "toThrowErrorMatchingInlineSnapshot"})
_ASSERT_WEAK, _ASSERT_THROWS, _RT_SKIP, _EXIT_ROOTS, _PROC_MODS, _NON_DECL = frozenset({"ok", "notEqual", "notStrictEqual", "notDeepEqual", "notDeepStrictEqual", "match", "doesNotMatch", "ifError"}), frozenset({"throws", "rejects"}), frozenset({"t", "ctx", "context", "this", "test"}), frozenset({"process", "Deno"}), frozenset({"process", "node:process"}), frozenset({".", "?.", "new"})
_MUT_TS_METHODS = frozenset({"push", "pop", "shift", "unshift", "splice", "sort", "reverse", "fill", "copyWithin", "set", "delete", "clear", "add"})
_COPY_TS_METHODS = frozenset({"slice", "filter", "concat", "flat", "toSorted", "toReversed", "toSpliced", "with", "map", "flatMap"})
_INC_ASSIGN_OPS, _MUT_KW_OPS = frozenset({"=", "+=", "-=", "*=", "/=", "%=", "**=", "&&=", "||=", "??=", "&=", "|=", "^=", "<<=", ">>=", ">>>=", "++", "--"}), frozenset({"in", "instanceof", "as", "satisfies"})
_PRIM_BIN, _PRIM_PRE = frozenset({"===", "!==", "==", "!=", "<", "<=", ">", ">=", "+", "-", "*", "/", "%", "**", "&", "|", "^", "<<", ">>", ">>>", "in", "instanceof"}), frozenset({"!", "~", "+", "-", "typeof", "void"})
_BUF_FACTORY = frozenset({"from", "alloc", "allocUnsafe", "concat"})
_PROMISE_COMB, _PROMISE_CHAIN, _FIN_ESC, _CATCH_ESC = frozenset({"all"}), frozenset({"then", "catch", "finally"}), ("return", "break", "continue"), ("return", "break", "continue", "yield")
_CTRL_STOP = frozenset({"if", "try", "catch", "finally", "for", "while", "do", "switch", "with", "else", "return", "break", "continue", "yield"})
_RET_PREV_CONT, _RET_NEXT_CONT = frozenset({",", "(", "[", "{", ".", "?.", "=>", "?", ":", "&&", "||", "??"}), frozenset({".", "?.", "&&", "||", "??", "?", ":"})
_UNARY_KILL = frozenset({"void", "!", "~", "+", "-", "typeof", "delete"})
_FOR_LOOP_CTRL = frozenset({"if", "else", "switch", "try", "catch", "finally", "while", "do", "for", "return", "break", "continue", "throw", "&&", "||", "??", "?"})
_FOR_GUARD_BAN = frozenset({"expect", "assert", "sinon", "return", "throw", "skip", "fixme", "todo", "only", "fail"})
_FOR_VAL_BAN = _INC_ASSIGN_OPS | (_FOR_GUARD_BAN - {"expect", "assert", "sinon"}) | frozenset({"&&", "||", "??", "?", "=>", "if", "else", "while", "for", "switch", "case", "catch", "const", "let", "var", "function", "class", "in", "instanceof"})
_ASYM_RE = re.compile(r"\bid:expect (?:op:\?\. )?punc:\[|(?:(?:punc:\.|op:\?\.) id:|punc:\[ str:['\"])(any|anything|stringContaining|stringMatching|arrayContaining|objectContaining|closeTo|not)(?=$|[^A-Za-z0-9_$])")
_asym_cnt = lambda sig: Counter(m.group(1) or "<bracket>" for op in sig[1] for m in _ASYM_RE.finditer(op))
_nonneg_int = lambda ts: int(ts[0].val) if len(ts) == 1 and ts[0].kind == "num" and (v := ts[0].val).isascii() and v.isdigit() and (v == "0" or not v.startswith("0")) else None
def _parse_mock_call_target(expr: list[Tok]) -> tuple[str, int, int] | None:
    if len(expr) < 11 or expr[-1].val != "]" or expr[-3].val != "[" or (arg_i := _nonneg_int([expr[-2]])) is None: return None
    k = len(expr) - 4 - (expr[-4].val == "?.")
    if k < 7 or expr[k].val != "]" or expr[k - 2].val != "[" or (call_i := _nonneg_int([expr[k - 1]])) is None: return None
    if [(x.kind, x.val) for x in expr[k - 6 : k - 2]] != [("punc", "."), ("id", "mock"), ("punc", "."), ("id", "calls")]: return None
    raw_spy = expr[: k - 6]
    return (_tok_sig(_unwrap(raw_spy)), call_i, arg_i) if _is_simple_await_operand(raw_spy) and _unwrap(raw_spy) else None
def _match_mc_nth(ms: _Sig, o_mc: dict[_Sig, list[tuple[str, int, int, _ObjMap]]], o_obj: dict[_Sig, list[_ObjMeta]], o_non_obj: Counter[_Sig], n_nth: dict[tuple[str, int], list[tuple[_ObjMap | None, ...]]]) -> bool:
    if ms not in o_mc or o_non_obj[ms] or len(entries := o_mc[ms]) != len(o_obj.get(ms, ())) or not entries[0][3] or len({(sp, ci, ai) for sp, ci, ai, _ in entries}) != 1: return False
    spy_sig, call_i, arg_i, old_m = entries[0]
    if not (cands := n_nth.get((spy_sig, call_i))): return False
    if (idx := next((k for k, args in enumerate(cands) if arg_i < len(args) and isinstance(arg_m := args[arg_i], dict) and _obj_subset(old_m, arg_m)), -1)) < 0: return False
    cands.pop(idx); return True
def _match_same_kind_rewrite(ms: _Sig, hit_w: set[str], avail_add: Counter[_Sig]) -> _Sig | None:
    if not hit_w: return None
    old_asym = _asym_cnt(ms)
    for cand, cnt in avail_add.items():
        if cnt > 0 and cand[0] == ms[0] and len(cand[1]) >= len(ms[1]) and len(set(cand[1])) == len(cand[1]) and hit_w <= set(cand[1]):
            if all(v <= old_asym[k] for k, v in _asym_cnt(cand).items()): return cand
    return None
_Sig, _ExitKey = tuple[str, tuple[str, ...]], tuple[str, tuple[str, ...], str]
_CondSig = tuple[tuple[str, tuple[tuple[str, str], ...]], ...]
_ForCtx = tuple[str, tuple[tuple[tuple[str, object], list[Tok]], ...]]
_ObjMap = dict[str, "str | _ObjMap"]; _ObjMeta = tuple[str, str, str, _ObjMap]
def _js_num_str(v: int | float) -> str:
    try: x = float(v)
    except OverflowError: return "-Infinity" if v < 0 else "Infinity"
    if math.isnan(x): return "NaN"
    if x == 0.0: return "0"
    if x < 0.0: return "-" + _js_num_str(-x)
    if math.isinf(x): return "Infinity"
    s = repr(x)
    mant, exp_s = s.split("e", 1) if "e" in s else (s, "0")
    exp = int(exp_s)
    if "." in mant:
        ip, fp = mant.split(".", 1); digits = (ip + fp).lstrip("0")
        n = (len(ip) if ip != "0" else -(len(fp) - len(digits))) + exp
    else: digits = mant.lstrip("0"); n = len(digits) + exp
    digits = digits.rstrip("0") or "0"; k = len(digits)
    if k <= n <= 21: return digits + "0" * (n - k)
    if 0 < n <= 21: return digits[:n] + "." + digits[n:]
    if -6 < n <= 0: return "0." + "0" * (-n) + digits
    return (digits if k == 1 else f"{digits[0]}.{digits[1:]}") + f"e{'+' if n - 1 >= 0 else ''}{n - 1}"
_norm_tok = lambda x: (f"num:{_js_num_str(nv[1])}" if nv[0] == "num" else f"num:{nv[1]}n") if x.kind == "num" and (nv := _parse_num(x.val)) is not None else (f"str:{sv!r}" if x.kind == "str" and (sv := unquote_str(x)) is not None else f"{x.kind}:{x.val}")
_tok_sig = lambda expr: (f"L:num:{_js_num_str(lv[1])}" if lv[0] == "num" and isinstance(lv[1], (int, float)) else f"L:{lv[0]}:{lv[1]!r}") if (lv := _lit_val(t := _unwrap(expr))) is not None else "E:" + " ".join(_norm_tok(x) for x in t)
_pair_sig, _expr_ops = (lambda k, a, b: (k, (a, b) if a <= b else (b, a))), (lambda expr: [_tok_sig(expr)] if _unwrap(expr) else [])
_label = lambda toks, a, b: (unquote_str(toks[a]) if b - a == 1 else None) or " ".join(toks[k].val for k in range(a, b))[:40]
def _is_zero_exit(args: list[list[Tok]]) -> bool:
    if not args: return True
    if len(args) != 1: return False
    toks = _unwrap(args[0])
    if len(toks) == 2 and toks[0].kind == "id" and toks[0].val == "void" and (lv := _lit_val(toks[1:])) is not None and lv[0] in ("num", "bigint", "negzero") and lv[1] == 0: return True
    return False if (lv := _lit_val(toks)) is None else (True if lv[0] in ("null", "undef") else (not lv[1] if lv[0] == "bool" else (lv[1] == 0 if lv[0] in ("num", "bigint", "negzero") else False)))
def _mod_skip_info(mod: str, toks: list[Tok], s: int, e: int, m: dict[int, int], is_ts: bool) -> tuple[int, tuple[str, tuple[tuple[str, str], ...]] | None]:
    if mod in _SKIP_MODS: return 1, None
    if mod not in ("skipIf", "runIf") or s >= e or toks[s].val != "(" or s not in m or not (args := split_args(toks, s, m[s], m, is_ts=is_ts)): return 0, None
    if (lv := _lit_val(args[0])) is not None: return int(_is_truthy(lv) if mod == "skipIf" else not _is_truthy(lv)), None
    return 1, (mod, tuple((x.kind, x.val) for x in _unwrap(args[0])))
_SkipEnv = dict[str, tuple[list[Tok], int] | None]
_CLASS_FN_EXPR_PREV = frozenset({"=", "(", "[", ",", ":", "?", "&&", "||", "??", "=>", "return", "throw", "yield", "await", "new", "typeof", "void", "!", "+", "-"}) | _NON_DECL
def _resolve_skip_env(expr: list[Tok], env: _SkipEnv, uninit_lex: dict[str, int] | None = None, decl_pos: int = -1) -> tuple[list[Tok], int] | None:
    if not env and not uninit_lex:
        return None if len(expr) > 128 else (expr, 0)
    out: list[Tok] = []
    max_d = budget = 0
    for idx, t in enumerate(expr):
        if t.kind == "id" and _is_bare(expr, idx) and not (idx + 1 < len(expr) and expr[idx + 1].val == ":" and (idx == 0 or expr[idx - 1].val in ("{", ","))):
            if t.val in env:
                ent = env[t.val]
                if ent is None or (nd := ent[1] + 1) > 4: return None
                max_d = max(max_d, nd); rep = ent[0]
                wrapped = rep if _is_simple_await_operand(rep) else [Tok("punc", "(", t.line, t.pos), *rep, Tok("punc", ")", t.line, t.pos)]
                budget += len(wrapped)
                if budget > 128: return None
                out.extend(wrapped); continue
            if uninit_lex is not None and uninit_lex.get(t.val, -1) >= decl_pos: return None
        budget += 1
        if budget > 128: return None
        out.append(t)
    return out, max_d
def _opts_skip(toks: list[Tok], a: int, b: int, m: dict[int, int], is_ts: bool, const_env: _SkipEnv | None = None) -> tuple[int, int, list[tuple[str, tuple[tuple[str, str], ...]]]]:
    if a >= b or toks[a].val != "{" or a not in m or m[a] != b - 1: return 0, 0, []
    skips = uncond = 0; conds: list[tuple[str, tuple[tuple[str, str], ...]]] = []; cond_seen = False
    for ea, eb in _arg_bounds(toks, a, m[a], m, is_ts):
        if ea >= eb: continue
        if cond_seen and (toks[ea].val == "..." or (toks[ea].val == "[" and not (ea in m and m[ea] == ea + 2 and toks[ea + 1].kind == "str" and unquote_str(toks[ea + 1]) is not None))):
            return skips, skips, []
        key, ke = (toks[ea].val, ea + 1) if toks[ea].kind == "id" and toks[ea].val in _OPT_KEYS else ((unquote_str(toks[ea]), ea + 1) if toks[ea].kind == "str" and unquote_str(toks[ea]) in _OPT_KEYS else ((unquote_str(toks[ea + 1]), ea + 3) if toks[ea].val == "[" and ea in m and m[ea] == ea + 2 and toks[ea + 1].kind == "str" and unquote_str(toks[ea + 1]) in _OPT_KEYS else (None, ea)))
        if key is None: continue
        if ke == eb: skips += 1; uncond += 1
        elif toks[ke].val == ":" and ke + 1 < eb:
            val = toks[ke + 1 : eb]
            if key == "skip":
                res = _resolve_skip_env(val, const_env or {})
                eff = None if res is None else res[0]
                ev = "bad" if eff is None else _eval_skip_cond(eff)
                if ev == "false": continue
                skips += 1
                if ev == "cond" and eff is not None:
                    cond_seen = True; conds.append(("skip", tuple((x.kind, x.val) for x in _unwrap(eff))))
                else: uncond += 1
            elif (lv := _lit_val(val)) is None or _is_truthy(lv): skips += 1; uncond += 1
    return skips, uncond, conds
def _parse_tcall(toks: list[Tok], i: int, m: dict[int, int], is_ts: bool, const_env: _SkipEnv | None = None):
    t = toks[i]
    if t.kind != "id" or t.val not in (_TEST_ROOTS | _SUITE_ROOTS | _SKIP_TEST_A | _SKIP_SUITE_A) or (i > 0 and toks[i - 1].val in _DECL_PREV): return None
    is_suite, uncond_sk, j, mods = t.val in (_SUITE_ROOTS | _SKIP_SUITE_A), int(t.val in (_SKIP_TEST_A | _SKIP_SUITE_A)), i + 1, []
    skips, conds, allowed = uncond_sk, [], (_SUITE_MODS | {"fixme"} if is_suite else (_TEST_MODS | {"describe", "fixme"}))
    while j + 1 < len(toks) and toks[j].val == "." and toks[j + 1].kind == "id":
        if (mod := toks[j + 1].val) == "describe" and not is_suite: is_suite, allowed = True, _SUITE_MODS | {"fixme"}
        elif mod not in allowed: return None
        mods.append(mod); j += 2; nj = ((m[j] + 1) if toks[j].val == "(" and j in m else (_skip_tpl(toks, j, m) if toks[j].kind in ("tpl", "str") and toks[j].val.startswith("`") else j)) if mod in _CALL_MODS and j < len(toks) else j
        msk, mcond = _mod_skip_info(mod, toks, j, nj, m, is_ts); skips += msk; j = nj
        (conds.append(mcond) if mcond is not None else (uncond_sk := uncond_sk + msk)) if msk else None
    if mods and mods[-1] == "todo": return ("test", _label(toks, *args[0]) if (args := _arg_bounds(toks, j, m[j], m, is_ts)) else "<todo>", (0, 0), m[j] + 1, skips, t.line, tuple(conds), uncond_sk, (False, ())) if j < len(toks) and toks[j].val == "(" and j in m else None
    j = skip_generic(toks, j) if is_ts and j < len(toks) and toks[j].val == "<" else j
    if j >= len(toks) or toks[j].val != "(" or j not in m or not (args := _arg_bounds(toks, j, m[j], m, is_ts)): return None
    kind, csig = ("suite" if is_suite else "test"), tuple(conds)
    if len(args) == 1 and (cb := _extract_cb(toks, *args[0], m, is_ts)): return (kind, "<anonymous>", (cb[0], cb[1]), m[j] + 1, skips, t.line, csig, uncond_sk, (cb[4], tuple(cb[3])))
    if len(args) == 2 and (cb := _extract_cb(toks, *args[1], m, is_ts)): osk, ousk, oconds = _opts_skip(toks, *args[0], m, is_ts, const_env); return (kind, _label(toks, *args[0]), (cb[0], cb[1]), m[j] + 1, skips + osk, t.line, (*csig, *oconds), uncond_sk + ousk, (cb[4], tuple(cb[3])))
    if len(args) >= 3:
        for ci, oi in ((1, 2), (2, 1)):
            if (cb := _extract_cb(toks, *args[ci], m, is_ts)): osk, ousk, oconds = _opts_skip(toks, *args[oi], m, is_ts, const_env); return (kind, _label(toks, *args[0]), (cb[0], cb[1]), m[j] + 1, skips + osk, t.line, (*csig, *oconds), uncond_sk + ousk, (cb[4], tuple(cb[3])))
    return None
def _dead_spans(toks: list[Tok], bs: int, be: int, m: dict[int, int], is_ts: bool) -> list[tuple[int, int]]:
    decls, i = [], bs
    while i < be:
        t = toks[i]
        if t.kind == "id" and t.val == "class" and _is_bare(toks, i) and i + 1 < be and toks[i + 1].kind == "id":
            nm, k = toks[i + 1].val, i + 2
            while k < be and toks[k].val not in ("{", ";"): k = _step(toks, k, m, is_ts)
            if k < be and toks[k].val == "{" and k in m: decls.append((i, m[k] + 1, nm)); i = m[k] + 1; continue
        elif t.kind == "id" and t.val == "function" and i + 1 < be and (i == bs or toks[i - 1].val not in _NON_DECL) and (ni := i + 1 + (toks[i + 1].val == "*")) < be and toks[ni].kind == "id" and (cb := _extract_cb(toks, i, be, m, is_ts)): decls.append((i, cb[2], toks[ni].val)); i = cb[2]; continue
        elif t.kind == "id" and t.val in ("const", "let", "var") and i + 1 < be and toks[i + 1].kind == "id":
            nm, q = toks[i + 1].val, i + 2 + (is_ts and i + 2 < be and toks[i + 2].val == ":")
            while is_ts and q > i + 2 and q < be and toks[q].val not in ("=", ";", ","): q = _step(toks, q, m, is_ts)
            if q + 1 < be and toks[q].val == "=" and (cb := _extract_cb(toks, q + 1, be, m, is_ts, True)): decls.append((i, cb[2], nm)); i = cb[2]; continue
        i += 1
    if not decls: return []
    live, changed = set(), True
    while changed:
        changed, skip, k = False, [(s, e) for s, e, nm in decls if nm not in live], bs
        while k < be:
            if hit := next((e for s, e in skip if s <= k < e), None): k = hit; continue
            if toks[k].kind == "id" and _is_bare(toks, k) and k + 1 < be and toks[k + 1].val == "(" and toks[k].val not in live and any(nm == toks[k].val for _, _, nm in decls): live.add(toks[k].val); changed = True
            k += 1
    return [(s, e) for s, e, nm in decls if nm not in live]
def _skip_type(toks: list[Tok], pos: int, be: int, m: dict[int, int], is_ts: bool, stops: tuple[str, ...]) -> int:
    q = pos + (is_ts and pos < be and toks[pos].val == ":")
    while is_ts and q > pos and q < be and toks[q].val not in stops: q = _step(toks, q, m, is_ts)
    return q
_RHS_BIN_OPS = frozenset({"&&", "||", "??", "?", ":", "+", "-", "*", "/", "%", "**", "===", "!==", "==", "!=", "<", "<=", ">", ">=", "&", "|", "^", "<<", ">>", ">>>"})
_RHS_PREV_CONT = frozenset({",", "(", "[", "{", ".", "?.", "=>", "...", "!", "~"}) | _RHS_BIN_OPS | (_INC_ASSIGN_OPS - frozenset({"++", "--"}))
_RHS_NEXT_CONT = frozenset({".", "?.", ":"}) | _RHS_BIN_OPS | (_INC_ASSIGN_OPS - frozenset({"++", "--"}))
_RHS_PREV_KW, _RHS_NEXT_KW = frozenset({"in", "instanceof", "await", "typeof", "void", "delete", "new"}), frozenset({"in", "instanceof"})
def _is_rhs_prev_cont(toks: list[Tok], idx: int, is_ts: bool) -> bool:
    t = toks[idx]
    return t.val in _RHS_PREV_CONT or (t.kind == "id" and _is_bare(toks, idx) and (t.val in _RHS_PREV_KW or (is_ts and t.val in ("as", "satisfies"))))
def _is_rhs_next_cont(toks: list[Tok], idx: int, be: int, is_ts: bool) -> bool:
    t = toks[idx]
    if t.val in (".", "?.", ":") or (t.kind == "op" and t.val in _RHS_NEXT_CONT): return True
    return t.kind == "id" and _is_bare(toks, idx) and (t.val in _RHS_NEXT_KW or (is_ts and t.val in ("as", "satisfies") and idx + 1 < be and toks[idx + 1].val not in (_INC_ASSIGN_OPS | frozenset({";", ",", ")", "}"}))))
def _stmt_rhs_end(toks: list[Tok], start: int, be: int, m: dict[int, int], is_ts: bool) -> int:
    r = start
    while r < be and toks[r].val not in (";", ",", ")", "}") and not (r > start and toks[r].line > toks[r - 1].line and not _is_rhs_prev_cont(toks, r - 1, is_ts) and not _is_rhs_next_cont(toks, r, be, is_ts)): r = _step(toks, r, m, is_ts)
    return r
def _pattern_ids(toks: list[Tok], s: int, e: int, m: dict[int, int], is_ts: bool) -> list[tuple[str, bool]]:
    if s >= e: return []
    return [(toks[s].val, False)] if toks[s].kind == "id" else [(nm, rest or rs) for ea, eb in (_arg_bounds(toks, s, m[s], m, is_ts) if toks[s].val in ("{", "[") and s in m and m[s] < e else ()) for rest in (ea < eb and toks[ea].val == "...",) for st in (ea + rest,) if st < eb for nm, rs in ((_pattern_ids(toks, st + 2, eb, m, is_ts) if st + 1 < eb and toks[st + 1].val == ":" else ([(toks[st].val, False)] if toks[st].kind == "id" else [])) if toks[s].val == "{" else _pattern_ids(toks, st, eb, m, is_ts))]
def _split_top(rhs: list[Tok], seps: frozenset[str]) -> list[tuple[int, int]]:
    out, st, d = [], 0, 0
    [None if (d := d + (x.val in "([{") - (x.val in ")]}")) or x.val not in seps else (out.append((st, i)), (st := i + 1)) for i, x in enumerate(rhs)]
    return [*out, (st, len(rhs))]
def _wrap_eq(rhs: list[Tok], op: str, cl: str) -> bool: d = 0; return len(rhs) >= 2 and rhs[0].val == op and rhs[-1].val == cl and not any((d := d + (t.val in "([{") - (t.val in ")]}")) == 0 and k < len(rhs) - 1 for k, t in enumerate(rhs))
def _match_back(rhs: list[Tok], cl: str, op: str) -> int: d = 0; return next((k for k in range(len(rhs) - 1, -1, -1) if (d := d + (rhs[k].val == cl) - (rhs[k].val == op)) == 0), -1)
_child_e, _shallow_e, _wrap_e = (lambda es: [(n, max(0, g - 1), s + 1) for n, g, s in es]), (lambda es: [(n, max(1, g), s) for n, g, s in es]), (lambda es: [(n, g + 1, s - 1) for n, g, s in es])
def _map_edges(args: list[Tok], hd: list[tuple[str, int, int]], env: dict[str, list[tuple[str, int, int]]] | None, is_flat: bool) -> list[tuple[str, int, int]]:
    if not args or not (ps := _split_top(args, frozenset({","}))): return _shallow_e(hd)
    cb, d = _unwrap(args[ps[0][0] : ps[0][1]]), 0; ai = next((i for i, x in enumerate(cb) if (d := d + (x.val in "([{") - (x.val in ")]}")) == 0 and x.val == "=>"), -1)
    if not (0 <= ai < len(cb) - 1 and bool(body := _unwrap(raw := cb[ai + 1 :])) and not (body[0].val == "{" and raw[0].val != "(")): return _shallow_e(hd)
    params = _unwrap(cb[:ai]); pps = _split_top(params, frozenset({","})) if params else []; p0 = _unwrap(params[pps[0][0] : pps[0][1]]) if pps else []; pnm = p0[0].val if p0 and p0[0].kind == "id" and (len(p0) == 1 or p0[1].val == ":") else None
    be = _rhs_edges(body, {**{k: v for k, v in (env or {}).items() if k not in {q[0].val for a, b in pps if (q := _unwrap(params[a:b])) and q[0].kind == "id"}}, **({pnm: _child_e(hd)} if pnm else {})}) if (pnm or not params) else None
    return _shallow_e(hd) if be is None else ((be if _wrap_eq(body, "[", "]") else _shallow_e(be)) if is_flat else _wrap_e(be))
def _rhs_edges(rhs: list[Tok], env: dict[str, list[tuple[str, int, int]]] | None = None) -> list[tuple[str, int, int]]:
    while (rhs := _unwrap(rhs)) and (rhs[0].val == "await" or rhs[-1].val == "!"): rhs = rhs[1:] if rhs[0].val == "await" else rhs[:-1]
    if not rhs: return []
    d = qc = 0; qm = -1
    for i, x in enumerate(rhs):
        d += (x.val in "([{") - (x.val in ")]}")
        if d == 0 and x.val == "?": qm, qc = (i if qm < 0 else qm), qc + 1
        elif d == 0 and x.val == ":" and qm >= 0 and (qc := qc - 1) == 0: return _rhs_edges(rhs[qm + 1 : i], env) + _rhs_edges(rhs[i + 1 :], env)
    if len(ors := _split_top(rhs, frozenset({"||", "??"}))) > 1: return [e for a, b in ors for e in _rhs_edges(rhs[a:b], env)]
    if len(ands := _split_top(rhs, frozenset({"&&"}))) > 1: return _rhs_edges(rhs[ands[-1][0] : ands[-1][1]], env)
    if rhs[0].val in _PRIM_PRE or rhs[0].kind in ("str", "num", "tpl") or len(_split_top(rhs, _PRIM_BIN)) > 1 or (len(rhs) >= 2 and rhs[-1].val == "length" and rhs[-2].val in (".", "?.")): return []
    if _wrap_eq(rhs, "{", "}") or _wrap_eq(rhs, "[", "]"): return [e for a, b in _split_top(rhs[1:-1], frozenset({","})) for sp in (a < b and rhs[1 + a].val == "...",) for it in (rhs[1 + a + sp : 1 + b],) for c0 in (_split_top(it, frozenset({":"}))[0][1] if rhs[0].val == "{" and not sp else len(it),) for e in (_shallow_e if sp else _wrap_e)(_rhs_edges(it[c0 + 1 :] if c0 < len(it) else it, env))]
    if rhs[-1].val == ")" and (oi := _match_back(rhs, ")", "(")) >= 0:
        hd, at, hv = rhs[:oi], rhs[oi + 1 : -1], [x.val for x in rhs[:oi]]
        if hv == ["structuredClone"] or (hv == ["JSON", ".", "parse"] and [x.val for x in at[:3]] == ["JSON", ".", "stringify"]): return []
        if hv in (["Object", ".", "assign"], ["Array", ".", "from"]) or hv in (["new", "Set"], ["new", "Map"]):
            ps = _split_top(at, frozenset({","}))
            return _shallow_e([e for a, b in ps[1:] for e in _rhs_edges(at[a:b], env)] if len(ps) >= 2 and _wrap_eq(t0 := _unwrap(at[ps[0][0] : ps[0][1]]), "{", "}") and not t0[1:-1] else []) if hv == ["Object", ".", "assign"] else (_shallow_e(_rhs_edges(at[ps[0][0] : ps[0][1]], env)) if ps else [])
        if len(hd) >= 3 and hd[-2].val in (".", "?.") and hd[-1].kind == "id" and hd[-1].val in _COPY_TS_METHODS: return _map_edges(at, _rhs_edges(hd[:-2], env), env, hd[-1].val == "flatMap") if hd[-1].val in ("map", "flatMap") else _shallow_e(_rhs_edges(hd[:-2], env))
    if len(rhs) == 1 and rhs[0].kind == "id": return list(env[rhs[0].val]) if env and rhs[0].val in env else [(rhs[0].val, 0, 0)]
    if rhs[-1].val == "]" and (oi := _match_back(rhs, "]", "[")) > 0: return _child_e(_rhs_edges(rhs[:oi], env))
    if len(rhs) >= 3 and rhs[-2].val in (".", "?.") and rhs[-1].kind == "id": return _child_e(_rhs_edges(rhs[:-2], env))
    return [e for i, x in enumerate(rhs) if x.kind == "id" and _is_bare(rhs, i) and not (i > 0 and rhs[i - 1].val in ("as", "satisfies")) for e in (_child_e(env[x.val]) if env and x.val in env else [(x.val, 0, 1)])]
def _collect_mutated_ids(toks: list[Tok], bs: int, be: int, m: dict[int, int], is_ts: bool, allow_single_let: bool = False) -> set[str]:
    rebound: set[str] = set(); taint: set[str] = set(); const_cnt: Counter[str] = Counter(); decl_cnt: Counter[str] = Counter(); init_decl_ids: set[int] = set(); edges: dict[str, set[tuple[str, int, int]]] = {}; seen: set[tuple[str, int]] = set(); q: list[tuple[str, int]] = []; i = bs
    add_t = lambda nm, d: (seen.add((nm, d)), taint.add(nm), q.append((nm, d))) if (nm, d) not in seen else None
    while i < be:
        t, prev = toks[i], (toks[i - 1] if i > bs else None); prev_decl = prev is not None and prev.kind == "id" and prev.val in ("const", "let", "var") and _is_bare(toks, i - 1)
        if allow_single_let and t.kind == "id" and _is_bare(toks, i):
            if t.val in ("const", "let", "var") and i + 1 < be and not (t.val == "const" and i > bs and toks[i - 1].kind == "id" and toks[i - 1].val == "as") and toks[i + 1].val != ":":
                k = i + 1
                while k < be:
                    is_pat = toks[k].val in ("{", "[") and k in m and m[k] < be
                    if not is_pat and toks[k].kind != "id": break
                    p_end = m[k] + 1 if is_pat else k + 1; qd = _skip_type(toks, p_end, be, m, is_ts, ("=", ";", ",", "of", "in"))
                    for nm, _ in _pattern_ids(toks, k, p_end, m, is_ts): decl_cnt[nm] += 1
                    if not is_pat and qd < be and toks[qd].val == "=": init_decl_ids.add(k)
                    re_ = _stmt_rhs_end(toks, qd + 1, be, m, is_ts) if qd + 1 < be and toks[qd].val == "=" else qd
                    if re_ < be and toks[re_].val == ",": k = re_ + 1; continue
                    break
            elif t.val == "function" and (j := i - 1 if i > bs and toks[i - 1].kind == "id" and toks[i - 1].val == "async" and _is_bare(toks, i - 1) else i) >= bs and (j == bs or toks[j - 1].val in (";", "{", "}", "export", "default", "else") or (toks[j - 1].line < t.line and toks[j - 1].val not in _CLASS_FN_EXPR_PREV)) and (ni := i + 1 + (i + 1 < be and toks[i + 1].val == "*")) < be and toks[ni].kind == "id":
                decl_cnt[toks[ni].val] += 1
            elif t.val == "class" and (i == bs or toks[i - 1].val in (";", "{", "}", "export", "default") or (toks[i - 1].line < t.line and toks[i - 1].val not in _CLASS_FN_EXPR_PREV)) and i + 1 < be and toks[i + 1].kind == "id" and toks[i + 1].val not in ("extends", "implements"):
                decl_cnt[toks[i + 1].val] += 1
        if t.val in ("{", "[") and i in m and m[i] < be and (prev_decl or prev is None or prev.val not in (":", "|", "&")):
            lo, hi = i, m[i] + 1
            while not prev_decl and lo > bs and toks[lo - 1].val == "(" and hi < be and m.get(lo - 1) == hi: lo, hi = lo - 1, hi + 1
            q0 = _skip_type(toks, hi, be, m, is_ts, ("=", ";", ",", "of")) if prev_decl else hi
            if q0 + 1 < be and (toks[q0].val == "=" or (toks[q0].val == "of" and (prev_decl or (lo > bs and toks[lo - 1].val == "(")))):
                red, is_cd = _rhs_edges(toks[q0 + 1 : _stmt_rhs_end(toks, q0 + 1, be, m, is_ts)]), (prev_decl and prev.val == "const" and toks[q0].val == "=")
                for nm, rest in _pattern_ids(toks, i, m[i] + 1, m, is_ts): se = _child_e(red) if toks[q0].val == "of" else red; edges.setdefault(nm, set()).update(_shallow_e(se) if rest else _child_e(se)); const_cnt[nm] += int(is_cd); (None if is_cd else rebound.add(nm))
        elif t.kind == "id" and _is_bare(toks, i):
            is_cd, pre_inc, is_del = (prev_decl and prev.val == "const"), (prev is not None and prev.val in ("++", "--")), (prev is not None and prev.kind == "id" and prev.val == "delete" and _is_bare(toks, i - 1)); const_cnt[t.val] += int(is_cd)
            is_single_decl = allow_single_let and i in init_decl_ids
            q0 = _skip_type(toks, i + 1, be, m, is_ts, ("=", ";", ",", "of", "in"))
            for_mut = allow_single_let and not prev_decl and q0 + 1 < be and toks[q0].val in ("of", "in") and ((i >= bs + 2 and toks[i - 1].val == "(" and toks[i - 2].kind == "id" and toks[i - 2].val == "for" and _is_bare(toks, i - 2)) or (i >= bs + 3 and toks[i - 1].val == "(" and toks[i - 2].kind == "id" and toks[i - 2].val == "await" and toks[i - 3].kind == "id" and toks[i - 3].val == "for" and _is_bare(toks, i - 3)))
            rebound.add(t.val) if pre_inc or for_mut or (not is_cd and not is_single_decl and i + 1 < be and toks[i + 1].val in _INC_ASSIGN_OPS) else None
            if q0 + 1 < be and toks[q0].val in ("=", "of") and (q0 == i + 1 or prev_decl or is_single_decl): red = _rhs_edges(toks[q0 + 1 : _stmt_rhs_end(toks, q0 + 1, be, m, is_ts)]); edges.setdefault(t.val, set()).update(_child_e(red) if toks[q0].val == "of" else red)
            j, steps = i + 1, 0
            while j < be:
                if toks[j].val == "!" and is_ts: j += 1
                elif toks[j].val in (".", "?.") and j + 1 < be and toks[j + 1].kind == "id":
                    if toks[j + 1].val in _MUT_TS_METHODS and j + 2 < be and toks[j + 2].val == "(": add_t(t.val, steps + 1); break
                    steps += 1; j += 2
                elif toks[j].val == "[" and j in m and m[j] < be: steps += 1; j = m[j] + 1
                else: break
            if is_del or (steps > 0 and (pre_inc or (j < be and toks[j].val in _INC_ASSIGN_OPS))): add_t(t.val, max(1, steps))
        i += 1
    rebound.update(nm for nm, cnt in (decl_cnt if allow_single_let else const_cnt).items() if cnt > 1); cap = max(max((d for _, d in q), default=1), max((g for es in edges.values() for _, g, _ in es), default=0)) + sum(max(0, -s) for es in edges.values() for _, _, s in es) + 2
    while q: nm, d = q.pop(); [add_t(src, min(d + s, cap)) for src, g, s in edges.get(nm, ()) if d > g]
    return rebound | taint
def _is_simple_await_operand(toks: list[Tok]) -> bool:
    d = 0
    return bool(toks) and not any((d := d + (t.kind == "punc" and t.val in "([{") - (t.kind == "punc" and t.val in ")]}")) == 0 and ((t.kind == "op" and t.val != "?.") or (t.kind == "id" and t.val in _MUT_KW_OPS)) for t in toks) and d == 0
def _subst_toks(expr: list[Tok], env: dict[str, list[Tok]], depth: int = 0) -> list[Tok]:
    if not env or depth > 4: return expr
    out: list[Tok] = []; stk: list[str] = []
    for idx, t in enumerate(expr):
        if t.kind == "punc": (stk.append(t.val) if t.val in "([{" else (stk.pop() if t.val in ")]}" and stk else None))
        in_obj = bool(stk) and stk[-1] == "{"
        if t.kind == "id" and t.val in env and _is_bare(expr, idx) and not (idx + 1 < len(expr) and expr[idx + 1].val == ":" and (idx == 0 or expr[idx - 1].val in ("{", ","))):
            rep = _subst_toks(env[t.val], {k: v for k, v in env.items() if k != t.val}, depth + 1)
            wrapped = rep if _is_simple_await_operand(rep) else [Tok("punc", "(", t.line, t.pos), *rep, Tok("punc", ")", t.line, t.pos)]
            out.extend([t, Tok("punc", ":", t.line, t.pos), *wrapped] if in_obj and idx > 0 and expr[idx - 1].val in ("{", ",") and idx + 1 < len(expr) and expr[idx + 1].val in (",", "}") else wrapped)
        else: out.append(t)
    return out
_mk_sig = lambda prop, a, ma: _pair_sig("eq", _tok_sig(a), _NULL_M[prop]) if prop in _NULL_M else (_pair_sig("eq" if prop in _EQ_MATCHERS else prop, _tok_sig(a), _tok_sig(ma[0])) if len(ma) == 1 else (prop, tuple(_tok_sig(x) for x in [a, *ma])))
def _is_buf_expr(expr: list[Tok]) -> bool:
    t = _unwrap(expr)
    if len(t) < 4 or t[-1].val != ")" or (oi := _match_back(t, ")", "(")) <= 0: return False
    hd, inner = t[:oi], t[oi + 1 : -1]
    args = _split_top(inner, frozenset({","}))
    if not inner or any(a >= b or inner[a].val == "..." for a, b in args): return False
    if ((len(hd) == 1 and hd[0].kind == "id" and hd[0].val == "readFileSync") or (len(hd) == 3 and hd[0].kind == "id" and hd[1].val == "." and hd[2].val == "readFileSync")) and len(args) == 1: return True
    return len(hd) == 3 and hd[0].kind == "id" and hd[0].val == "Buffer" and hd[1].val == "." and hd[2].val in _BUF_FACTORY
def _buf_eq_sig(actual: list[Tok]) -> _Sig | None:
    parts = _split_top(actual, frozenset({","}))
    if len(parts) == 2:
        msg = _unwrap(actual[parts[1][0] : parts[1][1]])
        if not msg or msg[0].kind not in ("str", "tpl"): return None
    elif len(parts) != 1: return None
    expr = _unwrap(actual[parts[0][0] : parts[0][1]])
    if not expr or expr[-1].val != ")" or (oi := _match_back(expr, ")", "(")) < 3: return None
    hd, rhs_raw = expr[:oi], expr[oi + 1 : -1]
    if hd[-2].val != "." or hd[-1].kind != "id" or hd[-1].val != "equals": return None
    lhs, rparts = _unwrap(hd[:-2]), _split_top(rhs_raw, frozenset({","}))
    if len(rparts) != 1 or rparts[0][0] >= rparts[0][1] or rhs_raw[rparts[0][0]].val == "...": return None
    rhs = _unwrap(rhs_raw[rparts[0][0] : rparts[0][1]])
    return _pair_sig("eq", _tok_sig(lhs), _tok_sig(rhs)) if lhs and rhs and _is_buf_expr(lhs) else None
def _parse_obj_props(expr: list[Tok]) -> _ObjMap | None:
    t = _unwrap(expr)
    if not _wrap_eq(t, "{", "}"): return None
    inner, out = t[1:-1], {}
    if not inner: return out
    parts = _split_top(inner, frozenset({","}))
    for idx, (a, b) in enumerate(parts):
        if not (seg := inner[a:b]) and idx == len(parts) - 1: continue
        if not seg or seg[0].val == "...": return None
        key = seg[0].val if seg[0].kind == "id" else (unquote_str(seg[0]) if seg[0].kind == "str" else None)
        if key is None or key == "__proto__" or key in out: return None
        if (val_toks := seg if (len(seg) == 1 and seg[0].kind == "id") else (seg[2:] if len(seg) > 2 and seg[1].val == ":" else None)) is None: return None
        if _wrap_eq(uw := _unwrap(val_toks), "{", "}"):
            if (nested := _parse_obj_props(uw)) is None: return None
            out[key] = nested
        else: out[key] = _tok_sig(val_toks)
    return out
_obj_subset = lambda old_m, new_m: all(k in new_m and (_obj_subset(ov, new_m[k]) if isinstance(ov, dict) and isinstance(new_m[k], dict) else (not isinstance(ov, dict) and ov == new_m[k])) for k, ov in old_m.items())
_deliv_ok = lambda odeliv, ndeliv: ndeliv != "bare" and (odeliv == ndeliv or (odeliv == "bare" and ndeliv == "async"))
def _has_arrow_after_colon(toks: list[Tok], k: int, be: int, m: dict[int, int], is_ts: bool) -> bool:
    while k < be and toks[k].val not in ("=>", ";", ",", "=", "}"): k = _step(toks, k, m, is_ts)
    return k < be and toks[k].val == "=>"
def _nested_cb_end(toks: list[Tok], i: int, be: int, m: dict[int, int], is_ts: bool) -> int | None:
    t = toks[i]
    if t.kind == "id" and t.val == "class" and _is_bare(toks, i):
        k = i + 1
        while k < be and toks[k].val not in ("{", ";"): k = _step(toks, k, m, is_ts)
        return m[k] if k < be and toks[k].val == "{" and k in m else None
    p_arrow = lambda p: (toks[p].val == "(" and p in m and m[p] + 1 < be and (toks[m[p] + 1].val == "=>" or (is_ts and toks[m[p] + 1].val == ":" and _has_arrow_after_colon(toks, m[p] + 1, be, m, is_ts)))) or (is_ts and toks[p].val == "<" and (g := skip_generic(toks, p)) > p and g < be and toks[g].val == "(" and g in m and m[g] + 1 < be and (toks[m[g] + 1].val == "=>" or (is_ts and toks[m[g] + 1].val == ":" and _has_arrow_after_colon(toks, m[g] + 1, be, m, is_ts))))
    if t.kind == "id" and t.val == "async" and _is_bare(toks, i) and i + 1 < be:
        if not (toks[i + 1].val == "function" or (toks[i + 1].kind == "id" and i + 2 < be and toks[i + 2].val == "=>") or p_arrow(i + 1)): return None
    elif not ((t.kind == "id" and _is_bare(toks, i) and (t.val == "function" or (i + 1 < be and toks[i + 1].val == "=>"))) or p_arrow(i)): return None
    cb = _extract_cb(toks, i, be, m, is_ts, True)
    return cb[1] if cb is not None and cb[1] > i else None
def _strip_ts_gen(toks: list[Tok], s: int, pos: int, is_ts: bool) -> int:
    if not is_ts or pos <= s or toks[pos - 1].kind != "op" or toks[pos - 1].val not in (">", ">>", ">>>"): return pos
    gd, p = len(toks[pos - 1].val), pos - 2
    while p >= s and gd > 0:
        if toks[p].kind == "op": gd += len(toks[p].val) if toks[p].val in (">", ">>", ">>>") else (-1 if toks[p].val == "<" else 0)
        p -= 1
    return cand if gd == 0 and skip_generic(toks, (cand := p + 1)) == pos else pos
def _await_end(toks: list[Tok], r: int, fe: int, m: dict[int, int], is_ts: bool) -> int:
    while r < fe and toks[r].kind == "id" and toks[r].val in ("await", "new"): r += 1
    if r >= fe or not (toks[r].kind in ("id", "num", "str", "tpl") or (toks[r].val in ("(", "[", "{") and r in m)): return r
    r = _step(toks, r, m, is_ts)
    while r < fe:
        if toks[r].val in (".", "?.") and r + 1 < fe and (toks[r + 1].kind == "id" or (toks[r].val == "?." and toks[r + 1].val in ("(", "[") and r + 1 in m)): r = m[r + 1] + 1 if toks[r + 1].val in ("(", "[") else r + 2
        elif toks[r].val in ("(", "[") and r in m: r = m[r] + 1
        elif is_ts and toks[r].val == "<" and (g := skip_generic(toks, r)) > r and g < fe and toks[g].val == "(": r = g
        elif is_ts and toks[r].val == "!": r += 1
        else: break
    return r
def _return_end(toks: list[Tok], start: int, fe: int, m: dict[int, int], is_ts: bool) -> int:
    if start >= fe or toks[start].val in (";", "}") or toks[start].line > toks[start - 1].line: return start
    r = start
    while r < fe and toks[r].val not in (";", "}") and not (r > start and toks[r].line > toks[r - 1].line and toks[r - 1].val not in _RET_PREV_CONT and toks[r].val not in _RET_NEXT_CONT): r = _step(toks, r, m, is_ts)
    return r
def _delivered_expects(toks: list[Tok], bs: int, be: int, m: dict[int, int], is_ts: bool, dead: list[tuple[int, int]]) -> set[int]:
    """Return token indices of `expect(...)` calls delivered to the test runner via await/return or promise composition."""
    rm, deliv = {v: k for k, v in m.items() if toks[k].val == "("}, set()
    _sget = lambda scs, nm: next((sc[nm] for sc in reversed(scs) if nm in sc), None)
    def _unwrap_rng(s: int, e: int) -> tuple[int, int]:
        while s < e and toks[e - 1].val == ";": e -= 1
        while s < e and toks[s].val == "(" and m.get(s) == e - 1: s, e = s + 1, e - 1
        return s, e
    _blk_ok = lambda p, fe: p < fe and toks[p].val == "{" and p in m and m[p] < fe
    def _try_parts(p: int, fe: int):
        if not _blk_ok(p + 1, fe): return None
        q, c_op, f_op = m[p + 1] + 1, -1, -1
        if q < fe and toks[q].kind == "id" and toks[q].val == "catch":
            ch = m[q + 1] + 1 if q + 1 < fe and toks[q + 1].val == "(" and q + 1 in m and m[q + 1] < fe else q + 1
            if not _blk_ok(ch, fe): return None
            c_op, q = ch, m[ch] + 1
        if q < fe and toks[q].kind == "id" and toks[q].val == "finally":
            if not _blk_ok(q + 1, fe): return None
            f_op, q = q + 1, m[q + 1] + 1
        return p + 1, c_op, f_op, q
    def _fin_swallows(fs: int, fe: int, esc: tuple[str, ...] = _FIN_ESC) -> bool:
        k = fs
        while k < fe:
            if (ncb := _nested_cb_end(toks, k, fe, m, is_ts)) is not None: k = ncb + (ncb < fe and toks[ncb].val == "}"); continue
            if toks[k].kind == "id" and toks[k].val in esc and _is_bare(toks, k) and not (k + 1 < fe and toks[k + 1].val == ":"): return True
            k += 1
        return False
    def _skip_stmt(p: int, fe: int) -> int:
        while p < fe and toks[p].val == ";": p += 1
        if p >= fe: return p
        if (ncb := _nested_cb_end(toks, p, fe, m, is_ts)) is not None: return ncb + (ncb < fe and toks[ncb].val == "}")
        if toks[p].val == "{": return m[p] + 1 if p in m and m[p] < fe and not _fin_swallows(p + 1, m[p], _CATCH_ESC) else -1
        if toks[p].kind == "id" and _is_bare(toks, p):
            if (kw := toks[p].val) == "if" and p + 1 < fe and toks[p + 1].val == "(" and p + 1 in m and m[p + 1] < fe and not _fin_swallows(p + 2, m[p + 1], _CATCH_ESC): return -1 if (q := _skip_stmt(m[p + 1] + 1, fe)) < 0 else (_skip_stmt(q + 1, fe) if q < fe and toks[q].kind == "id" and toks[q].val == "else" and _is_bare(toks, q) else q)
            if kw == "try": return tp[3] if (tp := _try_parts(p, fe)) is not None and not any(o >= 0 and _fin_swallows(o + 1, m[o], _CATCH_ESC) for o in tp[:3]) else -1
            if kw in _CTRL_STOP or (p + 1 < fe and toks[p + 1].val == ":"): return -1
        r = p
        while r < fe and toks[r].val not in (";", "}") and not (r > p and toks[r].line > toks[r - 1].line and toks[r - 1].val not in _RET_PREV_CONT and toks[r].val not in _RET_NEXT_CONT): r = _step(toks, r, m, is_ts)
        return -1 if r == p or _fin_swallows(p, r, _CATCH_ESC) else r + (r < fe and toks[r].val == ";")
    def _blk_rethrows(fs: int, fe: int) -> bool:
        while fs < fe:
            while fs < fe and toks[fs].val == ";": fs += 1
            if fs >= fe: return False
            if toks[fs].kind == "id" and toks[fs].val == "throw" and _is_bare(toks, fs): return fs + 1 < fe and toks[fs + 1].val not in (";", "}") and toks[fs + 1].line == toks[fs].line
            if (nxt := _skip_stmt(fs, fe)) <= fs: return False
            fs = nxt
        return False
    def _rethrows(ca: int, cb_e: int) -> bool:
        ca, cb_e = _unwrap_rng(ca, cb_e)
        if ca >= cb_e or (lv := _lit_val(toks[ca:cb_e])) == ("null", None): return ca < cb_e and lv == ("null", None)
        p = ca + (toks[ca].kind == "id" and toks[ca].val == "async")
        return not (p + 1 < cb_e and toks[p].kind == "id" and toks[p].val == "function" and toks[p + 1].val == "*") and bool((cb := _extract_cb(toks, ca, cb_e, m, is_ts)) and not (cb[0] > 0 and toks[cb[0] - 1].val == "=>") and _blk_rethrows(cb[0], cb[1]))
    def _is_direct_expect(s: int, hd_e: int) -> bool:
        if toks[s].kind != "id" or toks[s].val != "expect": return False
        j = skip_generic(toks, j0) if is_ts and (j0 := s + (3 if s + 2 < hd_e and toks[s + 1].val == "." and toks[s + 2].val in ("soft", "poll") else 1)) < hd_e and toks[j0].val == "<" else s + (3 if s + 2 < hd_e and toks[s + 1].val == "." and toks[s + 2].val in ("soft", "poll") else 1)
        if j >= hd_e or toks[j].val != "(" or j not in m or m[j] >= hd_e: return False
        k = m[j] + 1
        while k + 2 < hd_e and toks[k].val == "." and toks[k + 1].kind == "id" and toks[k + 1].val in ("not", "resolves", "rejects"): k += 2
        return k + 2 == hd_e and toks[k].val == "." and toks[k + 1].kind == "id"
    def _scan_cb(ca: int, cb_e: int, cs: list, fs: list, seen: frozenset) -> None:
        ca, cb_e = _unwrap_rng(ca, cb_e)
        if cb := _extract_cb(toks, ca, cb_e, m, is_ts): _scan_fn(cb[0], cb[1], True, cs, fs, seen)
        elif cb_e - ca == 1 and toks[ca].kind == "id" and ("f", (fnm := toks[ca].val)) not in seen and (rng := _sget(fs, fnm)): _scan_fn(*rng, True, cs, fs, seen | {("f", fnm)})
    def _scan_plist(as_: int, ae: int, cs: list, fs: list, seen: frozenset, await_ok: bool = True) -> None:
        as_, ae = _unwrap_rng(as_, ae)
        if ae - as_ == 1 and toks[as_].kind == "id" and ("v", (nm := toks[as_].val)) not in seen and (rng := _sget(cs, nm)): _scan_plist(rng[0], rng[1], cs, fs, seen | {("v", nm)}, await_ok and rng[2]); return
        if as_ < ae and toks[as_].val == "[" and m.get(as_) == ae - 1:
            [_scan_plist(ea + 1, eb, cs, fs, seen, await_ok) if toks[ea].val == "..." else _scan_expr(ea, eb, cs, fs, seen, await_ok) for ea, eb in _arg_bounds(toks, as_, ae - 1, m, is_ts) if ea < eb]
        elif ae > as_ and toks[ae - 1].val == ")" and (oi := rm.get(ae - 1)) is not None and (hd := toks[as_ : (hd_e := _strip_ts_gen(toks, as_, oi, is_ts))]):
            args = _arg_bounds(toks, oi, ae - 1, m, is_ts)
            if len(hd) >= 3 and hd[-2].val in (".", "?.") and hd[-1].kind == "id" and hd[-1].val in ("map", "flatMap", "concat"):
                (_scan_plist(as_, hd_e - 2, cs, fs, seen, await_ok), [_scan_plist(ca, cb_e, cs, fs, seen, await_ok) for ca, cb_e in args]) if hd[-1].val == "concat" else (_scan_cb(*args[0], cs, fs, seen) if args else None)
            elif [x.val for x in hd] == ["Array", ".", "from"] and len(args) >= 2: _scan_cb(*args[1], cs, fs, seen)
    def _scan_expr(s: int, e: int, cs: list, fs: list, seen: frozenset, await_ok: bool = True) -> None:
        s, e = _unwrap_rng(s, e)
        if s >= e: return
        k, hits = s, {x: [] for x in (",", "=>", "?", ":", "||", "??", "&&", "as")}
        while k < e:
            v = toks[k].val
            if v in (",", "=>", "?", ":", "||", "??", "&&"): hits[v].append(k)
            elif is_ts and toks[k].kind == "id" and v in ("as", "satisfies"): hits["as"].append(k)
            k = _step(toks, k, m, is_ts)
        if hits[","]: _scan_expr(hits[","][-1] + 1, e, cs, fs, seen, await_ok); return
        if hits["=>"]: return
        if hits["?"] and hits[":"]:
            ops, d = sorted([(q, 1) for q in hits["?"]] + [(c, -1) for c in hits[":"]]), 0
            if (col0 := next((pos for pos, dv in ops if pos >= hits["?"][0] and (d := d + dv) == 0), -1)) > hits["?"][0]:
                _scan_expr(hits["?"][0] + 1, col0, cs, fs, seen, await_ok); _scan_expr(col0 + 1, e, cs, fs, seen, await_ok); return
        if ors := sorted(hits["||"] + hits["??"]): _scan_expr(s, ors[0], cs, fs, seen, await_ok); return
        if hits["&&"]: return
        if hits["as"]: _scan_expr(s, hits["as"][0], cs, fs, seen, await_ok); return
        if toks[s].kind == "id" and toks[s].val == "await": (_scan_expr(s + 1, e, cs, fs, seen, True) if await_ok else None); return
        if toks[s].val in _UNARY_KILL: return
        if is_ts and toks[e - 1].val == "!": _scan_expr(s, e - 1, cs, fs, seen, await_ok); return
        if e - s == 1 and toks[s].kind == "id" and ("v", (nm := toks[s].val)) not in seen and (rng := _sget(cs, nm)): _scan_expr(rng[0], rng[1], cs, fs, seen | {("v", nm)}, await_ok and rng[2]); return
        if toks[e - 1].val == ")" and (oi := rm.get(e - 1)) is not None and oi > s and _await_end(toks, s, e, m, is_ts) == e:
            hd = toks[s : (hd_e := _strip_ts_gen(toks, s, oi, is_ts))]
            if len(hd) == 3 and hd[0].kind == "id" and hd[0].val == "Promise" and hd[1].val == "." and hd[2].kind == "id" and (args := _arg_bounds(toks, oi, e - 1, m, is_ts)):
                _scan_expr(*args[0], cs, fs, seen, await_ok) if hd[2].val == "resolve" else (_scan_plist(*args[0], cs, fs, seen, await_ok) if hd[2].val in _PROMISE_COMB else None)
            elif len(hd) >= 3 and hd[-2].val == "." and hd[-1].kind == "id" and hd[-1].val in _PROMISE_CHAIN:
                args, meth = _arg_bounds(toks, oi, e - 1, m, is_ts), hd[-1].val
                has_sp = any(a < b and toks[a].val == "..." for a, b in args)
                if meth == "finally": _scan_expr(s, hd_e - 2, cs, fs, seen, await_ok)
                elif meth == "catch": (_scan_expr(s, hd_e - 2, cs, fs, seen, await_ok) if not has_sp and (not args or _rethrows(*args[0])) else None)
                elif not has_sp and (len(args) < 2 or _rethrows(*args[1])): _scan_expr(s, hd_e - 2, cs, fs, seen, await_ok); (_scan_cb(*args[0], cs, fs, seen) if args else None)
            elif _is_direct_expect(s, hd_e): deliv.add(s)
            elif len(hd) == 1 and hd[0].kind == "id" and ("f", (fnm := hd[0].val)) not in seen and (rng := _sget(fs, fnm)): _scan_fn(*rng, True, cs, fs, seen | {("f", fnm)})
            elif cb := _extract_cb(toks, s, hd_e, m, is_ts): _scan_fn(cb[0], cb[1], True, cs, fs, seen)
    def _scan_fn(fs: int, fe: int, ret_deliv: bool, outer_cs: list, outer_fs: list, seen: frozenset) -> None:
        if fs > 0 and toks[fs - 1].val == "=>": return _scan_expr(fs, fe, outer_cs, outer_fs, seen) if ret_deliv else None
        cs, fn_s, dlv, ov, k = [*outer_cs, {}], [*outer_fs, {}], [(ret_deliv, ret_deliv)], {}, fs
        while k < fe:
            if hit := next((de for ds, de in dead if ds <= k < de), None): k = hit; continue
            t = toks[k]
            if t.kind == "id" and t.val == "try" and _is_bare(toks, k) and (tp := _try_parts(k, fe)) is not None:
                t_op, c_op, f_op, _ = tp; r_ok, a_ok = dlv[-1]; c_sw, f_sw = c_op >= 0 and not _blk_rethrows(c_op + 1, m[c_op]), f_op >= 0 and _fin_swallows(f_op + 1, m[f_op])
                ov[t_op] = (r_ok and not f_sw, a_ok and not c_sw and not f_sw); ov.update({c_op: (r_ok and not f_sw, a_ok and not f_sw)} if c_op >= 0 else {})
            if t.kind == "id" and t.val == "const" and _is_bare(toks, k) and k + 1 < fe and toks[k + 1].kind == "id":
                nm, q = toks[k + 1].val, _skip_type(toks, k + 2, fe, m, is_ts, ("=", ";", ","))
                if q + 1 < fe and toks[q].val == "=":
                    if (cb := _extract_cb(toks, q + 1, fe, m, is_ts, True)) is not None: fn_s[-1][nm] = (cb[0], cb[1]); k = cb[2]; continue
                    if (re_ := _stmt_rhs_end(toks, q + 1, fe, m, is_ts)) > q + 1 and (re_ >= fe or toks[re_].val != ","): cs[-1][nm] = (q + 1, re_, dlv[-1][1])
            if t.kind == "id" and t.val == "function" and _is_bare(toks, k) and (cb := _extract_cb(toks, k, fe, m, is_ts)):
                if (nm_i := k + 1 + (k + 1 < fe and toks[k + 1].val == "*")) < fe and toks[nm_i].kind == "id": fn_s[-1][toks[nm_i].val] = (cb[0], cb[1])
                k = cb[2]; continue
            if t.kind == "id" and t.val == "await" and _is_bare(toks, k) and not (k > fs and toks[k - 1].kind == "id" and toks[k - 1].val == "for" and _is_bare(toks, k - 1)):
                ae = _await_end(toks, k + 1, fe, m, is_ts); (_scan_expr(k + 1, ae, cs, fn_s, seen, True) if dlv[-1][1] else None); k = ae; continue
            if t.kind == "id" and t.val == "return" and _is_bare(toks, k):
                re_ = _return_end(toks, k + 1, fe, m, is_ts)
                if dlv[-1][0] and re_ > k + 1: _scan_expr(k + 1, re_, cs, fn_s, seen, dlv[-1][1])
                k = max(k + 1, re_); continue
            if (ncb := _nested_cb_end(toks, k, fe, m, is_ts)) is not None: k = ncb + (ncb < fe and toks[ncb].val == "}"); continue
            if t.kind == "punc" and t.val == "{": cs.append({}); fn_s.append({}); dlv.append(ov.pop(k, dlv[-1]))
            elif t.kind == "punc" and t.val == "}" and len(cs) > 1: cs.pop(); fn_s.pop(); dlv.pop()
            k += 1
    _scan_fn(bs, be, True, [], [], frozenset()); return deliv
def _match_obj_superset(ms: _Sig, o_obj: dict[_Sig, list[_ObjMeta]], o_non_obj: Counter[_Sig], n_obj: dict[_Sig, list[_ObjMeta]], avail_add: Counter[_Sig]) -> _Sig | None:
    if ms not in o_obj or o_non_obj[ms] or not (entries := o_obj[ms])[0][3] or len({(m, d, t) for m, d, t, _ in entries}) != 1: return None
    omode, odeliv, otarget, old_m = entries[0]
    for cand, metas in n_obj.items():
        if avail_add[cand] > 0 and (idx := next((k for k, (nm, nd, nt, nm_map) in enumerate(metas) if nm == omode and nt == otarget and _deliv_ok(odeliv, nd) and _obj_subset(old_m, nm_map)), -1)) >= 0: metas.pop(idx); return cand
    return None
def _lit_eq(a: tuple[str, object], b: tuple[str, object]) -> bool:
    if a[0] in ("num", "negzero") and b[0] in ("num", "negzero") and isinstance(a[1], (int, float)) and isinstance(b[1], (int, float)): return _js_num_str(a[1]) == _js_num_str(b[1])
    return a[0] == b[0] and a[1] == b[1]
def _lit_str(lit: tuple[str, object]) -> str:
    if lit[0] == "null": return "null"
    if lit[0] == "undef": return "undefined"
    if lit[0] == "bool": return "true" if lit[1] else "false"
    if lit[0] == "negzero": return "0"
    if lit[0] == "num" and isinstance(lit[1], (int, float)): return _js_num_str(lit[1])
    return str(lit[1])
def _eval_simple_cond(expr: list[Tok], var: str, lit: tuple[str, object]) -> bool | None:
    t = _unwrap(expr)
    if len(t) == 1 and t[0].kind == "id" and t[0].val == var: return _is_truthy(lit)
    if len(t) == 2 and t[0].val == "!" and t[1].kind == "id" and t[1].val == var: return not _is_truthy(lit)
    if len(t) >= 3 and len(op_i := [i for i, x in enumerate(t) if x.kind == "op" and x.val in ("===", "!==")]) == 1:
        lhs, op, rhs = _unwrap(t[: op_i[0]]), t[op_i[0]].val, _unwrap(t[op_i[0] + 1 :])
        if len(lhs) == 1 and lhs[0].kind == "id" and lhs[0].val == var and (lv := _lit_val(rhs)) is not None: return _lit_eq(lit, lv) if op == "===" else not _lit_eq(lit, lv)
        if len(rhs) == 1 and rhs[0].kind == "id" and rhs[0].val == var and (lv := _lit_val(lhs)) is not None: return _lit_eq(lit, lv) if op == "===" else not _lit_eq(lit, lv)
    return None
def _eval_tpl_title(toks: list[Tok], ta: int, tb: int, m: dict[int, int], var: str, lit: tuple[str, object]) -> str | None:
    if ta >= tb or toks[ta].kind != "tpl" or not toks[ta].val.startswith("`"): return None
    parts, k = [], ta
    while k < tb:
        if toks[k].kind != "tpl" or len(toks[k].val) < 2: return None
        parts.append(toks[k].val[1:-1]); k += 1
        if k == tb: return "".join(parts)
        if toks[k].val != "{" or k not in m or m[k] >= tb: return None
        ex = _unwrap(toks[k + 1 : m[k]]); k = m[k] + 1
        if len(ex) == 1 and ex[0].kind == "id" and ex[0].val == var: parts.append(_lit_str(lit)); continue
        qi, ci, d = -1, -1, 0
        for idx, x in enumerate(ex):
            d += (x.val in "([{") - (x.val in ")]}")
            if d == 0 and x.val == "?": qi = idx if qi < 0 else -2
            elif d == 0 and x.val == ":" and qi >= 0: ci = idx if ci < 0 else -2
        if qi <= 0 or ci <= qi + 1 or (cv := _eval_simple_cond(ex[:qi], var, lit)) is None: return None
        br = _unwrap(ex[qi + 1 : ci] if cv else ex[ci + 1 :])
        if len(br) != 1 or (sv := unquote_str(br[0])) is None: return None
        parts.append(sv)
    return None
def _parse_for_of(toks: list[Tok], i: int, e: int, m: dict[int, int], is_ts: bool):
    if toks[i].kind != "id" or toks[i].val != "for" or not _is_bare(toks, i) or i + 1 >= e or toks[i + 1].val != "(" or i + 1 not in m or m[i + 1] >= e: return None
    p, pe = i + 1, m[i + 1]
    if p + 3 >= pe or toks[p + 1].kind != "id" or toks[p + 1].val != "const" or toks[p + 2].kind != "id": return None
    var, q = toks[p + 2].val, _skip_type(toks, p + 3, pe, m, is_ts, ("of",))
    if q + 1 >= pe or toks[q].kind != "id" or toks[q].val != "of": return None
    rhs = _unwrap(toks[q + 1 : pe])
    if is_ts and len(rhs) >= 3 and rhs[-2].kind == "id" and rhs[-2].val == "as" and rhs[-1].kind == "id" and rhs[-1].val == "const": rhs = _unwrap(rhs[:-2])
    if not _wrap_eq(rhs, "[", "]") or not (inner := rhs[1:-1]): return None
    elems, parts = [], _split_top(inner, frozenset({","}))
    for idx, (a, b) in enumerate(parts):
        if a == b and idx == len(parts) - 1: continue
        if a >= b or inner[a].val == "..." or (lv := _lit_val(el := _unwrap(inner[a:b]))) is None: return None
        elems.append((lv, el))
    if not elems or (b0 := pe + 1) >= e: return None
    if toks[b0].val == "{" and b0 in m and m[b0] < e: bs, be, nxt = b0 + 1, m[b0], m[b0] + 1
    elif (tp := _parse_tcall(toks, b0, m, is_ts)) is not None and tp[3] <= e: bs, be, nxt = b0, tp[3], tp[3]
    else: return None
    k = bs
    while k < be:
        if (tp := _parse_tcall(toks, k, m, is_ts)) is not None: k = tp[3]; continue
        if (toks[k].kind == "id" and _is_bare(toks, k) and toks[k].val in _FOR_LOOP_CTRL) or toks[k].val in ("&&", "||", "??", "?", "{"): return None
        if toks[k].kind == "id" and toks[k].val == var and _is_bare(toks, k): return None
        k += 1
    return (var, tuple(elems)), bs, be, nxt
def _tcall_title_params(toks: list[Tok], i: int, m: dict[int, int], is_ts: bool) -> tuple[int, int, str | None, set[str]] | None:
    j = i + 1
    while j + 1 < len(toks) and toks[j].val == "." and toks[j + 1].kind == "id":
        mod = toks[j + 1].val; j += 2
        if mod in _CALL_MODS and j < len(toks): j = (m[j] + 1) if toks[j].val == "(" and j in m else (_skip_tpl(toks, j, m) if toks[j].kind in ("tpl", "str") and toks[j].val.startswith("`") else j)
    j = skip_generic(toks, j) if is_ts and j < len(toks) and toks[j].val == "<" else j
    if j >= len(toks) or toks[j].val != "(" or j not in m or not (args := _arg_bounds(toks, j, m[j], m, is_ts)) or len(args) < 2: return None
    hit = next(((args[idx], c) for idx in (1, 2) if idx < len(args) and (c := _extract_cb(toks, *args[idx], m, is_ts))), None)
    if hit is None: return None
    (ca, _), cb = hit; ta, tb = args[0]
    p_ids = {t.val for t in toks[ca : cb[0]] if t.kind == "id"} | set(cb[3])
    return (ta, tb, unquote_str(toks[ta]) if tb - ta == 1 else None, p_ids)
def _for_var_body_ok(toks: list[Tok], bs: int, be: int, m: dict[int, int], is_ts: bool, var: str, lit: tuple[str, object], cb_params: set[str]) -> bool:
    if var in cb_params or var in _collect_mutated_ids(toks, bs, be, m, is_ts): return False
    k = bs
    while k < be:
        t = toks[k]
        if t.kind == "id" and t.val == "if" and _is_bare(toks, k) and k + 1 < be and toks[k + 1].val == "(" and k + 1 in m and m[k + 1] < be:
            cond = toks[k + 2 : m[k + 1]]
            if any(x.kind == "id" and x.val == var and _is_bare(cond, idx) for idx, x in enumerate(cond)):
                if _eval_simple_cond(cond, var, lit) is not False or (st := m[k + 1] + 1) >= be: return False
                if toks[st].val == "{" and st in m and m[st] < be: s0, s1, end = st + 1, m[st], m[st] + 1
                else:
                    if (toks[st].kind == "id" and toks[st].val in _CTRL_STOP) or (toks[st].val == "await" and st + 1 < be and toks[st + 1].line > toks[st].line): return False
                    r = st
                    while r < be and toks[r].val not in (";", "}") and not (r > st and toks[r].line > toks[r - 1].line and toks[r - 1].val not in _RET_PREV_CONT and toks[r].val not in _RET_NEXT_CONT): r = _step(toks, r, m, is_ts)
                    s0, s1, end = st, r, r + (r < be and toks[r].val == ";")
                if (end < be and toks[end].kind == "id" and toks[end].val == "else") or any(x.kind == "id" and x.val in _FOR_GUARD_BAN for x in toks[s0:s1]): return False
                k = end; continue
        if t.kind == "id" and t.val == var and _is_bare(toks, k):
            prev = toks[k - 1] if k > bs else None
            if k + 1 < be and toks[k + 1].val == ":" and (prev is None or prev.val in ("{", ",")): k += 1; continue
            lo, hi = k - 1, k + 1
            while lo >= bs and toks[lo].val not in (";", "{", "}"): lo -= 1
            while hi < be and toks[hi].val not in (";", "{", "}"): hi += 1
            if any(x.val in _FOR_VAL_BAN for x in toks[lo + 1 : hi]): return False
        k += 1
    return True
_EACH_MUT_OBJ_METHODS, _EACH_REFLECT_METHODS, _EACH_GLOBAL_OBJS = frozenset({"defineProperty", "defineProperties", "assign", "setPrototypeOf"}), frozenset({"defineProperty", "deleteProperty", "set", "setPrototypeOf"}), frozenset({"globalThis", "global", "window", "self"})
def _sig_tok_pair(t: Tok) -> tuple[str, str]:
    if t.kind == "str" and (s := unquote_str(t)) is not None: return ("str", s)
    return (t.kind, t.val)
def _redecl_at_hdr(toks: list[Tok], m: dict[int, int], rm: dict[int, int], is_ts: bool, hdr_idx: int, root: str) -> bool:
    n, i = len(toks), 0
    while i < n:
        t = toks[i]
        if t.val == "{" and i in m and (fps := _fn_body_params(toks, i, 0, n, m, rm, is_ts)) is not None:
            if i < hdr_idx < m[i]:
                if root in fps: return True
            else:
                i = m[i] + 1; continue
        bare = t.kind == "id" and _is_bare(toks, i)
        if bare and t.val in ("const", "let", "var") and i + 1 < n and toks[i + 1].val != ":":
            j = i + 1
            while j < n:
                is_pat = toks[j].val in ("{", "[") and j in m and m[j] < n
                if not is_pat and toks[j].kind != "id": break
                pe = m[j] + 1 if is_pat else j + 1
                if any(nm == root for nm, _ in _pattern_ids(toks, j, pe, m, is_ts)): return True
                q = _skip_type(toks, pe, n, m, is_ts, ("=", ";", ",", "}"))
                re_ = _stmt_rhs_end(toks, q + 1, n, m, is_ts) if q + 1 < n and toks[q].val == "=" else q
                if re_ < n and toks[re_].val == ",": j = re_ + 1; continue
                break
        elif bare and t.val in ("function", "class"):
            ni = i + 1 + (i + 1 < n and toks[i + 1].val == "*")
            if ni < n and toks[ni].kind == "id" and toks[ni].val == root: return True
        i += 1
    return False
def _each_gchain(toks: list[Tok], i: int, end: int, root: str, only_g: bool = False) -> tuple[int, bool] | None:
    def _sp(k: int, names: tuple[str, ...] | frozenset[str]) -> int:
        if k + 1 < end and toks[k].val in (".", "?.") and toks[k + 1].kind == "id" and toks[k + 1].val in names: return k + 2
        b = k + (k + 1 < end and toks[k].val == "?." and toks[k + 1].val == "[")
        return b + 3 if b + 2 < end and toks[b].val == "[" and _plain_str_lit(toks[b + 1]) in names and toks[b + 2].val == "]" else -1
    k = i + 1
    while (nk := _sp(k, _EACH_GLOBAL_OBJS)) >= 0: k = nk
    if only_g: return (k, False)
    return None if (k := _sp(k, (root,))) < 0 else ((k2, True) if (k2 := _sp(k, ("each",))) >= 0 else (k, False))
def _each_obj_arg_unsafe(u: list[Tok], root: str) -> bool:
    if not _wrap_eq(u, "{", "}"): return True
    for a, b in (_split_top(u[1:-1], frozenset({","})) if u[1:-1] else ()):
        if not (seg := u[1:-1][a:b]): continue
        j = int(len(seg) >= 3 and seg[0].kind == "id" and seg[0].val in ("get", "set", "async") and (seg[1].kind in ("id", "str") or seg[1].val in ("[", "*"))); j += (j < len(seg) and seg[j].val == "*")
        if seg[0].val == "..." or j >= len(seg) or (seg[j].val == "[" and (not (j + 2 < len(seg) and seg[j + 2].val == "]" and (pk := _plain_str_lit(seg[j + 1])) is not None) or pk == root)) or (seg[j].val != "[" and ((seg[j].kind == "id" and seg[j].val == root) or _plain_str_lit(seg[j]) == root)): return True
    return False
def _each_obj_mut_unsafe(toks: list[Tok], mi: int, lp: int, m: dict[int, int], is_ts: bool, root: str) -> bool:
    if not (bds := _arg_bounds(toks, lp, m[lp], m, is_ts)): return False
    u0, meth = _unwrap(toks[bds[0][0] : bds[0][1]]), toks[mi].val
    if (len(u0) == 1 and u0[0].kind == "id" and u0[0].val == root) or (len(u0) > 1 and u0[0].kind == "id" and u0[0].val in _EACH_GLOBAL_OBJS and (ge := _each_gchain(u0, 0, len(u0), root)) is not None and ge[0] == len(u0)): return True
    if not u0 or u0[0].kind != "id" or u0[0].val not in _EACH_GLOBAL_OBJS or _each_gchain(u0, 0, len(u0), root, True)[0] != len(u0): return False
    if meth == "setPrototypeOf": return True
    if meth in ("assign", "defineProperties"): return any(_each_obj_arg_unsafe(_unwrap(toks[ba:bb]), root) for ba, bb in bds[1:])
    return len(bds) >= 2 and len(u1 := _unwrap(toks[bds[1][0] : bds[1][1]])) == 1 and _plain_str_lit(u1[0]) == root
def _each_root_unsafe(toks: list[Tok], m: dict[int, int], rm: dict[int, int], is_ts: bool, root: str) -> bool:
    def _scan(s: int, e: int, sh: bool) -> bool:
        i = s
        while i < e:
            t = toks[i]; bare = t.kind == "id" and _is_bare(toks, i)
            if t.val in ("{", "[") and i in m and m[i] < e and m[i] + 1 < e and toks[m[i] + 1].val in _INC_ASSIGN_OPS and not (i > s and toks[i - 1].kind == "id" and toks[i - 1].val in ("const", "let", "var") and _is_bare(toks, i - 1)):
                if (not sh and any(nm == root for nm, _ in _pattern_ids(toks, i, m[i] + 1, m, is_ts))) or any(toks[k].kind == "id" and toks[k].val in _EACH_GLOBAL_OBJS and _is_bare(toks, k) and _each_gchain(toks, k, m[i], root) is not None for k in range(i + 1, m[i])): return True
            if _is_arrow_start(toks, i, s, e, m, is_ts) and (cb := _extract_cb(toks, i, e, m, is_ts, True)) is not None:
                ce = _concise_end(toks, cb[0], cb[1], m, is_ts) if cb[0] > 0 and toks[cb[0] - 1].val == "=>" else cb[1]
                if _scan(cb[0], ce, sh or root in cb[3]): return True
                i = ce if ce != cb[1] else cb[2]; continue
            if t.val == "{" and i in m and m[i] < e:
                fps = _fn_body_params(toks, i, s, e, m, rm, is_ts)
                if _scan(i + 1, m[i], sh or (fps is not None and root in fps)): return True
                i = m[i] + 1; continue
            if bare and t.val in ("const", "let", "var") and i + 1 < e and toks[i + 1].val != ":":
                ds, i = _walk_decls(toks, i, e, m, is_ts)
                for a, b, vs, ve in ds:
                    if vs >= 0 and _scan(vs, ve, sh): return True
                    if s > 0 and any(nm == root for nm, _ in _pattern_ids(toks, a, b + 1, m, is_ts)): sh = True
                continue
            if bare and t.val == "for" and (fp := i + 1 + (i + 1 < e and toks[i + 1].kind == "id" and toks[i + 1].val == "await")) < e and toks[fp].val == "(" and fp in m and m[fp] < e and fp + 1 < m[fp] and toks[fp + 1].kind == "id" and toks[fp + 1].val in ("const", "let", "var") and _is_bare(toks, fp + 1):
                ds, ni = _walk_decls(toks, fp + 1, m[fp], m, is_ts); f_sh = sh or (s > 0 and any(nm == root for a, b, _, _ in ds for nm, _ in _pattern_ids(toks, a, b + 1, m, is_ts))); b0 = m[fp] + 1; ne = (m[b0] + 1) if b0 < e and toks[b0].val == "{" and b0 in m and m[b0] < e else _skip_stmt_body(toks, b0, e, m, is_ts)
                if any(vs >= 0 and _scan(vs, ve, sh) for _, _, vs, ve in ds) or (ni < m[fp] and _scan(ni, m[fp], f_sh)) or (b0 < e and _scan(b0 + (toks[b0].val == "{"), ne - (toks[b0].val == "{"), f_sh)): return True
                i = max(i + 1, ne); continue
            if bare and t.val == "catch" and i + 1 < e and toks[i + 1].val == "(" and i + 1 in m and (b0 := m[i + 1] + 1) < e and toks[b0].val == "{" and b0 in m and m[b0] < e:
                pe = _skip_type(toks, i + 3, m[i + 1], m, is_ts, (")",)) if i + 2 < m[i + 1] and toks[i + 2].kind == "id" else m[i + 1]
                if _scan(b0 + 1, m[b0], sh or (s > 0 and any(nm == root for nm, _ in _pattern_ids(toks, i + 2, pe, m, is_ts)))): return True
                i = m[b0] + 1; continue
            if bare and t.val == "function":
                if s > 0 and (ni := i + 1 + (i + 1 < e and toks[i + 1].val == "*")) < e and toks[ni].kind == "id" and toks[ni].val == root: sh = True
                if (cb := _extract_cb(toks, i, e, m, is_ts)) is not None:
                    if _scan(cb[0], cb[1], sh or root in cb[3]): return True
                    i = cb[2]; continue
            if bare and t.val in ("Object", "Reflect") and i + 4 < e and toks[i + 1].val in (".", "?.") and toks[i + 2].kind == "id" and toks[i + 2].val in (_EACH_MUT_OBJ_METHODS if t.val == "Object" else _EACH_REFLECT_METHODS) and toks[i + 3].val == "(" and i + 3 in m and _each_obj_mut_unsafe(toks, i + 2, i + 3, m, is_ts, root): return True
            if bare and t.val in _EACH_GLOBAL_OBJS and (ge := _each_gchain(toks, i, e, root)) is not None:
                prev, (k, has_each) = (toks[i - 1].val if i > s else ""), ge
                if (prev in ("delete", "++", "--") and (has_each or k >= e or toks[k].val not in (".", "?.", "["))) or (k < e and toks[k].val in _INC_ASSIGN_OPS): return True
            if not sh and bare and t.val == root:
                prev, nxt = (toks[i - 1].val if i > s else ""), (toks[i + 1].val if i + 1 < e else "")
                k2 = (i + 3) if i + 2 < e and nxt in (".", "?.") and toks[i + 2].kind == "id" and toks[i + 2].val == "each" else ((i + 4 + (nxt == "?.")) if i + 3 + (nxt == "?.") < e and toks[i + 1 + (nxt == "?.")].val == "[" and _plain_str_lit(toks[i + 2 + (nxt == "?.")]) == "each" and toks[i + 3 + (nxt == "?.")].val == "]" else -1)
                if prev in ("delete", "++", "--") or nxt in _INC_ASSIGN_OPS or (k2 >= 0 and (prev == "delete" or (k2 < e and toks[k2].val in _INC_ASSIGN_OPS))): return True
            i += 1
        return False
    return _scan(0, len(toks), False)
def _has_inner_shadow(toks: list[Tok], bs: int, be: int, m: dict[int, int], rm: dict[int, int], is_ts: bool, var: str) -> bool:
    k = bs
    while k < be:
        t = toks[k]; bare = t.kind == "id" and _is_bare(toks, k)
        if bare and t.val in ("const", "let", "var") and k + 1 < be and toks[k + 1].val != ":":
            j = k + 1
            while j < be:
                is_pat = toks[j].val in ("{", "[") and j in m and m[j] < be
                if not is_pat and toks[j].kind != "id": break
                pe = m[j] + 1 if is_pat else j + 1
                if any(nm == var for nm, _ in _pattern_ids(toks, j, pe, m, is_ts)): return True
                q = _skip_type(toks, pe, be, m, is_ts, ("=", ";", ",", "}"))
                re_ = _stmt_rhs_end(toks, q + 1, be, m, is_ts) if q + 1 < be and toks[q].val == "=" else q
                if re_ < be and toks[re_].val == ",": j = re_ + 1; continue
                break
        elif bare and t.val in ("function", "class"):
            ni = k + 1 + (k + 1 < be and toks[k + 1].val == "*")
            if ni < be and toks[ni].kind == "id" and toks[ni].val == var: return True
        elif bare and t.val == "catch" and k + 1 < be and toks[k + 1].val == "(" and k + 1 in m and m[k + 1] < be:
            ce = m[k + 1]; pe = _skip_type(toks, k + 2, ce, m, is_ts, (")",)) if k + 2 < ce and toks[k + 2].kind == "id" else ce
            if any(nm == var for nm, _ in _pattern_ids(toks, k + 2, pe, m, is_ts)): return True
        if t.val == "{" and (fps := _fn_body_params(toks, k, bs, be, m, rm, is_ts)) is not None and var in fps: return True
        if _is_arrow_start(toks, k, bs, be, m, is_ts) and (cb := _extract_cb(toks, k, be, m, is_ts, True)) is not None and var in _cb_shadow_params(toks, k, be, cb, m, is_ts): return True
        k += 1
    return False
def _parse_each_spec(toks: list[Tok], hdr_idx: int, m: dict[int, int], is_ts: bool) -> tuple[str, tuple[tuple[tuple[str, object], list[Tok]], ...]] | None:
    t = toks[hdr_idx]
    if t.kind != "id" or t.val not in ("it", "test") or not _is_bare(toks, hdr_idx): return None
    j, each_span, each_cnt = hdr_idx + 1, None, 0
    while j + 1 < len(toks) and toks[j].val == "." and toks[j + 1].kind == "id":
        mod = toks[j + 1].val
        if mod == "describe" or mod not in _TEST_MODS: return None
        if mod == "each":
            each_cnt += 1
            if each_cnt > 1 or j + 2 >= len(toks) or toks[j + 2].val != "(" or (j + 2) not in m: return None
            each_span = (j + 2, m[j + 2])
        j += 2
        if mod in _CALL_MODS and j < len(toks):
            j = (m[j] + 1) if toks[j].val == "(" and j in m else (_skip_tpl(toks, j, m) if toks[j].kind in ("tpl", "str") and toks[j].val.startswith("`") else j)
    if each_cnt != 1 or each_span is None: return None
    eargs = _arg_bounds(toks, each_span[0], each_span[1], m, is_ts)
    if len(eargs) != 1: return None
    rhs = _unwrap(toks[eargs[0][0] : eargs[0][1]])
    if is_ts and len(rhs) >= 3 and rhs[-2].kind == "id" and rhs[-2].val == "as" and rhs[-1].kind == "id" and rhs[-1].val == "const": rhs = _unwrap(rhs[:-2])
    if not _wrap_eq(rhs, "[", "]") or not (inner := rhs[1:-1]): return None
    elems: list[tuple[tuple[str, object], list[Tok]]] = []
    parts = _split_top(inner, frozenset({","}))
    for idx, (a, b) in enumerate(parts):
        if a == b and idx == len(parts) - 1: continue
        if a >= b or inner[a].val == "..." or (lv := _lit_val(el := _unwrap(inner[a:b]))) is None: return None
        elems.append((lv, el))
    if not elems: return None
    j = skip_generic(toks, j) if is_ts and j < len(toks) and toks[j].val == "<" else j
    if j >= len(toks) or toks[j].val != "(" or j not in m or not (cargs := _arg_bounds(toks, j, m[j], m, is_ts)) or len(cargs) < 2: return None
    hit = next(((cargs[idx], c) for idx in (1, 2) if idx < len(cargs) and (c := _extract_cb(toks, *cargs[idx], m, is_ts))), None)
    if hit is None: return None
    (ca, cb_end), _cb = hit
    p0 = ca + (ca < cb_end and toks[ca].kind == "id" and toks[ca].val == "async")
    if p0 < cb_end and toks[p0].kind == "id" and toks[p0].val == "function":
        p0 += 1
        if p0 < cb_end and toks[p0].val == "*": return None
        if p0 < cb_end and toks[p0].kind == "id": p0 += 1
    if p0 < cb_end and toks[p0].val == "(" and p0 in m:
        ip = toks[p0 + 1 : m[p0]]
        if not ip or ip[0].kind != "id" or ip[0].val == "this": return None
        if len(ip) > 1:
            if not is_ts or len(ip) < 3 or ip[1].val != ":": return None
            d = 0
            for x in ip[2:]:
                if x.val == "..." or (d == 0 and x.val in ("=", ",")): return None
                d += (x.val in "([{") - (x.val in ")]}")
        pname = ip[0].val
    elif p0 < cb_end and toks[p0].kind == "id" and p0 + 1 < cb_end and toks[p0 + 1].val == "=>":
        pname = toks[p0].val
    else: return None
    return (pname, tuple(elems))
def _sim_subst(expr: list[Tok], env: dict[str, list[Tok]]) -> list[Tok]:
    if not env: return expr
    out: list[Tok] = []; stk: list[str] = []
    for idx, t in enumerate(expr):
        (stk.append(t.val) if t.val in "([{" else (stk.pop() if t.val in ")]}" and stk else None)) if t.kind == "punc" else None; in_obj = bool(stk) and stk[-1] == "{"
        (rep := env[t.val], rep := ([Tok("punc", "(", t.line, t.pos), *rep, Tok("punc", ")", t.line, t.pos)] if (not _is_simple_await_operand(rep)) or (bool(rep) and rep[0].kind == "id" and rep[0].val == "await" and idx + 1 < len(expr) and expr[idx + 1].val in (".", "?.", "[")) else rep), out.extend([t, Tok("punc", ":", t.line, t.pos), *rep] if in_obj and idx > 0 and expr[idx - 1].val in ("{", ",") and idx + 1 < len(expr) and expr[idx + 1].val in (",", "}") else rep)) if t.kind == "id" and t.val in env and _is_bare(expr, idx) and not (in_obj and idx + 1 < len(expr) and expr[idx + 1].val == ":") else out.append(t)
    return out
def _const_entries(toks: list[Tok], bs: int, be: int, m: dict[int, int], is_ts: bool, dead: list[tuple[int, int]], mut: set[str]) -> list[tuple[int, str, list[Tok]]]:
    out, depth, i = [], 0, bs
    while i < be:
        if hit := next((e for s, e in dead if s <= i < e), None): i = hit; continue
        if (t := toks[i]).kind == "id" and t.val == "const" and depth == 0 and _is_bare(toks, i) and i + 1 < be and toks[i + 1].kind == "id" and (q := _skip_type(toks, i + 2, be, m, is_ts, ("=", ";", ","))) + 1 < be and toks[q].val == "=" and (nm := toks[i + 1].val) not in mut and (rhs := toks[q + 1 : (re_ := _stmt_rhs_end(toks, q + 1, be, m, is_ts))]) and (re_ >= be or toks[re_].val != ",") and _extract_cb(toks, q + 1, re_, m, is_ts, True) is None and not any(x.val == nm or x.val in _ASSERT_IDS for x in rhs if x.kind == "id"): out.append((i, nm, rhs))
        depth += (1 if t.val == "{" else -1) if t.kind == "punc" and t.val in ("{", "}") else 0; i += 1
    return out
_SKIP_BAD_D0 = frozenset({"...", ",", "=", "+=", "-=", "*=", "/=", "%=", "**=", "<<=", ">>=", ">>>=", "&=", "|=", "^=", "&&=", "||=", "??=", "?", ":", "??"})
_SKIP_EQ_OPS = frozenset({"===", "==", "!==", "!="})
_PW_PROBE_GLOBALS = frozenset({"window", "document", "navigator", "globalThis", "self"})
_PW_PROBE_BANNED_KEYS = frozenset({"toString", "valueOf", "constructor", "hasOwnProperty", "__proto__", "prototype", "isPrototypeOf", "propertyIsEnumerable", "toLocaleString", "window", "self", "globalThis", "document", "navigator"})
_PW_PROBE_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_PW_BAD_CALL_PROPS = frozenset({"defineProperty", "defineProperties", "setPrototypeOf", "stub", "spyOn"})
_PW_BAD_TEST_PROPS = frozenset({"extend", "use"})
_PW_BAD_STR_PROPS = _PW_BAD_CALL_PROPS | _PW_BAD_TEST_PROPS | frozenset({"evaluate", "replace"})
def _is_pw_feature_probe(u: list[Tok], pw_safe_recvs: frozenset[str]) -> bool:
    if not pw_safe_recvs or len(u) < 12 or u[0].kind != "id" or u[0].val != "await" or u[1].kind != "id" or u[1].val not in pw_safe_recvs: return False
    if u[2].kind != "punc" or u[2].val != "." or u[3].kind != "id" or u[3].val != "evaluate" or u[4].kind != "punc" or u[4].val != "(" or u[-1].kind != "punc" or u[-1].val != ")": return False
    d = 0
    for idx in range(4, len(u)):
        if u[idx].kind == "punc" and u[idx].val in "([{": d += 1
        elif u[idx].kind == "punc" and u[idx].val in ")]}":
            d -= 1
            if (d == 0 and idx != len(u) - 1) or d < 0: return False
    if d != 0: return False
    arg = _unwrap(u[5:-1])
    if len(arg) < 6 or arg[0].kind != "punc" or arg[0].val != "(" or arg[1].kind != "punc" or arg[1].val != ")" or arg[2].kind != "op" or arg[2].val != "=>": return False
    body = _unwrap(arg[3:])
    if len(body) != 3 or body[0].kind != "str" or not body[0].val or body[0].val[0] not in ("'", '"') or "\\" in body[0].val: return False
    key = unquote_str(body[0])
    return key is not None and key not in _PW_PROBE_BANNED_KEYS and bool(_PW_PROBE_KEY_RE.match(key)) and body[1].kind == "id" and body[1].val == "in" and body[2].kind == "id" and body[2].val in _PW_PROBE_GLOBALS
def _pw_probe_file_safe(toks: list[Tok], m: dict[int, int], recv: str) -> bool:
    n = len(toks)
    for idx, t in enumerate(toks):
        if t.kind == "id" and _is_bare(toks, idx):
            if t.val in ("eval", "Function", "with"): return False
            if t.val == "Reflect" and idx + 1 < n and toks[idx + 1].val in (".", "?."): return False
            if t.val == "test" and idx + 2 < n and toks[idx + 1].val in (".", "?.") and toks[idx + 2].kind == "id" and toks[idx + 2].val in _PW_BAD_TEST_PROPS: return False
            if t.val == recv and idx + 1 < n and toks[idx + 1].val == "[" and idx + 1 in m:
                cl = m[idx + 1]
                if (cl + 1 < n and toks[cl + 1].val in _INC_ASSIGN_OPS) or (idx > 0 and toks[idx - 1].kind == "id" and toks[idx - 1].val == "delete"): return False
        if t.kind == "id" and t.val == "assign" and idx >= 2 and toks[idx - 1].val in (".", "?.") and toks[idx - 2].val == "Object" and idx + 2 < n and toks[idx + 1].val == "(" and toks[idx + 2].kind == "id" and toks[idx + 2].val == recv: return False
        if t.kind == "id" and ((t.val in _PW_BAD_CALL_PROPS and idx > 0 and toks[idx - 1].val in (".", "?.")) or (t.val == "replace" and idx >= 2 and toks[idx - 2].kind == "id" and toks[idx - 2].val == "sinon" and toks[idx - 1].val in (".", "?."))): return False
        if t.kind == "str" and idx > 0 and toks[idx - 1].val == "[" and unquote_str(t) in _PW_BAD_STR_PROPS:
            if unquote_str(t) != "evaluate": return False
            if (idx + 2 < n and toks[idx + 1].val == "]" and toks[idx + 2].val in _INC_ASSIGN_OPS) or (idx >= 3 and toks[idx - 3].kind == "id" and toks[idx - 3].val == "delete"): return False
        if t.kind == "id" and t.val == "evaluate" and idx > 0 and toks[idx - 1].val in (".", "?."):
            if (idx + 1 < n and toks[idx + 1].val in _INC_ASSIGN_OPS) or (idx >= 3 and toks[idx - 2].kind == "id" and toks[idx - 3].kind == "id" and toks[idx - 3].val == "delete"): return False
    return True
def _pw_safe_recvs(toks: list[Tok], bs: int, be: int, m: dict[int, int], is_ts: bool, cb_params: tuple[str, ...], mutated: set[str], cb_is_async: bool) -> frozenset[str]:
    if not cb_is_async or not cb_params or bs < 3 or toks[bs - 1].val != "{": return frozenset()
    k = bs - 2
    while k >= 0 and not (toks[k].kind == "op" and toks[k].val == "=>"): k -= 1
    if k < 1: return frozenset()
    p_end, d = k - 1, 0
    while p_end >= 0:
        t_pe = toks[p_end]; v = t_pe.val
        if d == 0 and t_pe.kind == "punc" and v == ")": break
        if t_pe.kind == "punc" and v in ")]}>": d += 1
        elif t_pe.kind == "punc" and v in "([{<": d -= 1
        p_end -= 1
    if p_end < 1 or toks[p_end].val != ")": return frozenset()
    p_open, d = p_end, 0
    while p_open >= 0:
        if toks[p_open].kind == "punc" and toks[p_open].val == ")": d += 1
        elif toks[p_open].kind == "punc" and toks[p_open].val == "(":
            d -= 1
            if d == 0: break
        p_open -= 1
    if p_open < 0 or toks[p_open].val != "(": return frozenset()
    pat_end, d = p_open + 1, 0
    while pat_end < p_end:
        if toks[pat_end].kind == "punc" and toks[pat_end].val in "([{": d += 1
        elif toks[pat_end].kind == "punc" and toks[pat_end].val in ")]}": d -= 1
        elif d == 0 and toks[pat_end].val == ":": break
        pat_end += 1
    pat = toks[p_open + 1 : pat_end]
    pat_depths: list[int] = []; d = 0
    for tp in pat:
        pat_depths.append(d)
        if tp.kind == "punc" and tp.val in "([{": d += 1
        elif tp.kind == "punc" and tp.val in ")]}": d -= 1
    decls = _cb_decl_names(toks, bs, be, m, is_ts)
    inner_binds: set[str] = set()
    for i in range(bs, be):
        if toks[i].kind == "punc" and toks[i].val == "(" and i in m and m[i] < be:
            ci = m[i] + 1
            if (ci < be and toks[ci].kind == "op" and toks[ci].val == "=>") or (i > bs and toks[i - 1].kind == "id" and (toks[i - 1].val == "function" or (i >= bs + 2 and toks[i - 2].kind == "id" and toks[i - 2].val == "function"))):
                inner_binds.update(t.val for t in toks[i + 1 : m[i]] if t.kind == "id")
        elif toks[i].kind == "id" and i + 1 < be and toks[i + 1].kind == "op" and toks[i + 1].val == "=>":
            inner_binds.add(toks[i].val)
    safe: set[str] = set()
    for nm in cb_params:
        if nm in mutated or nm in decls or nm in inner_binds or not _pw_probe_file_safe(toks, m, nm): continue
        hits = [j for j, t in enumerate(pat) if t.kind == "id" and t.val == nm]
        if len(hits) != 1: continue
        j = hits[0]
        if pat_depths[j] != 1 or pat[0].val != "{": continue
        if (j > 0 and pat[j - 1].val in (":", "...")) or (j + 1 < len(pat) and pat[j + 1].val in ("=", ":")): continue
        safe.add(nm)
    return frozenset(safe)
def _split_d0(toks: list[Tok], ops: frozenset[str]) -> list[tuple[str, list[Tok]]]:
    parts: list[tuple[str, list[Tok]]] = []
    cur: list[Tok] = []
    d, sep = 0, ""
    for t in toks:
        if t.kind == "punc" and t.val in "([{": d += 1; cur.append(t)
        elif t.kind == "punc" and t.val in ")]}": d -= 1; cur.append(t)
        elif d == 0 and t.kind in ("op", "punc") and t.val in ops: parts.append((sep, cur)); cur = []; sep = t.val
        else: cur.append(t)
    return [] if d != 0 else [*parts, (sep, cur)]
def _is_wrapped_lit_obj(u: list[Tok]) -> bool:
    if len(u) < 2 or u[0].kind != "punc" or u[0].val not in ("{", "["): return False
    end_ch, d = ("}" if u[0].val == "{" else "]"), 0
    for idx, t in enumerate(u):
        if t.kind == "punc" and t.val in "([{": d += 1
        elif t.kind == "punc" and t.val in ")]}":
            d -= 1
            if d == 0: return idx == len(u) - 1 and t.val == end_ch
    return False
def _eval_skip_cond(expr: list[Tok], pw_safe_recvs: frozenset[str] = frozenset()) -> str:
    u = _unwrap(expr)
    if not u: return "bad"
    if _is_pw_feature_probe(u, pw_safe_recvs): return "cond"
    d, has_arrow = 0, False
    for idx, t in enumerate(u):
        if t.kind == "punc" and t.val in "([{": d += 1
        elif t.kind == "punc" and t.val in ")]}":
            d -= 1
            if d < 0: return "bad"
        elif t.kind == "id" and t.val == "function" and _is_bare(u, idx): return "bad"
        elif t.kind == "op" and t.val == "=>":
            if not pw_safe_recvs: return "bad"
            has_arrow = True
        elif d == 0 and t.kind in ("op", "punc") and t.val in _SKIP_BAD_D0: return "bad"
    if d != 0: return "bad"
    if not (or_parts := _split_d0(u, frozenset({"||"}))): return "bad"
    if len(or_parts) > 1:
        vals = [_eval_skip_cond(p, pw_safe_recvs) for _, p in or_parts]
        if "bad" in vals: return "bad"
        return "true" if "true" in vals else ("false" if all(v == "false" for v in vals) else "cond")
    if len(and_parts := _split_d0(u, frozenset({"&&"}))) > 1:
        vals = [_eval_skip_cond(p, pw_safe_recvs) for _, p in and_parts]
        if "bad" in vals: return "bad"
        return "false" if "false" in vals else ("true" if all(v == "true" for v in vals) else "cond")
    if u[0].kind == "op" and u[0].val == "!" and len(u) >= 2:
        inner = _eval_skip_cond(u[1:], pw_safe_recvs)
        return "false" if inner == "true" else ("true" if inner == "false" else inner)
    if has_arrow: return "bad"
    if len(eq_parts := _split_d0(u, _SKIP_EQ_OPS)) == 2:
        lhs, (op, rhs) = eq_parts[0][1], eq_parts[1]
        if not lhs or not rhs: return "bad"
        neg, la, lb = op in ("!==", "!="), _lit_val(lhs), _lit_val(rhs)
        if la is not None and lb is not None and (la[0] == lb[0] or (la[0] in ("num", "negzero") and lb[0] in ("num", "negzero")) or op in ("===", "!==")):
            eq_res = _lit_eq(la, lb)
            return ("false" if eq_res else "true") if neg else ("true" if eq_res else "false")
        if not neg and _is_hollow_eq(lhs, rhs): return "true"
        return "cond"
    if len(u) >= 3 and u[0].kind == "id" and u[0].val == "Boolean" and u[1].kind == "punc" and u[1].val == "(" and u[-1].kind == "punc" and u[-1].val == ")":
        inner_toks = _unwrap(u[1:])
        if inner_toks is not u[1:]: return "false" if not inner_toks else _eval_skip_cond(inner_toks)
    if (lv := _lit_val(u)) is not None: return "true" if _is_truthy(lv) else "false"
    if (len(u) == 1 and u[0].kind in ("str", "tpl")) or _is_wrapped_lit_obj(u): return "true"
    return "cond"
def _is_nonempty_str_arg(expr: list[Tok]) -> bool:
    u = _unwrap(expr)
    return len(u) == 1 and (s := unquote_str(u[0])) is not None and bool(s.strip())
def _rt_skip_counts(recv: str, meth: str, args: list[list[Tok]], eff_fn, guard: str | None = None, pw_safe_recvs: frozenset[str] = frozenset()) -> tuple[int, int]:
    if not args: return 1, 1
    if recv == "test" and meth in ("skip", "fixme") and len(args) == 2 and _is_nonempty_str_arg(args[1]):
        ev = _eval_skip_cond(eff_fn(args[0]), pw_safe_recvs)
        return (0, 0) if ev == "false" else ((1, 0) if ev == "cond" else (1, 1))
    if recv in _NODE_RT_SKIP and meth == "skip" and len(args) == 1 and _is_nonempty_str_arg(args[0]) and guard in ("cond", "false"):
        return (0, 0) if guard == "false" else (1, 0)
    hit = int((len(args[0]) == 1 and unquote_str(args[0][0]) is not None) or (lv := _lit_val(args[0])) is None or _is_truthy(lv))
    return hit, hit
_NODE_RT_SKIP = frozenset({"t", "ctx", "context"})
_NON_CALL_KW = frozenset({"if", "for", "while", "switch", "catch", "with", "return", "throw", "typeof", "void", "delete", "case", "yield", "await"})
def _combine_guard(parent: str, child: str) -> str:
    if parent == "bad" or child == "bad": return "bad"
    if parent == "false" or child == "false": return "false"
    if parent == "cond" or child == "cond": return "cond"
    return "true" if (parent == "true" or child == "true") else "none"
def _has_node_rt_skip(toks: list[Tok], s: int, e: int, m: dict[int, int]) -> bool:
    return any(toks[k].kind == "id" and toks[k].val in _NODE_RT_SKIP and _is_bare(toks, k) and k + 3 < e and toks[k + 1].val == "." and toks[k + 2].val == "skip" and toks[k + 3].val == "(" and k + 3 in m and m[k + 3] < e for k in range(s, e))
def _cb_next(toks: list[Tok], cb: tuple[int, int, int, list[str], bool], m: dict[int, int], is_ts: bool) -> int:
    if cb[0] > 0 and toks[cb[0] - 1].val == "=>":
        ce = _concise_end(toks, cb[0], cb[1], m, is_ts)
        return ce if ce != cb[1] else cb[2]
    return cb[2]
def _try_body_can_fail(toks: list[Tok], s: int, e: int, m: dict[int, int], rm: dict[int, int], is_ts: bool, dead: list[tuple[int, int]]) -> bool:
    has_call, i = False, s
    while i < e:
        if hit := next((de for ds, de in dead if ds <= i < de), None): i = hit; continue
        t = toks[i]
        if t.val == "{" and _fn_body_params(toks, i, s, e, m, rm, is_ts) is not None: i = m[i] + 1; continue
        if _is_arrow_start(toks, i, s, e, m, is_ts) and (cb := _extract_cb(toks, i, e, m, is_ts, True)) is not None: i = _cb_next(toks, cb, m, is_ts); continue
        if t.kind == "id" and _is_bare(toks, i):
            if t.val == "throw": return False
            if t.val in ("new", "await"): has_call = True
            elif t.val == "import" and i + 1 < e and toks[i + 1].val == "(": has_call = True
            elif t.val == "class":
                k = i + 1
                while k < e and toks[k].val not in ("{", ";"): k = _step(toks, k, m, is_ts)
                if k < e and toks[k].val == "{" and k in m and m[k] < e: i = m[k] + 1; continue
            elif t.val == "function" and (cb := _extract_cb(toks, i, e, m, is_ts)) is not None: i = cb[2]; continue
        if t.val == "(" and i > s and ((pv := toks[i - 1]).val in (")", "]") or (pv.kind == "id" and pv.val not in _NON_CALL_KW)): has_call = True
        i += 1
    return has_call
def _arm_always_skips(toks: list[Tok], s: int, e: int, m: dict[int, int], rm: dict[int, int], is_ts: bool, dead: list[tuple[int, int]]) -> bool:
    i = s
    while i < e:
        if hit := next((de for ds, de in dead if ds <= i < de), None): i = hit; continue
        t = toks[i]
        if t.val == "{" and i in m and m[i] < e:
            if _fn_body_params(toks, i, s, e, m, rm, is_ts) is not None: i = m[i] + 1; continue
            if _arm_always_skips(toks, i + 1, m[i], m, rm, is_ts, dead): return True
            i = m[i] + 1; continue
        if _is_arrow_start(toks, i, s, e, m, is_ts) and (cb := _extract_cb(toks, i, e, m, is_ts, True)) is not None: i = _cb_next(toks, cb, m, is_ts); continue
        bare = t.kind == "id" and _is_bare(toks, i)
        if bare and t.val in ("function", "class"):
            if t.val == "function" and (cb := _extract_cb(toks, i, e, m, is_ts)) is not None: i = cb[2]; continue
            k = i + 1
            while k < e and toks[k].val not in ("{", ";"): k = _step(toks, k, m, is_ts)
            if k < e and toks[k].val == "{" and k in m and m[k] < e: i = m[k] + 1; continue
        if bare and t.val == "if" and i + 1 < e and toks[i + 1].val == "(" and i + 1 in m and m[i + 1] < e:
            t0 = m[i + 1] + 1; t1 = _skip_stmt_body(toks, t0, e, m, is_ts)
            if t1 < e and toks[t1].kind == "id" and toks[t1].val == "else":
                e0 = t1 + 1; e1 = _skip_stmt_body(toks, e0, e, m, is_ts)
                if _arm_always_skips(toks, t0, t1, m, rm, is_ts, dead) and _arm_always_skips(toks, e0, e1, m, rm, is_ts, dead): return True
                i = e1; continue
            i = t1; continue
        if bare and t.val == "try" and i + 1 < e and toks[i + 1].val == "{" and i + 1 in m and m[i + 1] < e:
            k = m[i + 1] + 1; t_sk = _arm_always_skips(toks, i + 2, m[i + 1], m, rm, is_ts, dead); c_sk = has_c = f_sk = False
            if k < e and toks[k].kind == "id" and toks[k].val == "catch":
                has_c = True; cb0 = k + 1
                if cb0 < e and toks[cb0].val == "(" and cb0 in m and m[cb0] < e: cb0 = m[cb0] + 1
                if cb0 < e and toks[cb0].val == "{" and cb0 in m and m[cb0] < e: c_sk = _arm_always_skips(toks, cb0 + 1, m[cb0], m, rm, is_ts, dead); k = m[cb0] + 1
            if k < e and toks[k].kind == "id" and toks[k].val == "finally" and k + 1 < e and toks[k + 1].val == "{" and k + 1 in m and m[k + 1] < e:
                f_sk = _arm_always_skips(toks, k + 2, m[k + 1], m, rm, is_ts, dead); k = m[k + 1] + 1
            if f_sk or (t_sk and (c_sk or not has_c)): return True
            i = k; continue
        if bare and t.val in _NODE_RT_SKIP and i + 3 < e and toks[i + 1].val == "." and toks[i + 2].val == "skip" and toks[i + 3].val == "(" and i + 3 in m and m[i + 3] < e: return True
        if bare and t.val in ("return", "throw"):
            se = _stmt_rhs_end(toks, i + 1, e, m, is_ts) if t.val == "return" else i + 1
            return t.val == "return" and _has_node_rt_skip(toks, i + 1, se, m)
        i += 1
    return False
def _rt_skip_guard_map(toks: list[Tok], bs: int, be: int, m: dict[int, int], is_ts: bool, dead: list[tuple[int, int]], outer_skip_env: _SkipEnv | None, cb_params: tuple[str, ...]) -> dict[int, str]:
    if not _has_node_rt_skip(toks, bs, be, m): return {}
    guards: dict[int, str] = {}; rm = {v: k for k, v in m.items()}; mut = _collect_mutated_ids(toks, bs, be, m, is_ts, allow_single_let=True)
    def _arm(a0: int, a1: int, g: str, env: _SkipEnv, sh: frozenset[str] = frozenset()) -> None:
        if not _has_node_rt_skip(toks, a0, a1, m): return
        if toks[a0].val == "{" and a0 in m and m[a0] == a1 - 1: _walk_g(a0 + 1, m[a0], g, env, sh); return
        _walk_g(a0, a1, g, env, sh)
    def _walk_g(s: int, e: int, guard: str, outer_env: _SkipEnv, shadow: frozenset[str]) -> None:
        if not _has_node_rt_skip(toks, s, e, m): return
        _, cur_env, c_items, uninit_lex = _skip_const_scope(toks, s, e, m, rm, is_ts, outer_env, shadow); c_pos = 0; i = s
        while i < e:
            if hit := next((de for ds, de in dead if ds <= i < de), None): i = hit; continue
            while c_pos < len(c_items) and c_items[c_pos][0] < i: cdi, cnm, crhs = c_items[c_pos]; cur_env[cnm] = _resolve_skip_env(crhs, cur_env, uninit_lex, cdi); c_pos += 1
            t = toks[i]; bare = t.kind == "id" and _is_bare(toks, i)
            if bare and t.val in ("let", "var") and i + 1 < e and toks[i + 1].val != ":":
                k = re_ = i + 1
                while k < e:
                    is_pat = toks[k].val in ("{", "[") and k in m and m[k] < e
                    if not is_pat and toks[k].kind != "id": break
                    p_end = m[k] + 1 if is_pat else k + 1; q = _skip_type(toks, p_end, e, m, is_ts, ("=", ";", ",", "}"))
                    re_ = _stmt_rhs_end(toks, q + 1, e, m, is_ts) if q + 1 < e and toks[q].val == "=" else q
                    for nm, _ in _pattern_ids(toks, k, p_end, m, is_ts):
                        cur_env[nm] = None if (is_pat or nm in mut or q + 1 >= e or toks[q].val != "=" or _extract_cb(toks, q + 1, re_, m, is_ts, True) is not None or any(x.val in _ASSERT_IDS for x in toks[q + 1 : re_] if x.kind == "id")) else _resolve_skip_env(toks[q + 1 : re_], cur_env, uninit_lex, k)
                    if re_ < e and toks[re_].val == ",": k = re_ + 1; continue
                    break
                i = max(i + 1, re_ + (re_ < e and toks[re_].val == ";")) if k > i + 1 or (i + 1 < e and (toks[i + 1].kind == "id" or toks[i + 1].val in ("{", "["))) else i + 1; continue
            if bare and t.val == "if" and i + 1 < e and toks[i + 1].val == "(" and i + 1 in m and m[i + 1] < e:
                cond = toks[i + 2 : m[i + 1]]; res = _resolve_skip_env(cond, cur_env, uninit_lex, i)
                ev = "bad" if res is None else _eval_skip_cond(res[0])
                t0 = m[i + 1] + 1; t1 = _skip_stmt_body(toks, t0, e, m, is_ts)
                if t1 < e and toks[t1].kind == "id" and toks[t1].val == "else":
                    e0 = t1 + 1; e1 = _skip_stmt_body(toks, e0, e, m, is_ts)
                    exh = _arm_always_skips(toks, t0, t1, m, rm, is_ts, dead) and _arm_always_skips(toks, e0, e1, m, rm, is_ts, dead)
                    else_ev = {"true": "false", "false": "true"}.get(ev, ev)
                    exh_g = _combine_guard(guard, "bad" if ev == "bad" else "true")
                    _arm(t0, t1, exh_g if exh else _combine_guard(guard, ev), cur_env)
                    _arm(e0, e1, exh_g if exh else _combine_guard(guard, else_ev), cur_env)
                    i = e1; continue
                _arm(t0, t1, _combine_guard(guard, ev), cur_env); i = t1; continue
            if bare and t.val == "try" and i + 1 < e and toks[i + 1].val == "{" and i + 1 in m and m[i + 1] < e:
                tb0, tb1 = i + 2, m[i + 1]; _walk_g(tb0, tb1, guard, cur_env, frozenset()); k = tb1 + 1
                if k < e and toks[k].kind == "id" and toks[k].val == "catch":
                    cb0, c_sh = k + 1, set()
                    if cb0 < e and toks[cb0].val == "(" and cb0 in m and m[cb0] < e:
                        pe = _skip_type(toks, cb0 + 2, m[cb0], m, is_ts, (")",)) if cb0 + 1 < m[cb0] and toks[cb0 + 1].kind == "id" else (m[cb0] + 1 if cb0 + 1 < m[cb0] and toks[cb0 + 1].val in ("{", "[") and (cb0 + 1) in m and m[cb0 + 1] < m[cb0] else cb0 + 1)
                        c_sh = {nm for nm, _ in _pattern_ids(toks, cb0 + 1, pe, m, is_ts)}; cb0 = m[cb0] + 1
                    if cb0 < e and toks[cb0].val == "{" and cb0 in m and m[cb0] < e:
                        cg = _combine_guard(guard, "cond" if _try_body_can_fail(toks, tb0, tb1, m, rm, is_ts, dead) else "bad")
                        _walk_g(cb0 + 1, m[cb0], cg, cur_env, frozenset(c_sh)); k = m[cb0] + 1
                if k < e and toks[k].kind == "id" and toks[k].val == "finally" and k + 1 < e and toks[k + 1].val == "{" and k + 1 in m and m[k + 1] < e:
                    _walk_g(k + 2, m[k + 1], guard, cur_env, frozenset()); k = m[k + 1] + 1
                i = k; continue
            if bare and t.val == "for" and (fp0 := i + 1 + (i + 1 < e and toks[i + 1].kind == "id" and toks[i + 1].val == "await")) < e and toks[fp0].val == "(" and fp0 in m and m[fp0] < e:
                f_sh = frozenset(nm for a, b, _, _ in (_walk_decls(toks, fp0 + 1, m[fp0], m, is_ts)[0] if fp0 + 1 < m[fp0] and toks[fp0 + 1].kind == "id" and toks[fp0 + 1].val in ("const", "let", "var") else ()) for nm, _ in _pattern_ids(toks, a, a + 1 if a == b else b + 1, m, is_ts))
                if (b0 := m[fp0] + 1) < e: ne = _skip_stmt_body(toks, b0, e, m, is_ts); _arm(b0, ne, guard, cur_env, f_sh); i = ne; continue
            if _is_arrow_start(toks, i, s, e, m, is_ts) and (cb := _extract_cb(toks, i, e, m, is_ts, True)) is not None:
                c_sh = _cb_shadow_params(toks, i, e, cb, m, is_ts)
                ce = _concise_end(toks, cb[0], cb[1], m, is_ts) if cb[0] > 0 and toks[cb[0] - 1].val == "=>" else cb[1]
                _walk_g(cb[0], ce, "none", cur_env, c_sh); i = ce if ce != cb[1] else cb[2]; continue
            if (fps := _fn_body_params(toks, i, s, e, m, rm, is_ts)) is not None: _walk_g(i + 1, m[i], "none", cur_env, frozenset(fps)); i = m[i] + 1; continue
            if t.val == "{" and i in m and m[i] < e: _walk_g(i + 1, m[i], guard, cur_env, frozenset()); i = m[i] + 1; continue
            if bare and t.val in _NODE_RT_SKIP and i + 3 < e and toks[i + 1].val == "." and toks[i + 2].val == "skip" and toks[i + 3].val == "(" and i + 3 in m and m[i + 3] < e:
                guards[i] = guard; i = m[i + 3] + 1; continue
            i += 1
    _walk_g(bs, be, "none", outer_skip_env or {}, frozenset(cb_params))
    return guards
def _cb_decl_names(toks: list[Tok], bs: int, be: int, m: dict[int, int], is_ts: bool) -> set[str]:
    names: set[str] = set()
    i = bs
    while i < be:
        t = toks[i]
        if t.kind == "id" and _is_bare(toks, i):
            if t.val in ("const", "let", "var"):
                for a, b, _, _ in _walk_decls(toks, i, be, m, is_ts)[0]:
                    if a == b: names.add(toks[a].val)
                    else: names.update(nm for nm, _ in _pattern_ids(toks, a, b + 1, m, is_ts))
            elif t.val in ("function", "class"):
                ni = i + 1 + (t.val == "function" and i + 1 < be and toks[i + 1].val == "*")
                if ni < be and toks[ni].kind == "id": names.add(toks[ni].val)
            elif t.val == "catch" and i + 1 < be and toks[i + 1].val == "(" and i + 1 in m and m[i + 1] < be:
                names.update(nm for nm, _ in _pattern_ids(toks, i + 2, m[i + 1], m, is_ts))
        i += 1
    return names
def _body_metrics(toks: list[Tok], bs: int, be: int, m: dict[int, int], is_ts: bool, extra_env: dict[str, list[Tok]] | None = None, only_set: set[int] | None = None, call_env: dict[str, list[Tok]] | None = None, st_roots: dict[str, int] | None = None, skip_env: _SkipEnv | None = None, cb_params: tuple[str, ...] = (), *, _depth: int = 0, cb_is_async: bool = False):
    asserts = raises = skips = uncond_skips = taut = 0; strong: Counter[_Sig] = Counter(); slines: dict[_Sig, int] = {}; weak: Counter[str] = Counter(); equiv_res: Counter[_Sig] = Counter(); res_alt_of: dict[_Sig, _Sig] = {}; obj_meta: dict[_Sig, list[_ObjMeta]] = {}; non_obj: Counter[_Sig] = Counter(); mc_meta: dict[_Sig, list[tuple[str, int, int, _ObjMap]]] = {}; nth_meta: dict[tuple[str, int], list[tuple[_ObjMap | None, ...]]] = {}; dead, i, rm = _dead_spans(toks, bs, be, m, is_ts), bs, ({v: k for k, v in m.items()} if st_roots else {})
    add_s = lambda sig, ln: (strong.__setitem__(sig, strong[sig] + 1), slines.setdefault(sig, ln))
    mutated = _collect_mutated_ids(toks, bs, be, m, is_ts); c_env = {k: v for k, v in (call_env or {}).items() if k not in mutated}; local_env: dict[str, list[Tok]] = dict(extra_env or {}); c_map = {di: (nm, rhs) for di, nm, rhs in _const_entries(toks, bs, be, m, is_ts, dead, mutated)}
    _eff = lambda expr: _sim_subst(_subst_toks(expr, local_env), c_env); deliv_expects = set() if only_set is not None else _delivered_expects(toks, bs, be, m, is_ts, dead)
    rt_guards = {} if only_set is not None else _rt_skip_guard_map(toks, bs, be, m, is_ts, dead, skip_env, cb_params)
    pw_recvs_box: list[frozenset[str] | None] = [None]
    while i < be:
        if hit := next((e for s, e in dead if s <= i < e), None): i = hit; continue
        t = toks[i]
        if i in c_map: nm, rhs = c_map[i]; local_env[nm] = rhs
        if t.kind == "id" and t.val in _RT_SKIP and _is_bare(toks, i) and i + 3 < be and toks[i + 1].val == "." and toks[i + 2].val in ("skip", "fixme", "todo") and toks[i + 3].val == "(" and i + 3 in m and m[i + 3] < be:
            args = split_args(toks, i + 3, m[i + 3], m, is_ts=is_ts)
            if only_set is None and not any(_extract_cb(toks, ai, bi, m, is_ts) for ai, bi in _arg_bounds(toks, i + 3, m[i + 3], m, is_ts)):
                pw_recvs = frozenset()
                if cb_is_async and cb_params and t.val == "test" and toks[i + 2].val in ("skip", "fixme") and len(args) == 2 and _is_nonempty_str_arg(args[1]) and any(x.kind == "id" and x.val == "evaluate" for x in args[0]):
                    if pw_recvs_box[0] is None: pw_recvs_box[0] = _pw_safe_recvs(toks, bs, be, m, is_ts, cb_params, mutated, cb_is_async)
                    pw_recvs = pw_recvs_box[0]
                sk_a, usk_a = _rt_skip_counts(t.val, toks[i + 2].val, args, _eff, rt_guards.get(i), pw_recvs); skips += sk_a; uncond_skips += usk_a
            i = m[i + 3] + 1; continue
        if t.kind == "id" and t.val == "expect" and _is_bare(toks, i) and (j := skip_generic(toks, j0) if is_ts and (j0 := i + (3 if i + 2 < be and toks[i + 1].val == "." and toks[i + 2].val in ("soft", "poll") else 1)) < be and toks[j0].val == "<" else i + (3 if i + 2 < be and toks[i + 1].val == "." and toks[i + 2].val in ("soft", "poll") else 1)) < be and toks[j].val == "(" and j in m and m[j] < be:
            exp_idx, p0 = i, i
            while p0 > bs and toks[p0 - 1].val == "(": p0 -= 1
            awaited_expect = p0 > bs and toks[p0 - 1].kind == "id" and toks[p0 - 1].val == "await" and _is_bare(toks, p0 - 1)
            is_poll = i + 2 < be and toks[i + 1].val == "." and toks[i + 2].val == "poll"
            is_soft = i + 2 < be and toks[i + 1].val == "." and toks[i + 2].val == "soft"
            actual, k, neg, is_rej, is_res, matched = toks[j + 1 : m[j]], m[j] + 1, False, False, False, False
            while k + 1 < be and toks[k].val == "." and toks[k + 1].kind == "id":
                if (prop := toks[k + 1].val) in ("not", "resolves", "rejects"): neg ^= (prop == "not"); is_rej |= (prop == "rejects" and not neg); is_res |= (prop == "resolves" and not neg); k += 2; continue
                if k + 2 < be and toks[k + 2].val == "(" and k + 2 in m and m[k + 2] < be:
                    margs, i, matched = split_args(toks, k + 2, m[k + 2], m, is_ts=is_ts), m[k + 2] + 1, True
                    if only_set is not None and exp_idx not in only_set: break
                    if prop == "toPass" and not neg and not is_rej and not is_res and not is_poll and only_set is None and _depth < 8 and (cb := _to_pass_cb(toks, j, m[j], m, is_ts)) is not None:
                        cb_excl = set(cb[3]) | _collect_mutated_ids(toks, cb[0], cb[1], m, is_ts) | _cb_decl_names(toks, cb[0], cb[1], m, is_ts)
                        cb_env = {k2: v2 for k2, v2 in local_env.items() if k2 not in cb_excl and not any(t2.kind == "id" and _is_bare(v2, idx2) and t2.val in cb_excl for idx2, t2 in enumerate(v2))}
                        cb_c_env = {k2: v2 for k2, v2 in c_env.items() if k2 not in cb_excl and not any(t2.kind == "id" and _is_bare(v2, idx2) and t2.val in cb_excl for idx2, t2 in enumerate(v2))}
                        cb_skip_env = {k2: v2 for k2, v2 in skip_env.items() if k2 not in cb_excl} if skip_env else None
                        hm = _body_metrics(toks, cb[0], cb[1], m, is_ts, cb_env, None, cb_c_env, st_roots, cb_skip_env, tuple(cb[3]), _depth=_depth + 1)
                        taut += hm[6]; skips += hm[5]; uncond_skips += hm[13]
                        if exp_idx in deliv_expects and hm[0] + hm[1] > 0:
                            asserts += hm[0]; raises += hm[1]
                            strong.update(hm[2]); [slines.setdefault(k2, v2) for k2, v2 in hm[3].items()]; weak.update(hm[4])
                            equiv_res.update(hm[7]); res_alt_of.update(hm[8])
                            [obj_meta.setdefault(k2, []).extend(v2) for k2, v2 in hm[9].items()]; non_obj.update(hm[10])
                            [mc_meta.setdefault(k2, []).extend(v2) for k2, v2 in hm[11].items()]
                            [nth_meta.setdefault(k2, []).extend(v2) for k2, v2 in hm[12].items()]
                            break
                    eff_a, eff_m = _eff(_unwrap(actual)), [_eff(a) for a in margs]; taut += int((prop not in _MOCK_MATCHERS) and _is_hollow_expect(eff_a if only_set is not None else actual, prop, eff_m if only_set is not None else margs, neg)); raises += int(is_rej or (prop in _THROWS_M and not neg))
                    if not (prop in _THROWS_M and not neg):
                        asserts += 1
                        alt_a = [Tok("id", "await", eff_a[0].line, eff_a[0].pos), *eff_a] if awaited_expect and is_res and not neg and _is_simple_await_operand(eff_a) and not (eff_a and eff_a[0].kind == "id" and eff_a[0].val == "await") else None
                        sig = _mk_sig(prop, eff_a, eff_m) if not neg and (prop in _NULL_M or prop in _STRONG_M) else None
                        alt_s = None if sig is None or alt_a is None else _mk_sig(prop, alt_a, eff_m)
                        buf_s = _buf_eq_sig(eff_a) if prop == "toBe" and not neg and not is_rej and not is_res and len(eff_m) == 1 and _lit_val(eff_m[0]) == ("bool", True) else None
                        if sig is not None:
                            if prop == "toMatchObject" and len(eff_m) == 1 and (omap := _parse_obj_props(eff_m[0])) is not None:
                                obj_meta.setdefault(sig, []).append(("rej" if is_rej else ("res" if is_res else ("poll" if is_poll else "val")), ("async" if (only_set is not None or exp_idx in deliv_expects) else "bare") if (is_rej or is_res or is_poll) else "sync", _tok_sig(eff_a), omap))
                                if not is_rej and not is_res and not is_poll and (mc := _parse_mock_call_target(eff_a)) is not None: mc_meta.setdefault(sig, []).append((mc[0], mc[1], mc[2], omap))
                            else: non_obj[sig] += 1
                        elif prop == "toHaveBeenNthCalledWith" and not neg and not is_rej and not is_res and not is_poll and not is_soft and len(eff_m) >= 2 and not any(a and a[0].val == "..." for a in eff_m) and (nth := _nonneg_int(_unwrap(eff_m[0]))) is not None and nth >= 1:
                            nth_meta.setdefault((_tok_sig(eff_a), nth - 1), []).append(tuple(_parse_obj_props(a) for a in eff_m[1:]))
                        (add_s(sig, t.line), (None if alt_s is None else (equiv_res.__setitem__(alt_s, equiv_res[alt_s] + 1), res_alt_of.__setitem__(sig, alt_s))), (None if buf_s is None else equiv_res.__setitem__(buf_s, equiv_res[buf_s] + 1))) if sig is not None else weak.update(_expr_ops(eff_a) + [o for a in eff_m for o in _expr_ops(a)])
                    break
                k += 2
            if matched: continue
        if _is_chained_expect(toks, i, bs, be, m, rm, st_roots, is_ts):
            bounds = _arg_bounds(toks, i + 1, m[i + 1], m, is_ts)
            if not bounds or any(_extract_cb(toks, a, b, m, is_ts) is not None for a, b in bounds): i += 1; continue
            ci, args, i = i, split_args(toks, i + 1, m[i + 1], m, is_ts=is_ts), m[i + 1] + 1
            if only_set is not None and ci not in only_set: continue
            eff_m = [_eff(a) for a in args]; ta = eff_m if only_set is not None else args
            is_h = len(ta) == 1 and _lit_val(ta[0]) == ("bool", True)
            asserts += 1; taut += int(is_h)
            if not is_h and not any(_is_mock_expr(a) for a in args):
                sig = ("expect", tuple(_tok_sig(a) for a in eff_m)); add_s(sig, t.line); non_obj[sig] += 1
            continue
        if t.kind == "id" and t.val == "assert" and (_is_bare(toks, i) or (i >= 2 and toks[i - 1].val == "." and toks[i - 2].val in ("t", "ctx", "context"))):
            if i + 1 < be and toks[i + 1].val == "(" and i + 1 in m and m[i + 1] < be:
                ci, args, i = i, split_args(toks, i + 1, m[i + 1], m, is_ts=is_ts), m[i + 1] + 1; (None if only_set is not None and ci not in only_set else (ea0 := _eff(args[0]), asserts := asserts + 1, taut := taut + int(bool((lv := _lit_val(ea0 if only_set is not None else args[0])) and _is_truthy(lv))), weak.update(_expr_ops(ea0))) if args else None); continue
            if i + 3 < be and toks[i + 1].val == "." and toks[i + 2].kind == "id" and toks[i + 3].val == "(" and i + 3 in m and m[i + 3] < be:
                ci, meth, args, i = i, toks[i + 2].val, split_args(toks, i + 3, m[i + 3], m, is_ts=is_ts), m[i + 3] + 1
                if only_set is not None and ci not in only_set: continue
                eff_args = [_eff(a) for a in args]; ta = eff_args if only_set is not None else args
                if meth in _ASSERT_THROWS: raises += 1
                elif meth in _ASSERT_EQ and len(eff_args) >= 2: eq_s = _pair_sig("eq", _tok_sig(eff_args[0]), _tok_sig(eff_args[1])); asserts += 1; taut += int(_is_hollow_eq(ta[0], ta[1])); add_s(eq_s, t.line); non_obj[eq_s] += 1
                elif meth in _ASSERT_WEAK or args: asserts += 1; taut += int((meth == "ok" and bool(ta) and bool((lv := _lit_val(ta[0])) and _is_truthy(lv))) or (meth.startswith("not") and len(ta) >= 2 and _is_hollow_eq(ta[0], ta[1], neg=True))); weak.update(o for a in eff_args[:2] for o in _expr_ops(a))
                continue
        if t.kind == "id" and t.val == "sinon" and _is_bare(toks, i) and i + 4 < be and toks[i + 1].val == "." and toks[i + 2].val == "assert" and toks[i + 3].val == "." and toks[i + 4].val in _SINON_CALLS: asserts += (only_set is None); i += 5; continue
        i += 1
    return asserts, raises, strong, slines, weak, skips, taut, equiv_res, res_alt_of, obj_meta, non_obj, mc_meta, nth_meta, uncond_skips
def _fn_body_params(toks: list[Tok], i: int, s: int, e: int, m: dict[int, int], rm: dict[int, int], is_ts: bool) -> list[str] | None:
    if i <= s or toks[i].val != "{" or i not in m or m[i] >= e: return None
    if toks[i - 1].val == "=>":
        p = _skip_ts_ret_back(toks, i - 2, rm, is_ts)
        if p >= s and toks[p].val == ")" and p in rm: return [toks[k].val for k in _param_bind_idxs(toks, rm[p], p, m, is_ts)]
        return [toks[p].val] if p >= s and toks[p].kind == "id" else []
    p = (i - 1) if toks[i - 1].val == ")" and (i - 1) in rm else _skip_ts_ret_back(toks, i - 1, rm, is_ts)
    if p < s or toks[p].val != ")" or p not in rm: return None
    lp = rm[p]; pv = toks[lp - 1].val if lp > s else ""
    if pv in ("if", "while", "switch", "with", "for", "catch", "case") or (pv == "await" and lp >= s + 2 and toks[lp - 2].val == "for"): return None
    return [toks[k].val for k in _param_bind_idxs(toks, lp, p, m, is_ts)]
def _cb_shadow_params(toks: list[Tok], i: int, e: int, cb: tuple[int, int, int, list[str], bool], m: dict[int, int], is_ts: bool) -> frozenset[str]:
    j = i + (toks[i].kind == "id" and toks[i].val == "async")
    if j < e and toks[j].kind == "id" and toks[j].val == "function":
        j += 1 + (j + 1 < e and toks[j + 1].val == "*"); j += j < e and toks[j].kind == "id"
    if is_ts and j < e and toks[j].val == "<" and (g := skip_generic(toks, j)) > j: j = g
    if j < e and toks[j].val == "(" and j in m and m[j] < e: return frozenset(toks[k].val for k in _param_bind_idxs(toks, j, m[j], m, is_ts))
    return frozenset(cb[3])
_ARROW_PREV_KW = frozenset({"return", "yield", "await", "export", "default", "throw", "void", "typeof", "delete", "case", "in", "of", "instanceof", "else"})
def _is_arrow_start(toks: list[Tok], idx: int, s: int, e: int, m: dict[int, int], is_ts: bool) -> bool:
    t0 = toks[idx]
    if t0.kind == "id": return _is_bare(toks, idx)
    if (t0.val != "(" and not (is_ts and t0.val == "<")) or (idx > s and ((pv := toks[idx - 1]).val in (")", "]", "}", ".", "?.", "++", "--", ">", ">>", ">>>") or pv.kind in ("num", "str", "tpl", "regex") or (pv.kind == "id" and pv.val not in _ARROW_PREV_KW))): return False
    g = idx if t0.val == "(" else skip_generic(toks, idx)
    if (t0.val == "<" and g <= idx) or g >= e or toks[g].val != "(" or g not in m or m[g] + 1 >= e: return False
    if toks[(k := m[g] + 1)].val == "=>": return True
    if not is_ts or toks[k].val != ":" or (idx > s and toks[idx - 1].val == "?"): return False
    k += 1
    while k < e and toks[k].val not in (";", ",", "=", ")", "]", "}"):
        if toks[k].val == "=>": return True
        k = _step(toks, k, m, is_ts)
    return False
def _concise_end(toks: list[Tok], s: int, e: int, m: dict[int, int], is_ts: bool) -> int:
    p = s
    while p < e and toks[p].val not in (";", ",", ")", "]", "}"): p = _step(toks, p, m, is_ts)
    return p
def _skip_const_scope(toks: list[Tok], s: int, e: int, m: dict[int, int], rm: dict[int, int], is_ts: bool, outer_env: _SkipEnv, shadow: frozenset[str]) -> tuple[bool, _SkipEnv, list[tuple[int, str, list[Tok]]], dict[str, int]]:
    if not any((t.kind == "id" and t.val == "skip") or (t.kind == "str" and unquote_str(t) == "skip") for t in toks[s:e]): return False, {}, [], {}
    decls: set[str] = set(); c_cnt: Counter[str] = Counter(); c_cands: list[tuple[int, str, list[Tok]]] = []; uninit_lex: dict[str, int] = {}; depth = 0; i = s
    while i < e:
        t = toks[i]
        if t.val == "{" and _fn_body_params(toks, i, s, e, m, rm, is_ts) is not None: i = m[i] + 1; continue
        bare = t.kind == "id" and _is_bare(toks, i)
        if bare and t.val == "for":
            p = i + 1 + (i + 1 < e and toks[i + 1].kind == "id" and toks[i + 1].val == "await")
            if p < e and toks[p].val == "(" and p in m and m[p] < e:
                if p + 1 < m[p] and toks[p + 1].kind == "id" and toks[p + 1].val == "var" and _is_bare(toks, p + 1):
                    for a, b, _, _ in _walk_decls(toks, p + 1, m[p], m, is_ts)[0]:
                        for nm, _ in _pattern_ids(toks, a, a + 1 if a == b else b + 1, m, is_ts): decls.add(nm); c_cnt[nm] += 2
                i = m[p] + 1; continue
        if bare and ((depth == 0 and t.val in ("const", "let", "var")) or (depth > 0 and t.val == "var")) and i + 1 < e and not (t.val == "const" and i > s and toks[i - 1].kind == "id" and toks[i - 1].val == "as") and toks[i + 1].val != ":":
            k = i + 1; last_re = i + 1
            while k < e:
                is_pat = toks[k].val in ("{", "[") and k in m and m[k] < e
                if not is_pat and toks[k].kind != "id": break
                p_end = m[k] + 1 if is_pat else k + 1
                for nm, _ in _pattern_ids(toks, k, p_end, m, is_ts):
                    decls.add(nm); c_cnt[nm] += 1 if t.val == "const" and depth == 0 else 2
                    if depth == 0 and t.val in ("const", "let", "var") and nm not in uninit_lex: uninit_lex[nm] = k
                q = _skip_type(toks, p_end, e, m, is_ts, ("=", ";", ",", "}"))
                last_re = re_ = _stmt_rhs_end(toks, q + 1, e, m, is_ts) if q + 1 < e and toks[q].val == "=" else q
                if t.val == "const" and depth == 0 and not is_pat and q + 1 < e and toks[q].val == "=" and (rhs := toks[q + 1 : re_]) and _extract_cb(toks, q + 1, re_, m, is_ts, True) is None and not any(x.val in _ASSERT_IDS for x in rhs if x.kind == "id"):
                    c_cands.append((k, toks[k].val, rhs))
                if re_ < e and toks[re_].val == ",": k = re_ + 1; continue
                break
            i = max(i + 1, last_re + (last_re < e and toks[last_re].val == ";")); continue
        if bare and t.val == "class":
            if depth == 0 and (i == s or toks[i - 1].val in (";", "{", "}", "export", "default") or (toks[i - 1].line < t.line and toks[i - 1].val not in _CLASS_FN_EXPR_PREV)) and i + 1 < e and toks[i + 1].kind == "id" and toks[i + 1].val not in ("extends", "implements"):
                decls.add(toks[i + 1].val); c_cnt[toks[i + 1].val] += 2
            k = i + 1
            while k < e and toks[k].val not in ("{", ";"): k = _step(toks, k, m, is_ts)
            if k < e and toks[k].val == "{" and k in m and m[k] < e: i = m[k] + 1; continue
        if bare and t.val == "function":
            j = i - 1 if i > s and toks[i - 1].kind == "id" and toks[i - 1].val == "async" and _is_bare(toks, i - 1) else i
            ni = i + 1 + (i + 1 < e and toks[i + 1].val == "*")
            if depth == 0 and (j == s or toks[j - 1].val in (";", "{", "}", "export", "default", "else") or (toks[j - 1].line < toks[j].line and toks[j - 1].val not in _CLASS_FN_EXPR_PREV)) and ni < e and toks[ni].kind == "id":
                decls.add(toks[ni].val); c_cnt[toks[ni].val] += 2
            if (cb := _extract_cb(toks, i, e, m, is_ts)) is not None: i = cb[2]; continue
        depth += (1 if t.val == "{" else -1) if t.kind == "punc" and t.val in ("{", "}") else 0; i += 1
    bad = {nm for nm, cnt in c_cnt.items() if cnt > 1} | shadow
    cur_env = {k: v for k, v in outer_env.items() if k not in decls and k not in shadow}
    return True, cur_env, [(di, nm, rhs) for di, nm, rhs in c_cands if nm not in bad], uninit_lex
_FC_UNSAFE_TOKS = frozenset({"eval", "Function", "with", "global", "window", "globalThis", "Proxy", "Reflect", "getPrototypeOf", "defineProperty", "defineProperties", "setPrototypeOf", "assign", "stubEnv", "unstubAllEnvs", "prototype", "__proto__"})
_FC_LIT_IDS = frozenset({"true", "false", "null", "undefined", "NaN", "Infinity"})
_FC_BAD_KW = frozenset({"new", "delete", "await", "yield", "import", "function", "class", "this", "super", "arguments"})
_FC_BAD_OPS = frozenset(_INC_ASSIGN_OPS | {"=>", "?", ":", ",", ";"})
_FC_SKIP_KW = frozenset({"skipIf", "runIf"})
def _fc_has_skip(toks: list[Tok], s: int, e: int) -> bool:
    return any(t.kind == "id" and t.val in _FC_SKIP_KW for t in toks[s:e])
def _fc_lit_tok_ok(ts: list[Tok]) -> bool:
    return (len(ts) == 1 and (ts[0].kind in ("str", "num") or (ts[0].kind == "id" and ts[0].val in _FC_LIT_IDS))) or (len(ts) == 2 and ts[0].kind == "op" and ts[0].val in ("-", "+") and ts[1].kind == "num")
def _fc_lit_map_ok(rhs: list[Tok]) -> str | None:
    if len(rhs) < 6 or rhs[0].kind != "id" or rhs[0].val != "new" or rhs[1].kind != "id" or rhs[1].val not in ("Map", "Set") or rhs[2].val != "(" or rhs[-1].val != ")": return None
    rm = match_delims(rhs)
    if rm.get(2) != len(rhs) - 1 or rhs[3].val != "[" or rm.get(3) != len(rhs) - 2: return None
    is_map = rhs[1].val == "Map"
    for a, b in _arg_bounds(rhs, 3, rm[3], rm, False):
        if a >= b: continue
        if not is_map:
            if not _fc_lit_tok_ok(rhs[a:b]): return None
        elif rhs[a].val != "[" or rm.get(a) != b - 1 or len(pr := _arg_bounds(rhs, a, b - 1, rm, False)) != 2 or not _fc_lit_tok_ok(rhs[pr[0][0]:pr[0][1]]) or not _fc_lit_tok_ok(rhs[pr[1][0]:pr[1][1]]):
            return None
    return rhs[1].val
def _fc_pure_expr(expr: list[Tok]) -> tuple[bool, set[str]]:
    if not expr: return False, set()
    roots: set[str] = set(); open_tpl = 0
    for i, t in enumerate(expr):
        if t.kind == "tpl": continue
        if t.val == "{" and i > 0 and expr[i - 1].kind == "tpl": open_tpl += 1; continue
        if t.val == "}" and open_tpl: open_tpl -= 1; continue
        if t.val in ("{", "}", "[", "]") or (t.kind in ("op", "punc") and t.val in _FC_BAD_OPS) or (t.kind == "id" and t.val in _FC_UNSAFE_TOKS) or _plain_str_lit(t) in _FC_UNSAFE_TOKS: return False, set()
        if t.val == "(" and i > 0 and ((expr[i - 1].kind == "id" and expr[i - 1].val != "typeof") or expr[i - 1].val in ("]", ")")): return False, set()
        if t.kind == "id" and (i == 0 or expr[i - 1].val not in (".", "?.")):
            if t.val in _FC_BAD_KW: return False, set()
            if t.val != "typeof" and t.val not in _FC_LIT_IDS: roots.add(t.val)
    return (open_tpl == 0), roots
def _fc_env(toks: list[Tok], m: dict[int, int], is_ts: bool) -> dict[str, object]:
    n = len(toks)
    if _assert_globals_mutated(toks, m, is_ts) or any((t.kind == "id" and t.val in _FC_UNSAFE_TOKS) or _plain_str_lit(t) in _FC_UNSAFE_TOKS for t in toks): return {"unsafe": True}
    all_top: set[str] = set(); bad_top: set[str] = set(); top_cnt: Counter[str] = Counter()
    consts: dict[str, list[Tok]] = {}; lit_maps: dict[str, tuple[str, tuple[tuple[str, str], ...]]] = {}; decl_idx: dict[str, int] = {}; i = 0
    while i < n:
        t = toks[i]; bare = t.kind == "id" and _is_bare(toks, i)
        is_exp = bare and t.val == "export"
        di = i + 1 + (i + 1 < n and toks[i + 1].val == "default") if is_exp else i
        if is_exp and (di >= n or toks[di].kind != "id" or toks[di].val not in ("const", "let", "var", "function", "class")): i += 1; continue
        dt = toks[di] if di < n else t
        if bare and not is_exp and dt.val == "import":
            j = di + 1
            while j < n and toks[j].val != ";" and not (j > di and toks[j].line > toks[j - 1].line and toks[j - 1].val not in (",", "{", "from")):
                if toks[j].kind == "id" and toks[j].val not in ("type", "from", "as") and (j == di + 1 or toks[j - 1].val in (",", "{", "as")): all_top.add(toks[j].val); bad_top.add(toks[j].val)
                if toks[j].val == "from": j = _stmt_rhs_end(toks, j + 1, n, m, is_ts); break
                j += 1
            i = max(i + 1, j + (j < n and toks[j].val == ";")); continue
        if (is_exp or bare) and dt.kind == "id" and dt.val in ("const", "let", "var") and di + 1 < n and toks[di + 1].val != ":" and not (dt.val == "const" and di > 0 and toks[di - 1].kind == "id" and toks[di - 1].val == "as"):
            k, re_ = di + 1, di + 1
            while k < n:
                is_pat = toks[k].val in ("{", "[") and k in m
                if not is_pat and toks[k].kind != "id": break
                pe = m[k] + 1 if is_pat else k + 1
                q = _skip_type(toks, pe, n, m, is_ts, ("=", ";", ","))
                re_ = _stmt_rhs_end(toks, q + 1, n, m, is_ts) if q + 1 < n and toks[q].val == "=" else q
                for nm, _ in _pattern_ids(toks, k, pe, m, is_ts):
                    all_top.add(nm); top_cnt[nm] += 1
                    if is_exp or top_cnt[nm] > 1 or dt.val != "const" or is_pat or q >= n or toks[q].val != "=": bad_top.add(nm)
                    else:
                        rhs = toks[q + 1 : re_]; consts[nm] = rhs; decl_idx[nm] = k
                        if (mk := _fc_lit_map_ok(rhs)) is not None: lit_maps[nm] = (mk, tuple((x.kind, x.val) for x in rhs))
                if re_ < n and toks[re_].val == ",": k = re_ + 1; continue
                break
            i = max(i + 1, re_ + (re_ < n and toks[re_].val == ";")); continue
        if (is_exp or bare) and dt.kind == "id" and dt.val in ("function", "class"):
            ni = di + 1 + (di + 1 < n and toks[di + 1].val == "*")
            if ni < n and toks[ni].kind == "id": all_top.add(toks[ni].val); bad_top.add(toks[ni].val)
            i = max(i + 1, _skip_stmt_body(toks, di, n, m, is_ts)); continue
        if t.val == "{" and i in m:
            for k in range(i + 1, m[i]):
                if toks[k].kind == "id" and toks[k].val == "var" and _is_bare(toks, k) and k + 1 < m[i]:
                    for a, b, _, _ in _walk_decls(toks, k, m[i], m, is_ts)[0]:
                        for nm, _ in _pattern_ids(toks, a, a + 1 if a == b else b + 1, m, is_ts): all_top.add(nm); bad_top.add(nm)
                elif toks[k].kind == "id" and toks[k].val == "function" and _is_bare(toks, k) and (ni := k + 1 + (k + 1 < m[i] and toks[k + 1].val == "*")) < m[i] and toks[ni].kind == "id":
                    all_top.add(toks[ni].val); bad_top.add(toks[ni].val)
            i = m[i] + 1; continue
        i += 1
    mut = set(_file_mutated_names(toks, m, is_ts))
    for i, t in enumerate(toks):
        if t.kind != "id" or not _is_bare(toks, i): continue
        if i > 0 and ((toks[i - 1].kind == "id" and toks[i - 1].val == "delete" and _is_bare(toks, i - 1)) or (toks[i - 1].kind == "op" and toks[i - 1].val in ("++", "--"))): mut.add(t.val)
        is_decl = decl_idx.get(t.val) == i
        if not is_decl:
            k = i + 1
            while k < n:
                if toks[k].val in (".", "?.") and k + 1 < n and toks[k + 1].kind == "id": k += 2
                elif toks[k].val == "[" and k in m: k = m[k] + 1
                else: break
            if k < n and toks[k].val in _INC_ASSIGN_OPS: mut.add(t.val)
        if t.val == "process":
            ok_p = i + 2 < n and toks[i + 1].val in (".", "?.") and toks[i + 2].kind == "id"
            if not ok_p or (toks[i + 2].val == "env" and not (i + 4 < n and toks[i + 3].val in (".", "?.") and toks[i + 4].kind == "id")):
                mut.add("process")
        if t.val in lit_maps and not is_decl and not (i + 3 < n and toks[i + 1].val == "." and toks[i + 2].kind == "id" and toks[i + 2].val in ("get", "has") and toks[i + 3].val == "("):
            bad_top.add(t.val)
    return {"unsafe": False, "all_top": all_top, "bad_top": bad_top, "consts": consts, "lit_maps": lit_maps, "mut": mut}
def _fc_check_roots(roots: set[str], old_fc: dict[str, object], new_fc: dict[str, object], encl_sh: frozenset[str], seen: set[str], subst: dict[str, list[Tok]], depth: int) -> tuple[bool, bool]:
    if depth > 8: return False, False
    all_t = old_fc["all_top"] | new_fc["all_top"]  # type: ignore[operator]
    bad_u = old_fc["bad_top"] | new_fc["bad_top"] | old_fc["mut"] | new_fc["mut"]  # type: ignore[operator]
    has_rt = False
    for nm in roots:
        if nm in _FC_LIT_IDS: continue
        if nm in encl_sh: return False, False
        if nm == "process":
            if nm in (all_t | old_fc["mut"] | new_fc["mut"]): return False, False  # type: ignore[operator]
            has_rt = True; continue
        if nm in seen or nm in bad_u: return False, False
        orhs, nrhs = old_fc["consts"].get(nm), new_fc["consts"].get(nm)  # type: ignore[attr-defined]
        if orhs is None or nrhs is None or [(x.kind, x.val) for x in orhs] != [(x.kind, x.val) for x in nrhs]: return False, False
        seen.add(nm)
        if len(orhs) >= 6 and orhs[0].kind == "id" and orhs[1].val == "." and orhs[2].kind == "id" and orhs[2].val in ("get", "has") and orhs[3].val == "(" and orhs[-1].val == ")" and match_delims(orhs).get(3) == len(orhs) - 1:
            mnm = orhs[0].val; om, nm_ = old_fc["lit_maps"].get(mnm), new_fc["lit_maps"].get(mnm)  # type: ignore[attr-defined]
            if mnm in encl_sh or mnm in bad_u or om is None or om != nm_ or om[0] in (all_t | old_fc["mut"] | new_fc["mut"]): return False, False  # type: ignore[operator]
            arg_end = len(orhs) - 2 if len(orhs) > 5 and orhs[-2].val == "," else len(orhs) - 1
            ok, aroots = _fc_pure_expr(orhs[4:arg_end])
            if not ok: return False, False
            cok, crt = _fc_check_roots(aroots, old_fc, new_fc, encl_sh, seen, subst, depth + 1)
            if not cok or not crt: return False, False
            has_rt = True
        else:
            ok, proots = _fc_pure_expr(orhs)
            if not ok: return False, False
            cok, crt = _fc_check_roots(proots, old_fc, new_fc, encl_sh, seen, subst, depth + 1)
            if not cok: return False, False
            has_rt = has_rt or crt; subst[nm] = orhs
        seen.discard(nm)
    return True, has_rt
def _fc_subst(expr: list[Tok], subst: dict[str, list[Tok]], depth: int = 0) -> list[Tok] | None:
    if depth > 8 or len(expr) > 128: return None
    out: list[Tok] = []; changed = False
    for i, t in enumerate(expr):
        if t.kind == "id" and t.val in subst and (i == 0 or expr[i - 1].val not in (".", "?.")): out.extend([Tok("punc", "(", 0, 0), *subst[t.val], Tok("punc", ")", 0, 0)]); changed = True
        else: out.append(t)
    return None if len(out) > 128 else (_fc_subst(out, subst, depth + 1) if changed else out)
def _ts_same_fc_sig(csig: _CondSig, eff_skip: int, eff_u_sk: int, hdr_ok: bool, encl_sh: frozenset[str], old_fc: dict[str, object], new_fc: dict[str, object]) -> _CondSig | None:
    if hdr_ok or not csig or eff_u_sk != 0 or eff_skip != len(csig) or old_fc["unsafe"] or new_fc["unsafe"]: return None
    for mod, ctoks in csig:
        if mod not in _FC_SKIP_KW or not ctoks: return None
        expr = [Tok(k, v, 0, i) for i, (k, v) in enumerate(ctoks)]
        ok, roots = _fc_pure_expr(expr); subst: dict[str, list[Tok]] = {}
        if not ok: return None
        cok, crt = _fc_check_roots(roots, old_fc, new_fc, encl_sh, set(), subst, 0)
        if not cok or not crt: return None
        if (folded := _fc_subst(expr, subst)) is None or _eval_skip_cond(folded) != "cond": return None
    return csig
def _encl_scope_decls(toks: list[Tok], s: int, e: int, m: dict[int, int], rm: dict[int, int], is_ts: bool) -> frozenset[str]:
    if not _fc_has_skip(toks, s, e): return frozenset()
    decls: set[str] = set(); i = s; d = 0
    while i < e:
        t = toks[i]
        if t.val == "{" and _fn_body_params(toks, i, s, e, m, rm, is_ts) is not None: i = m[i] + 1; continue
        bare = t.kind == "id" and _is_bare(toks, i)
        if bare and ((d == 0 and t.val in ("const", "let", "var")) or (d > 0 and t.val == "var")) and i + 1 < e and toks[i + 1].val != ":":
            k = i + 1
            while k < e:
                is_pat = toks[k].val in ("{", "[") and k in m and m[k] < e
                if not is_pat and toks[k].kind != "id": break
                pe = m[k] + 1 if is_pat else k + 1
                decls.update(nm for nm, _ in _pattern_ids(toks, k, pe, m, is_ts))
                q = _skip_type(toks, pe, e, m, is_ts, ("=", ";", ",", "}"))
                re_ = _stmt_rhs_end(toks, q + 1, e, m, is_ts) if q + 1 < e and toks[q].val == "=" else q
                if re_ < e and toks[re_].val == ",": k = re_ + 1; continue
                break
        elif bare and d == 0 and t.val in ("function", "class"):
            ni = i + 1 + (i + 1 < e and toks[i + 1].val == "*")
            if ni < e and toks[ni].kind == "id": decls.add(toks[ni].val)
        d += (1 if t.val == "{" else -1) if t.kind == "punc" and t.val in ("{", "}") else 0; i += 1
    return frozenset(decls)
def _collect_tests(toks: list[Tok], m: dict[int, int], is_ts: bool, reasoned: set[int], only_reasoned: set[int]):
    out, counts, cond_suites, meta, th_map, encl_map = {}, Counter(), {}, {}, {}, {}; rm = {v: k for k, v in m.items()}; blk_h = _assert_globals_mutated(toks, m, is_ts); fmut = set() if blk_h else _file_mutated_names(toks, m, is_ts); top_h = _collect_outer_helpers(toks, 0, len(toks), m, is_ts, None, fmut, blk_h)
    def _walk(s: int, e: int, prefix: tuple[str, ...], inh_skip: int, inh_cond: _CondSig, inh_uncond_sk: int, outer_h: _H_TYPE, outer_env: _SkipEnv, shadow: frozenset[str] = frozenset(), for_ctx: _ForCtx | None = None, encl_decls: frozenset[str] = frozenset()) -> None:
        has_skip, cur_env, c_items, uninit_lex = _skip_const_scope(toks, s, e, m, rm, is_ts, outer_env, shadow); cur_ed = encl_decls | shadow | (_encl_scope_decls(toks, s, e, m, rm, is_ts) if s > 0 else frozenset()); c_pos = 0; idx = s
        while idx < e:
            while c_pos < len(c_items) and c_items[c_pos][0] < idx: cdi, cnm, crhs = c_items[c_pos]; cur_env[cnm] = _resolve_skip_env(crhs, cur_env, uninit_lex, cdi); c_pos += 1
            if for_ctx is None and (fp := _parse_for_of(toks, idx, e, m, is_ts)) is not None:
                fctx, fbs, fbe, idx = fp
                _walk(fbs, fbe, prefix, inh_skip, inh_cond, inh_uncond_sk, {k: (None if k == fctx[0] else v) for k, v in outer_h.items()} if fctx[0] in outer_h else outer_h, cur_env, frozenset({fctx[0]}), fctx, cur_ed); continue
            if (p := _parse_tcall(toks, idx, m, is_ts, cur_env)) is None:
                if outer_h or has_skip or _fc_has_skip(toks, idx, e):
                    t0 = toks[idx]; bare0 = t0.kind == "id" and _is_bare(toks, idx)
                    if bare0 and t0.val == "catch":
                        b0, c_sh = idx + 1, set()
                        if b0 < e and toks[b0].val == "(" and b0 in m and m[b0] < e:
                            pe = _skip_type(toks, b0 + 2, m[b0], m, is_ts, (")",)) if b0 + 1 < m[b0] and toks[b0 + 1].kind == "id" else (m[b0] + 1 if b0 + 1 < m[b0] and toks[b0 + 1].val in ("{", "[") and (b0 + 1) in m and m[b0 + 1] < m[b0] else b0 + 1)
                            c_sh = {nm for nm, _ in _pattern_ids(toks, b0 + 1, pe, m, is_ts)}; b0 = m[b0] + 1
                        if b0 < e and toks[b0].val == "{" and b0 in m and m[b0] < e: _walk(b0 + 1, m[b0], prefix, inh_skip, inh_cond, inh_uncond_sk, {}, cur_env, frozenset(c_sh), for_ctx, cur_ed); idx = m[b0] + 1; continue
                    if bare0 and t0.val == "for" and (fp0 := idx + 1 + (idx + 1 < e and toks[idx + 1].kind == "id" and toks[idx + 1].val == "await")) < e and toks[fp0].val == "(" and fp0 in m and m[fp0] < e:
                        f_sh = frozenset(nm for a, b, _, _ in (_walk_decls(toks, fp0 + 1, m[fp0], m, is_ts)[0] if fp0 + 1 < m[fp0] and toks[fp0 + 1].kind == "id" and toks[fp0 + 1].val in ("const", "let", "var") else ()) for nm, _ in _pattern_ids(toks, a, a + 1 if a == b else b + 1, m, is_ts))
                        if (b0 := m[fp0] + 1) < e:
                            if toks[b0].val == "{" and b0 in m and m[b0] < e: _walk(b0 + 1, m[b0], prefix, inh_skip, inh_cond, inh_uncond_sk, {}, cur_env, f_sh, for_ctx, cur_ed); idx = m[b0] + 1; continue
                            ne = _skip_stmt_body(toks, b0, e, m, is_ts); _walk(b0, ne, prefix, inh_skip, inh_cond, inh_uncond_sk, {}, cur_env, f_sh, for_ctx, cur_ed); idx = ne; continue
                    if _is_arrow_start(toks, idx, s, e, m, is_ts) and (cb := _extract_cb(toks, idx, e, m, is_ts, True)) is not None:
                        c_sh = _cb_shadow_params(toks, idx, e, cb, m, is_ts)
                        if cb[0] > 0 and toks[cb[0] - 1].val == "=>": ce = _concise_end(toks, cb[0], cb[1], m, is_ts); _walk(cb[0], ce, prefix, inh_skip, inh_cond, inh_uncond_sk, {}, cur_env, c_sh, for_ctx, cur_ed); idx = ce; continue
                        _walk(cb[0], cb[1], prefix, inh_skip, inh_cond, inh_uncond_sk, {}, cur_env, c_sh, for_ctx, cur_ed); idx = cb[2]; continue
                    if (fps := _fn_body_params(toks, idx, s, e, m, rm, is_ts)) is not None:
                        _walk(idx + 1, m[idx], prefix, inh_skip, inh_cond, inh_uncond_sk, {}, cur_env, frozenset(fps), for_ctx, cur_ed); idx = m[idx] + 1; continue
                    if (ne := _non_suite_end(toks, idx, e, m, is_ts)) is not None:
                        _walk(idx + 1, ne, prefix, inh_skip, inh_cond, inh_uncond_sk, {}, cur_env, frozenset(), for_ctx, cur_ed); idx = ne; continue
                idx += 1; continue
            hdr_idx = idx; kind, name, (bs, be), idx, own_skip, hdr_ln, own_cond, own_uncond_sk, cb_meta = p
            hdr_ok = _is_allowed(hdr_ln, reasoned, only_reasoned); own_eff = 0 if hdr_ok else own_skip; eff_skip = inh_skip + own_eff
            own_u_eff = 0 if hdr_ok else own_uncond_sk; eff_u_sk = inh_uncond_sk + own_u_eff
            if kind == "suite":
                cur_p, eff_u = (*prefix, name), bool(eff_u_sk)
                eff_c = () if eff_u else (*inh_cond, *(() if hdr_ok else own_cond))
                val = (eff_skip, eff_c) if not eff_u and eff_c else None
                cond_suites[cur_p] = val if cur_p not in cond_suites else (val if cond_suites[cur_p] == val else None)
                _walk(bs, be, cur_p, eff_skip, eff_c, eff_u_sk, _collect_outer_helpers(toks, bs, be, m, is_ts, outer_h, fmut, blk_h, cb_meta[1]), cur_env, frozenset(cb_meta[1]), encl_decls=cur_ed)
            else:
                base = " > ".join((*prefix, name)); counts[base] += 1
                qn = base if counts[base] == 1 else f"{base}#{counts[base]}"
                own_csig = (*inh_cond, *(() if hdr_ok else own_cond))
                out[qn] = ((bs, be), eff_skip, hdr_ok, tuple((t.kind, t.val) for t in toks[bs:be]), hdr_ln, prefix, inh_skip, inh_cond, bool(inh_uncond_sk), own_eff, eff_u_sk, own_u_eff, own_csig)
                th_map[qn] = (outer_h, hdr_idx, cb_meta, dict(cur_env) if has_skip else {})
                encl_map[qn] = cur_ed
                if (ti := _tcall_title_params(toks, hdr_idx, m, is_ts)) is not None: meta[qn] = (ti, for_ctx if (hdr_idx == s or toks[hdr_idx - 1].val in (";", "}")) else None)
    _walk(0, len(toks), (), 0, (), 0, top_h, {}); return out, cond_suites, meta, th_map, encl_map
def _cond_suite_inherited(old_suites: dict[tuple[str, ...], tuple[int, _CondSig] | None], prefix: tuple[str, ...], inh_skip: int, inh_cond: _CondSig, inh_uncond: bool) -> bool:
    return bool(inh_skip and not inh_uncond and inh_cond) and any(old_suites.get(prefix[:k]) == (inh_skip, inh_cond) for k in range(1, len(prefix) + 1))
def _exit_hits(toks: list[Tok], m: dict[int, int], is_ts: bool, spans: list[tuple[str, int, int]]) -> dict[_ExitKey, list[tuple[int, Counter[str], Counter[str]]]]:
    hits: dict[_ExitKey, list[tuple[int, Counter[str], Counter[str]]]] = {}; base = {**{r: r for r in _EXIT_ROOTS}, "globalThis": "globalThis"}
    _scope = lambda idx: next(((q, s, e) for q, s, e in spans if s <= idx < e), ("<module>", 0, len(toks)))
    def _stmt_end(b0: int, e: int) -> int:
        se = b0
        while se < e and toks[se].val != ";" and not (se > b0 and toks[se].line > toks[se - 1].line): se = _step(toks, se, m, is_ts)
        return se
    def _arm(b0: int, e: int, tag: tuple[str, ...], al: dict[str, str]) -> int:
        if b0 < e and toks[b0].val == "{" and b0 in m and m[b0] < e: _scan(b0 + 1, m[b0], tag, al); return m[b0] + 1
        se = _stmt_end(b0, e); _scan(b0, se, tag, al); return se + (se < e and toks[se].val == ";")
    def _scan(s: int, e: int, cond: tuple[str, ...], aliases: dict[str, str]) -> dict[str, str]:
        al, k = dict(aliases), s
        while k < e:
            t = toks[k]
            if t.kind == "id" and t.val == "import" and _is_bare(toks, k):
                j, names = k + 1, []
                if j < e and toks[j].kind == "id" and toks[j].val != "type": names.append((toks[j].val, "process")); j += 1
                j += j < e and toks[j].val == ","
                if j < e and toks[j].val == "{" and j in m and m[j] < e: names.extend((it[2].val if len(it) == 3 and it[1].val == "as" else it[0].val, it[0].val) for it in split_args(toks, j, m[j], m) if it and it[0].kind == "id"); j = m[j] + 1
                if j + 1 < e and toks[j].val == "from" and unquote_str(toks[j + 1]) in _PROC_MODS: [al.__setitem__(loc, "process.exit" if imp == "exit" else "process") for loc, imp in names]
                k = j + 1; continue
            if t.kind == "id" and t.val in ("const", "let", "var") and k + 1 < e:
                if toks[k + 1].val == "{" and k + 1 in m and (eq := m[k + 1] + 1) + 1 < e and toks[eq].val == "=":
                    is_p = al.get(toks[eq + 1].val) == "process"; [al.__setitem__(it[2].val if len(it) == 3 and it[1].val == ":" else it[0].val, "process.exit" if (is_p and it[0].val == "exit") else "") for it in split_args(toks, k + 1, m[k + 1], m) if it and it[0].kind == "id"]; k = eq + 2; continue
                if toks[k + 1].kind == "id":
                    nm = toks[k + 1].val
                    if k + 5 < e and toks[k + 2].val == "=" and al.get(toks[k + 3].val) == "process" and toks[k + 4].val == "." and toks[k + 5].val == "exit" and (k + 6 >= e or toks[k + 6].val != "("): al[nm] = "process.exit"; k += 6; continue
                    if k + 3 < e and toks[k + 2].val == "=" and al.get(toks[k + 3].val) in _EXIT_ROOTS and (k + 4 >= e or toks[k + 4].val != "."): al[nm] = al[toks[k + 3].val]; k += 4; continue
                    al[nm] = ""
            if t.kind == "id" and t.val == "if" and _is_bare(toks, k) and k + 1 < e and toks[k + 1].val == "(" and k + 1 in m and m[k + 1] < e:
                _scan(k + 2, m[k + 1], cond, al); csig = " ".join(x.val for x in toks[k + 2 : m[k + 1]]); k = _arm(m[k + 1] + 1, e, (*cond, f"if:{csig}"), al)
                if k < e and toks[k].kind == "id" and toks[k].val == "else": k = _arm(k + 1, e, (*cond, f"else:{csig}"), al)
                continue
            if t.kind == "id" and t.val == "for" and _is_bare(toks, k) and (p := k + 1 + (k + 1 < e and toks[k + 1].kind == "id" and toks[k + 1].val == "await")) < e and toks[p].val == "(" and p in m and m[p] < e:
                k = _arm(m[p] + 1, e, cond, _scan(p + 1, m[p], cond, al)); continue
            if t.kind == "id" and t.val == "catch" and _is_bare(toks, k) and k + 1 < e:
                ca, b0 = dict(al), k + 1
                if toks[b0].val == "(" and b0 in m and m[b0] < e: [ca.__setitem__(x.val, "") for x in toks[b0 + 1 : m[b0]] if x.kind == "id"]; b0 = m[b0] + 1
                if b0 < e and toks[b0].val == "{" and b0 in m and m[b0] < e: _scan(b0 + 1, m[b0], (*cond, "catch"), ca); k = m[b0] + 1; continue
            if t.kind == "id" and t.val == "class" and _is_bare(toks, k) and k + 1 < e:
                cl = k + 1
                while cl < e and toks[cl].val not in ("{", ";"): cl = _step(toks, cl, m, is_ts)
                if cl < e and toks[cl].val == "{" and cl in m and m[cl] < e: _scan(cl + 1, m[cl], (), al); k = m[cl] + 1; continue
            if (cb := _extract_cb(toks, k, e, m, is_ts, True)) is not None and (k == s or toks[k - 1].val not in _NON_DECL): _scan(cb[0], cb[1], () if (t.kind == "id" and t.val == "function") else cond, {**al, **{p: "" for p in cb[3]}}); k = cb[2]; continue
            if t.val == "{" and k in m and m[k] < e: _scan(k + 1, m[k], cond, al); k = m[k] + 1; continue
            if t.kind == "id" and _is_bare(toks, k) and (res := al.get(t.val, "")):
                ci = (k + 1) if res == "process.exit" and k + 1 < e and toks[k + 1].val == "(" else ((k + 3) if res in _EXIT_ROOTS and k + 3 < e and toks[k + 1].val == "." and toks[k + 2].val == "exit" and toks[k + 3].val == "(" else ((k + 5) if res == "globalThis" and k + 5 < e and toks[k + 1].val == "." and toks[k + 2].val == "process" and toks[k + 3].val == "." and toks[k + 4].val == "exit" and toks[k + 5].val == "(" else -1))
                res = "process.exit" if res == "globalThis" else (f"{res}.exit" if ci == k + 3 else res)
                if ci >= 0 and ci in m and m[ci] < e and _is_zero_exit(split_args(toks, ci, m[ci], m, is_ts=is_ts)):
                    sc, ss, se = _scope(k); ec = (*cond, f"sc:{toks[k - 1].val}") if k > s and toks[k - 1].val in ("&&", "||", "?") else cond
                    hits.setdefault((sc, ec, res), []).append((t.line, Counter(x.val for x in toks[ss:k] if x.kind == "id" and x.val not in ("const", "let", "var")), Counter(x.val for x in toks[m[ci] + 1 : se] if x.kind == "id" and x.val not in ("const", "let", "var")))); k = m[ci] + 1; continue
            k += 1
        return al
    _scan(0, len(toks), (), base); return hits
_EXPECT_MODS = frozenset({"vitest", "@jest/globals", "@playwright/test"})
def _collect_str_fns(toks: list[Tok], m: dict[int, int], is_ts: bool) -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    good: set[str] = set(); bad: set[str] = set(); imp: set[str] = set(); n, i = len(toks), 0
    while i < n:
        t = toks[i]
        if t.val in ("{", "[") and i in m and m[i] + 1 < n and toks[m[i] + 1].val in _INC_ASSIGN_OPS:
            bad.update(x.val for x in toks[i + 1 : m[i]] if x.kind == "id")
        if t.kind != "id" or not _is_bare(toks, i):
            if _is_arrow_start(toks, i, 0, n, m, is_ts) and (cb := _extract_cb(toks, i, n, m, is_ts, True)) is not None:
                bad.update(_cb_shadow_params(toks, i, n, cb, m, is_ts))
            i += 1; continue
        prev, nxt_v = (toks[i - 1].val if i > 0 else ""), (toks[i + 1].val if i + 1 < n else "")
        if prev in ("delete", "++", "--") or (nxt_v in _INC_ASSIGN_OPS and not (prev == "const" and nxt_v == "=")) or (prev == "const" and nxt_v in ("of", "in")):
            bad.add(t.val)
        if t.val == "import" and i + 1 < n and toks[i + 1].val not in ("(", "."):
            j, imp_ex, mod_tok = i + 1 + (toks[i + 1].kind == "id" and toks[i + 1].val == "type"), False, None
            while j < n and toks[j].val != ";" and not (j > i + 1 and toks[j].line > toks[j - 1].line and toks[j - 1].val not in (",", "{", "from", "as")):
                if toks[j].val == "from":
                    mod_tok = toks[j + 1] if j + 1 < n and toks[j + 1].kind == "str" else None; j += 1 + (mod_tok is not None); break
                if toks[j].val == "{" and j in m and m[j] < n:
                    for ea, eb in _arg_bounds(toks, j, m[j], m, is_ts):
                        sp = [x for x in toks[ea:eb] if not (x.kind == "id" and x.val == "type")]
                        if len(sp) >= 3 and sp[1].val == "as" and sp[2].kind == "id":
                            imp.add(sp[2].val)
                            if sp[2].val == "expect" and sp[0].val != "expect": bad.add("expect")
                        elif sp and sp[0].kind == "id":
                            imp.add(sp[0].val); imp_ex |= (sp[0].val == "expect")
                    j = m[j] + 1; continue
                if toks[j].val == "*" and j + 2 < n and toks[j + 1].val == "as" and toks[j + 2].kind == "id":
                    imp.add(toks[j + 2].val); (bad.add("expect") if toks[j + 2].val == "expect" else None); j += 3; continue
                if toks[j].kind == "id" and toks[j].val not in ("as", "type"):
                    imp.add(toks[j].val); (bad.add("expect") if toks[j].val == "expect" else None)
                j += 1
            if imp_ex and (mod_tok is None or unquote_str(mod_tok) not in _EXPECT_MODS): bad.add("expect")
            i = max(i + 1, j); continue
        if t.val in ("const", "let", "var") and i + 1 < n and toks[i + 1].val != ":":
            ds, _ = _walk_decls(toks, i, n, m, is_ts)
            for a, b, _, _ in ds:
                for nm, _ in _pattern_ids(toks, a, a + 1 if a == b else b + 1, m, is_ts): bad.add(nm)
            i += 1; continue
        if t.val == "class" and i + 1 < n and toks[i + 1].kind == "id": bad.add(toks[i + 1].val)
        elif t.val == "catch" and i + 1 < n and toks[i + 1].val == "(" and i + 1 in m and m[i + 1] < n:
            for nm, _ in _pattern_ids(toks, i + 2, m[i + 1], m, is_ts): bad.add(nm)
        elif t.val == "function":
            is_async = prev == "async" and i > 0 and _is_bare(toks, i - 1); is_gen = i + 1 < n and toks[i + 1].val == "*"
            ni = i + 1 + is_gen; fn_name = toks[ni].val if ni < n and toks[ni].kind == "id" else None
            p = (skip_generic(toks, ni + 1) if is_ts and ni + 1 < n and toks[ni + 1].val == "<" else ni + 1) if fn_name else ni
            if p < n and toks[p].val == "(" and p in m and m[p] < n:
                bad.update(toks[pk].val for pk in _param_bind_idxs(toks, p, m[p], m, is_ts))
                if fn_name:
                    is_expr = prev in (":", "=", "(", ",", "return", "=>", "[", "&&", "||", "??", "?", "!")
                    ret_str = is_ts and not is_async and not is_gen and not is_expr and m[p] + 3 < n and toks[m[p] + 1].val == ":" and toks[m[p] + 2].kind == "id" and toks[m[p] + 2].val == "string" and toks[m[p] + 3].val == "{"
                    (good if ret_str else bad).add(fn_name)
            elif fn_name: bad.add(fn_name)
        elif _is_arrow_start(toks, i, 0, n, m, is_ts) and (cb := _extract_cb(toks, i, n, m, is_ts, True)) is not None:
            bad.update(_cb_shadow_params(toks, i, n, cb, m, is_ts))
        i += 1
    return frozenset(good - bad - imp), frozenset(bad), frozenset(imp)
def _stmt_has_exit(toks: list[Tok], s: int, e: int, m: dict[int, int], is_ts: bool) -> bool:
    rm, i = {v: k for k, v in m.items()}, s
    while i < e:
        t = toks[i]
        if t.val == "{" and _fn_body_params(toks, i, s, e, m, rm, is_ts) is not None: i = m[i] + 1; continue
        if _is_arrow_start(toks, i, s, e, m, is_ts) and (cb := _extract_cb(toks, i, e, m, is_ts, True)) is not None: i = _cb_next(toks, cb, m, is_ts); continue
        if t.kind == "id" and _is_bare(toks, i):
            if t.val == "function" and (cb := _extract_cb(toks, i, e, m, is_ts)) is not None: i = cb[2]; continue
            if t.val in ("return", "throw"): return True
        i += 1
    return False
def _scan_str_consts_and_tocontain(toks: list[Tok], bs: int, be: int, m: dict[int, int], is_ts: bool, str_fns: frozenset[str], bad: frozenset[str], imp: frozenset[str], cb_params: tuple[str, ...]) -> tuple[dict[str, tuple[tuple[str, str], ...]], dict[str, Counter[str]]]:
    if "expect" in bad or "expect" in cb_params: return {}, {}
    dead, mut, str_ok = _dead_spans(toks, bs, be, m, is_ts), _collect_mutated_ids(toks, bs, be, m, is_ts), ("String" not in bad and "String" not in imp)
    consts: dict[str, tuple[tuple[str, str], ...]] = {}; seen_decl: Counter[str] = Counter(); calls: dict[str, Counter[str]] = {}; saw_exit = False; i = bs
    while i < be:
        if hit := next((de for ds, de in dead if ds <= i < de), None): i = hit; continue
        t = toks[i]
        if t.val == ";": i += 1; continue
        bare = t.kind == "id" and _is_bare(toks, i)
        if bare and t.val in ("if", "for", "while", "switch", "with", "try", "do", "function", "class"):
            end_i = _skip_stmt_body(toks, i, be, m, is_ts)
            if t.val not in ("function", "class") and _stmt_has_exit(toks, i, end_i, m, is_ts): saw_exit = True
            i = max(i + 1, end_i); continue
        if bare and t.val in ("return", "throw"):
            saw_exit = True; i = max(i + 1, _stmt_rhs_end(toks, i + 1, be, m, is_ts)); continue
        if t.val == "{" and i in m and m[i] < be:
            if _stmt_has_exit(toks, i + 1, m[i], m, is_ts): saw_exit = True
            i = m[i] + 1; continue
        if bare and t.val in ("const", "let", "var") and i + 1 < be and toks[i + 1].kind == "id":
            nm = toks[i + 1].val; seen_decl[nm] += 1; q = i + 2
            typed_str = is_ts and q + 2 < be and toks[q].val == ":" and toks[q + 1].kind == "id" and toks[q + 1].val == "string" and toks[q + 2].val == "="
            q = (q + 2) if typed_str else _skip_type(toks, i + 2, be, m, is_ts, ("=", ";", ","))
            re_ = _stmt_rhs_end(toks, q + 1, be, m, is_ts) if q < be and toks[q].val == "=" else q
            if t.val == "const" and seen_decl[nm] == 1 and nm not in mut and q < be and toks[q].val == "=" and (re_ >= be or toks[re_].val != ","):
                rhs = _unwrap(toks[q + 1 : re_])
                if rhs and not any(x.kind == "id" and x.val == nm for x in rhs):
                    rm = match_delims(rhs)
                    if typed_str or (len(rhs) == 1 and rhs[0].kind == "str") or (len(rhs) >= 3 and rhs[0].kind == "id" and rhs[1].val == "(" and rm.get(1) == len(rhs) - 1 and ((rhs[0].val == "String" and str_ok) or rhs[0].val in str_fns)):
                        consts[nm] = tuple((x.kind, x.val) for x in rhs)
            else: consts.pop(nm, None)
            if t.val == "const" and _stmt_has_exit(toks, q + 1, re_, m, is_ts): saw_exit = True
            i = max(i + 1, re_ + (re_ < be and toks[re_].val == ";")); continue
        stmt_start = i == bs or toks[i - 1].val in (";", "}") or (toks[i].line > toks[i - 1].line and not _is_rhs_prev_cont(toks, i - 1, is_ts))
        if (not saw_exit and stmt_start and bare and t.val == "expect" and i + 8 < be and toks[i + 1].val == "(" and m.get(i + 1) == i + 3 and toks[i + 2].kind == "id"
            and toks[i + 4].val == "." and toks[i + 5].kind == "id" and toks[i + 5].val == "toContain" and toks[i + 6].val == "(" and toks[i + 7].kind == "str"):
            arg_end = i + 8 + (i + 8 < be and toks[i + 8].val == ","); end_i = arg_end + 1
            if m.get(i + 6) == arg_end and (end_i >= be or toks[end_i].val == ";" or (toks[end_i].line > toks[end_i - 1].line and toks[end_i].val != "," and not _is_rhs_next_cont(toks, end_i, be, is_ts))):
                nm = toks[i + 2].val
                if seen_decl[nm] == 1 and nm in consts and (lit := unquote_str(toks[i + 7])) is not None and lit and "\\" not in lit:
                    calls.setdefault(nm, Counter())[lit] += 1; i = end_i + (end_i < be and toks[end_i].val == ";"); continue
        re_ = _stmt_rhs_end(toks, i, be, m, is_ts)
        if _stmt_has_exit(toks, i, re_, m, is_ts): saw_exit = True
        i = max(i + 1, re_ + (re_ < be and toks[re_].val == ";"))
    return consts, calls
def _tocontain_merge_credit(
    otoks: list[Tok], obs: int, obe: int, om: dict[int, int], ntoks: list[Tok], nbs: int, nbe: int, nm: dict[int, int],
    is_ts: bool, old_sf: tuple[frozenset[str], frozenset[str], frozenset[str]], new_sf: tuple[frozenset[str], frozenset[str], frozenset[str]],
    *, old_cb_params: tuple[str, ...] = (), cb_params: tuple[str, ...] = (),
) -> int:
    if _assert_globals_mutated(otoks, om, is_ts) or _assert_globals_mutated(ntoks, nm, is_ts): return 0
    common_fns = old_sf[0] & new_sf[0]
    oc, ocalls = _scan_str_consts_and_tocontain(otoks, obs, obe, om, is_ts, common_fns, old_sf[1], old_sf[2], old_cb_params)
    if not ocalls: return 0
    nc, ncalls = _scan_str_consts_and_tocontain(ntoks, nbs, nbe, nm, is_ts, common_fns, new_sf[1], new_sf[2], cb_params)
    credit = 0
    for ident, olits in ocalls.items():
        if ident not in ncalls or oc.get(ident) != nc.get(ident): continue
        common = olits & ncalls[ident]; left_old = Counter(olits - common); rem_new = ncalls[ident] - common
        if sum(left_old.values()) < 2 or not rem_new: continue
        for big in sorted(rem_new.elements(), key=len, reverse=True):
            hits = [s for s in left_old if s in big]; covered = sum(left_old[s] for s in hits)
            if len(hits) >= 2 and covered >= 2:
                credit += covered - 1
                for s in hits: del left_old[s]
    return credit
_KW_NON_CHAIN = frozenset({"new", "typeof", "await", "void", "delete", "yield", "function", "class", "async", "return", "throw", "true", "false", "null", "undefined", "in", "instanceof", "this", "super"})
_OBJ_MUT_TOKS = frozenset({"assign", "defineProperty", "defineProperties", "setPrototypeOf", "Reflect", "deleteProperty"})
def _plain_str_lit(tok: Tok) -> str | None:
    if tok.kind != "str" or len(tok.val) < 2 or tok.val[0] not in ("'", '"') or tok.val[-1] != tok.val[0]: return None
    val = tok.val[1:-1]
    return val if val and "\\" not in val else None
def _pure_id_chain(expr: list[Tok]) -> tuple[str, ...] | None:
    u = _unwrap(expr)
    if not u or len(u) % 2 == 0: return None
    parts: list[str] = []
    for k, tok in enumerate(u):
        if k % 2 == 0:
            if tok.kind != "id" or (k == 0 and tok.val in _KW_NON_CHAIN): return None
            parts.append(tok.val)
        elif tok.val != ".": return None
    return tuple(parts)
def _parse_str_lit_list(expr: list[Tok]) -> tuple[str, ...] | None:
    u = _unwrap(expr)
    if len(u) < 2 or u[0].val != "[" or u[-1].val != "]" or match_delims(u).get(0) != len(u) - 1: return None
    vals: list[str] = []; k = 1; end = len(u) - 1
    while k < end:
        if (s := _plain_str_lit(u[k])) is None: return None
        vals.append(s); k += 1
        if k < end:
            if u[k].val != ",": return None
            k += 1
    return tuple(vals) if len(vals) >= 2 and len(set(vals)) == len(vals) else None
def _parse_keys_target(expr: list[Tok], allow_obj: bool, allow_arr: bool) -> tuple[str, ...] | None:
    u = _unwrap(expr)
    if not u: return None
    rm = match_delims(u)
    if len(u) >= 8 and u[0].val == "[" and rm.get(0) == len(u) - 1 and u[1].val == "..." and u[-5].val == "." and u[-4].kind == "id" and u[-4].val == "keys" and u[-3].val == "(" and u[-2].val == ")" and u[-1].val == "]":
        return _pure_id_chain(u[2:-5])
    if len(u) >= 5 and u[0].kind == "id" and u[1].val == "." and u[2].kind == "id" and u[3].val == "(" and rm.get(3) == len(u) - 1:
        arg = _unwrap(u[4:-1])
        if allow_obj and u[0].val == "Object" and u[2].val == "keys": return _pure_id_chain(arg)
        if allow_arr and u[0].val == "Array" and u[2].val == "from" and len(arg) >= 4 and arg[-4].val == "." and arg[-3].kind == "id" and arg[-3].val == "keys" and arg[-2].val == "(" and arg[-1].val == ")":
            return _pure_id_chain(arg[:-4])
    return None
def _parse_tbd_member(expr: list[Tok], aliases: dict[str, tuple[str, ...]]) -> tuple[tuple[str, ...], str] | None:
    u = _unwrap(expr)
    if len(u) >= 4 and u[-1].val == "]":
        lb = _match_back(u, "]", "[")
        if lb >= 1 and lb + 2 == len(u) - 1 and (key := _plain_str_lit(u[lb + 1])) is not None:
            recv = u[:lb]
            if len(recv) == 1 and recv[0].kind == "id" and recv[0].val in aliases: return aliases[recv[0].val], key
            if (ch := _pure_id_chain(recv)) is not None: return ch, key
    if (ch := _pure_id_chain(u)) is not None and len(ch) >= 2:
        recv_ch, key = ch[:-1], ch[-1]
        if len(recv_ch) == 1 and recv_ch[0] in aliases: return aliases[recv_ch[0]], key
        return recv_ch, key
    return None
def _scan_tobedefined_and_keys_eq(
    toks: list[Tok], bs: int, be: int, m: dict[int, int], is_ts: bool,
    bad: frozenset[str], imp: frozenset[str], cb_params: tuple[str, ...],
) -> tuple[dict[tuple[str, ...], Counter[str]], Counter[tuple[tuple[str, ...], frozenset[str]]], dict[str, tuple[tuple[str, str], ...]], dict[str, set[str]], Counter[str], set[str]]:
    if "expect" in bad or "expect" in cb_params: return {}, Counter(), {}, {}, Counter(), set()
    if any((tk.kind == "id" and tk.val in _OBJ_MUT_TOKS) or _plain_str_lit(tk) in _OBJ_MUT_TOKS for tk in toks[bs:be]): return {}, Counter(), {}, {}, Counter(), set()
    cb_set = set(cb_params); allow_obj = "Object" not in (bad | imp | cb_set); allow_arr = "Array" not in (bad | imp | cb_set)
    dead, mut = _dead_spans(toks, bs, be, m, is_ts), _collect_mutated_ids(toks, bs, be, m, is_ts)
    seen_decl: Counter[str] = Counter(); inits: dict[str, tuple[tuple[str, str], ...]] = {}; init_ids: dict[str, set[str]] = {}; aliases: dict[str, tuple[str, ...]] = {}
    tbd: dict[tuple[str, ...], Counter[str]] = {}; key_eqs: Counter[tuple[tuple[str, ...], frozenset[str]]] = Counter(); saw_exit = False; i = bs
    def _stmt_ok_end(idx: int) -> bool:
        return idx >= be or toks[idx].val == ";" or (toks[idx].line > toks[idx - 1].line and toks[idx].val != "," and not _is_rhs_next_cont(toks, idx, be, is_ts))
    while i < be:
        if hit := next((de for ds, de in dead if ds <= i < de), None): i = hit; continue
        t = toks[i]
        if t.val == ";": i += 1; continue
        bare = t.kind == "id" and _is_bare(toks, i)
        if bare and t.val in ("if", "for", "while", "switch", "with", "try", "do", "function", "class"):
            end_i = _skip_stmt_body(toks, i, be, m, is_ts)
            if t.val not in ("function", "class") and _stmt_has_exit(toks, i, end_i, m, is_ts): saw_exit = True
            i = max(i + 1, end_i); continue
        if bare and t.val in ("return", "throw"):
            saw_exit = True; i = max(i + 1, _stmt_rhs_end(toks, i + 1, be, m, is_ts)); continue
        if t.val == "{" and i in m and m[i] < be:
            if _stmt_has_exit(toks, i + 1, m[i], m, is_ts): saw_exit = True
            i = m[i] + 1; continue
        if bare and t.val in ("const", "let", "var") and i + 1 < be and toks[i + 1].kind == "id":
            nm = toks[i + 1].val; seen_decl[nm] += 1; q = _skip_type(toks, i + 2, be, m, is_ts, ("=", ";", ","))
            re_ = _stmt_rhs_end(toks, q + 1, be, m, is_ts) if q < be and toks[q].val == "=" else q
            if t.val == "const" and seen_decl[nm] == 1 and nm not in mut and nm not in cb_set and q < be and toks[q].val == "=" and (re_ >= be or toks[re_].val != ","):
                rhs = _unwrap(toks[q + 1 : re_])
                if rhs and not any(x.kind == "id" and x.val == nm and (xi == 0 or rhs[xi - 1].val != ".") for xi, x in enumerate(rhs)):
                    if len(rhs) >= 5 and rhs[-4].val == "." and rhs[-3].kind == "id" and rhs[-3].val == "entries" and rhs[-2].val == "(" and rhs[-1].val == ")" and (rch := _pure_id_chain(rhs[:-4])) is not None and rch[0] not in mut and seen_decl[rch[0]] <= 1:
                        aliases[nm] = rch
                    else:
                        inits[nm] = tuple((x.kind, x.val) for x in rhs); init_ids[nm] = {x.val for x in rhs if x.kind == "id"}
            else: inits.pop(nm, None); init_ids.pop(nm, None); aliases.pop(nm, None)
            if t.val == "const" and _stmt_has_exit(toks, q + 1, re_, m, is_ts): saw_exit = True
            i = max(i + 1, re_ + (re_ < be and toks[re_].val == ";")); continue
        stmt_start = i == bs or toks[i - 1].val in (";", "}") or (toks[i].line > toks[i - 1].line and not _is_rhs_prev_cont(toks, i - 1, is_ts))
        if not saw_exit and stmt_start and bare and t.val == "expect" and i + 1 < be and toks[i + 1].val == "(" and (cp := m.get(i + 1)) is not None and cp < be:
            if cp + 4 < be and toks[cp + 1].val == "." and toks[cp + 2].kind == "id" and toks[cp + 3].val == "(" and (mp := m.get(cp + 3)) is not None and mp < be and _stmt_ok_end(mp + 1):
                mname = toks[cp + 2].val
                if mname == "toBeDefined" and mp == cp + 4:
                    if (hit := _parse_tbd_member(toks[i + 2 : cp], aliases)) is not None and hit[0][0] not in mut:
                        tbd.setdefault(hit[0], Counter())[hit[1]] += 1
                    i = mp + 1 + (mp + 1 < be and toks[mp + 1].val == ";"); continue
                if mname in ("toEqual", "toStrictEqual"):
                    if (kch := _parse_keys_target(toks[i + 2 : cp], allow_obj, allow_arr)) is not None and kch[0] not in mut and (kvals := _parse_str_lit_list(toks[cp + 4 : mp])) is not None:
                        key_eqs[(kch, frozenset(kvals))] += 1
                    i = mp + 1 + (mp + 1 < be and toks[mp + 1].val == ";"); continue
        re_ = _stmt_rhs_end(toks, i, be, m, is_ts)
        if _stmt_has_exit(toks, i, re_, m, is_ts): saw_exit = True
        i = max(i + 1, re_ + (re_ < be and toks[re_].val == ";"))
    return tbd, key_eqs, inits, init_ids, seen_decl, mut
def _tobedefined_keys_eq_credit(
    otoks: list[Tok], obs: int, obe: int, om: dict[int, int], ntoks: list[Tok], nbs: int, nbe: int, nm: dict[int, int],
    is_ts: bool, old_sf: tuple[frozenset[str], frozenset[str], frozenset[str]], new_sf: tuple[frozenset[str], frozenset[str], frozenset[str]],
    *, old_cb_params: tuple[str, ...] = (), cb_params: tuple[str, ...] = (),
) -> int:
    if _assert_globals_mutated(otoks, om, is_ts) or _assert_globals_mutated(ntoks, nm, is_ts): return 0
    otbd, oeqs, oinit, oinit_ids, osd, omut = _scan_tobedefined_and_keys_eq(otoks, obs, obe, om, is_ts, old_sf[1], old_sf[2], old_cb_params)
    if not otbd: return 0
    ntbd, neqs, ninit, ninit_ids, nsd, nmut = _scan_tobedefined_and_keys_eq(ntoks, nbs, nbe, nm, is_ts, new_sf[1], new_sf[2], cb_params)
    rem_eqs = neqs - oeqs
    if not rem_eqs: return 0
    def _root_ok(r0: str) -> bool:
        if r0 in omut or r0 in nmut: return False
        if r0 in oinit or r0 in ninit:
            return r0 in oinit and oinit.get(r0) == ninit.get(r0) and not ((oinit_ids[r0] | ninit_ids[r0]) & (omut | nmut))
        return osd[r0] == 0 and nsd[r0] == 0
    credit = 0
    left_map: dict[tuple[str, ...], Counter[str]] = {r: +(cnt - ntbd.get(r, Counter())) for r, cnt in otbd.items()}
    for (chain, keys), count in rem_eqs.items():
        if not _root_ok(chain[0]): continue
        for _ in range(count):
            for root, left_old in left_map.items():
                if not left_old or (chain != root and not (len(chain) == len(root) + 1 and chain[:len(root)] == root)): continue
                hits = [k for k in left_old if k in keys]
                covered = sum(left_old[k] for k in hits)
                if len(hits) >= 2 and covered >= 2:
                    credit += covered - 1
                    for k in hits: del left_old[k]
                    break
    return credit
_BANNED_CTOR_IDS = frozenset({"Object", "Function", "Array", "String", "Number", "Boolean", "Symbol", "BigInt", "undefined", "null", "true", "false", "NaN", "Infinity", "globalThis", "arguments"})
_CTOR_PROTO_BAD = frozenset({"__proto__", "prototype"})
_CTOR_MAP_MUT_TOKS = _OBJ_MUT_TOKS | _CTOR_PROTO_BAD
def _is_valid_ctor_chain(expr: list[Tok]) -> tuple[str, ...] | None:
    ch = _pure_id_chain(expr)
    if ch is None or ch[0] in _BANNED_CTOR_IDS or ch[-1] in _BANNED_CTOR_IDS or any(seg in _CTOR_PROTO_BAD or seg == "constructor" for seg in ch): return None
    return ch
def _parse_ctor_list(expr: list[Tok]) -> tuple[tuple[str, ...], ...] | None:
    u = _unwrap(expr)
    if len(u) < 4 or u[0].val != "[" or u[-1].val != "]" or match_delims(u).get(0) != len(u) - 1: return None
    body = u[1:-1]; parts = _split_top(body, frozenset({","})); ctors: list[tuple[str, ...]] = []
    for idx, (a, b) in enumerate(parts):
        seg = body[a:b]
        if not seg and idx == len(parts) - 1: continue
        if not seg or seg[0].val == "..." or (ch := _is_valid_ctor_chain(seg)) is None: return None
        ctors.append(ch)
    return tuple(ctors) if len(ctors) >= 2 else None
def _parse_ctor_map_target(expr: list[Tok], is_ts: bool) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    u = _unwrap(expr)
    if len(u) < 9 or u[-1].val != ")": return None
    mp_open = _match_back(u, ")", "(")
    if mp_open < 3 or u[mp_open - 1].kind != "id" or u[mp_open - 1].val != "map" or u[mp_open - 2].val != ".": return None
    rch = _pure_id_chain(u[: mp_open - 2])
    if rch is None or rch[0] in _BANNED_CTOR_IDS or any(seg in _CTOR_PROTO_BAD or seg == "constructor" for seg in rch): return None
    inner = _unwrap(u[mp_open + 1 : -1])
    if not inner or inner[-1].val == "," or len(split_args(u, mp_open, len(u) - 1, match_delims(u), is_ts=is_ts)) != 1: return None
    if len(inner) >= 4 and inner[0].kind == "id" and inner[1].kind == "op" and inner[1].val == "=>":
        param, body = inner[0].val, inner[2:]
    elif inner[0].val == "(" and (pcl := match_delims(inner).get(0)) is not None and pcl + 2 < len(inner) and inner[pcl + 1].kind == "op" and inner[pcl + 1].val == "=>":
        ps = inner[1:pcl]
        if not ps or ps[0].kind != "id": return None
        if len(ps) > 1 and (not is_ts or ps[1].val != ":" or any(tk.val in (",", "=", "...") for tk in ps[1:])): return None
        param, body = ps[0].val, inner[pcl + 2 :]
    else: return None
    if param in (_KW_NON_CHAIN | _BANNED_CTOR_IDS | {"expect"}): return None
    bch = _pure_id_chain(body)
    if bch is None or len(bch) < 2 or bch[0] != param or bch[-1] != "constructor" or any(seg in _CTOR_PROTO_BAD or seg == "constructor" for seg in bch[:-1]): return None
    return rch, bch[1:]
def _ctor_map_file_unsafe(toks: list[Tok], m: dict[int, int], is_ts: bool, ctor_roots: set[str]) -> bool:
    n, i = len(toks), 0
    while i < n:
        t = toks[i]
        if t.val in ("{", "[") and i in m and m[i] + 1 < n and (toks[m[i] + 1].val in _INC_ASSIGN_OPS or (i >= 2 and toks[i - 1].val == "(" and toks[i - 2].val in ("for", "await") and toks[m[i] + 1].val in ("of", "in"))) and any(x.kind == "id" and x.val in ctor_roots for x in toks[i + 1 : m[i]]):
            return True
        if t.kind == "id" and _is_bare(toks, i):
            prev, nxt_v = (toks[i - 1].val if i > 0 else ""), (toks[i + 1].val if i + 1 < n else "")
            if t.val in ("const", "let", "var") and i + 1 < n and toks[i + 1].val != ":":
                ds, _ = _walk_decls(toks, i, n, m, is_ts)
                if any(nm in ctor_roots for a, b, _, _ in ds for nm, _ in _pattern_ids(toks, a, a + 1 if a == b else b + 1, m, is_ts)): return True
                i += 1; continue
            if t.val in ctor_roots and (prev in ("delete", "++", "--") or nxt_v in _INC_ASSIGN_OPS or (prev == "function" or (i >= 2 and prev == "*" and toks[i - 2].val == "function")) or (prev == "(" and i >= 2 and toks[i - 2].val in ("for", "await") and nxt_v in ("of", "in"))):
                return True
        prop = t.val if (t.kind == "id" and t.val in ("map", "constructor", "prototype") and i > 0 and toks[i - 1].val in (".", "?.")) else (_plain_str_lit(t) if (i > 0 and toks[i - 1].val == "[" and _plain_str_lit(t) in ("map", "constructor", "prototype")) else None)
        if prop is not None:
            after = i + 2 if (toks[i - 1].val == "[" and i + 1 < n and toks[i + 1].val == "]") else i + 1
            j = i - 1
            while j >= 0 and (toks[j].val in (".", "?.", "[", "]", "(", ")") or (toks[j].kind in ("id", "str", "num") and toks[j].val != "delete")): j -= 1
            if j >= 0 and toks[j].kind == "id" and toks[j].val == "delete" and _is_bare(toks, j): return True
            if prop == "prototype":
                k = after
                while k < n:
                    if toks[k].val in (".", "?.") and k + 1 < n and toks[k + 1].kind == "id": k += 2
                    elif toks[k].val == "[" and k in m: k = m[k] + 1
                    elif toks[k].val == ")": k += 1
                    else: break
                if k < n and toks[k].val in _INC_ASSIGN_OPS: return True
                st, en = i, i + 1
                while st > 0 and toks[st - 1].val not in (";", "{", "}") and not (toks[st - 1].line < toks[st].line and not _is_rhs_prev_cont(toks, st - 1, is_ts) and not _is_rhs_next_cont(toks, st, n, is_ts)): st -= 1
                while en < n and toks[en].val not in (";", "{", "}") and not (toks[en].line > toks[en - 1].line and not _is_rhs_prev_cont(toks, en - 1, is_ts) and not _is_rhs_next_cont(toks, en, n, is_ts)): en += 1
                if any((toks[x].kind == "id" and toks[x].val in _OBJ_MUT_TOKS) or _plain_str_lit(toks[x]) in _OBJ_MUT_TOKS for x in range(st, en)): return True
            elif after < n and toks[after].val in _INC_ASSIGN_OPS: return True
        i += 1
    return False
def _scan_io_and_ctor_map(toks: list[Tok], bs: int, be: int, m: dict[int, int], is_ts: bool, bad: frozenset[str], cb_params: tuple[str, ...]) -> tuple[int, set[tuple[str, ...]], Counter[tuple[tuple[str, ...], tuple[str, ...], tuple[tuple[str, ...], ...]]]]:
    if "expect" in bad or "expect" in cb_params: return 0, set(), Counter()
    if any((tk.kind == "id" and tk.val in _CTOR_MAP_MUT_TOKS) or _plain_str_lit(tk) in _CTOR_MAP_MUT_TOKS for tk in toks[bs:be]): return 0, set(), Counter()
    cb_set, dead, mut = set(cb_params), _dead_spans(toks, bs, be, m, is_ts), _collect_mutated_ids(toks, bs, be, m, is_ts)
    lit_ids: set[str] = set(); local_decls: set[str] = set(); io_cnt = 0; io_ctors: set[tuple[str, ...]] = set(); cme: Counter = Counter(); saw_exit = False; i = bs
    def _stmt_ok_end(idx: int) -> bool:
        return idx >= be or toks[idx].val == ";" or (toks[idx].line > toks[idx - 1].line and toks[idx].val != "," and not _is_rhs_next_cont(toks, idx, be, is_ts))
    while i < be and not saw_exit:
        if hit := next((de for ds, de in dead if ds <= i < de), None): i = hit; continue
        t = toks[i]
        if t.val == ";": i += 1; continue
        bare = t.kind == "id" and _is_bare(toks, i)
        if bare and t.val in ("if", "for", "while", "switch", "with", "try", "do", "function", "class"):
            if t.val in ("function", "class") and i + 1 < be and toks[i + 1].kind == "id": local_decls.add(toks[i + 1].val)
            end_i = _skip_stmt_body(toks, i, be, m, is_ts)
            if t.val not in ("function", "class") and _stmt_has_exit(toks, i, end_i, m, is_ts): saw_exit = True
            i = max(i + 1, end_i); continue
        if bare and t.val in ("return", "throw"):
            saw_exit = True; i = max(i + 1, _stmt_rhs_end(toks, i + 1, be, m, is_ts)); continue
        if t.val == "{" and i in m and m[i] < be:
            if _stmt_has_exit(toks, i + 1, m[i], m, is_ts): saw_exit = True
            i = m[i] + 1; continue
        if bare and t.val in ("const", "let", "var"):
            dpos = i + 1
            while dpos < be:
                q = dpos
                if toks[dpos].val in ("{", "[") and dpos in m and m[dpos] < be:
                    pe = m[dpos] + 1; local_decls.update(nm for nm, _ in _pattern_ids(toks, dpos, pe, m, is_ts))
                    q = _skip_type(toks, pe, be, m, is_ts, ("=", ";", ","))
                    re_ = _stmt_rhs_end(toks, q + 1, be, m, is_ts) if q < be and toks[q].val == "=" else q
                elif toks[dpos].kind == "id":
                    nm = toks[dpos].val; local_decls.add(nm); q = _skip_type(toks, dpos + 1, be, m, is_ts, ("=", ";", ","))
                    re_ = _stmt_rhs_end(toks, q + 1, be, m, is_ts) if q < be and toks[q].val == "=" else q
                    if q < be and toks[q].val == "=" and _is_literal_actual(toks[q + 1 : re_], lit_ids): lit_ids.add(nm)
                    else: lit_ids.discard(nm)
                else: re_ = _stmt_rhs_end(toks, dpos, be, m, is_ts)
                if _stmt_has_exit(toks, q + 1 if q < be and toks[q].val == "=" else dpos, re_, m, is_ts): saw_exit = True
                dpos = re_
                if dpos < be and toks[dpos].val == ",": dpos += 1; continue
                break
            i = max(i + 1, dpos + (dpos < be and toks[dpos].val == ";")); continue
        stmt_start = i == bs or toks[i - 1].val in (";", "}") or (toks[i].line > toks[i - 1].line and not _is_rhs_prev_cont(toks, i - 1, is_ts))
        if stmt_start and bare and t.val == "expect" and i + 1 < be and toks[i + 1].val == "(" and (cp := m.get(i + 1)) is not None and cp < be:
            if cp + 4 < be and toks[cp + 1].val == "." and toks[cp + 2].kind == "id" and toks[cp + 3].val == "(" and (mp := m.get(cp + 3)) is not None and mp < be and _stmt_ok_end(mp + 1):
                mname, actual, arg = toks[cp + 2].val, toks[i + 2 : cp], toks[cp + 4 : mp]
                if mname == "toBeInstanceOf" and not _is_literal_actual(actual, lit_ids) and (cch := _is_valid_ctor_chain(arg)) is not None and cch[0] not in (mut | local_decls | cb_set):
                    io_cnt += 1; io_ctors.add(cch)
                    i = mp + 1 + (mp + 1 < be and toks[mp + 1].val == ";"); continue
                if mname in ("toEqual", "toStrictEqual") and (target := _parse_ctor_map_target(actual, is_ts)) is not None and (ctors := _parse_ctor_list(arg)) is not None:
                    if target[0][0] not in (mut | lit_ids | cb_set) and all(c[0] not in (mut | local_decls | cb_set) for c in ctors):
                        cme[(target[0], target[1], ctors)] += 1
                    i = mp + 1 + (mp + 1 < be and toks[mp + 1].val == ";"); continue
        re_ = _stmt_rhs_end(toks, i, be, m, is_ts)
        if _stmt_has_exit(toks, i, re_, m, is_ts): saw_exit = True
        i = max(i + 1, re_ + (re_ < be and toks[re_].val == ";"))
    return io_cnt, io_ctors, cme
def _tobeinstanceof_ctor_map_credit(
    otoks: list[Tok], obs: int, obe: int, om: dict[int, int], ntoks: list[Tok], nbs: int, nbe: int, nm: dict[int, int],
    is_ts: bool, old_bad: frozenset[str], new_bad: frozenset[str], *, old_cb_params: tuple[str, ...] = (), cb_params: tuple[str, ...] = (),
) -> int:
    if _assert_globals_mutated(otoks, om, is_ts) or _assert_globals_mutated(ntoks, nm, is_ts): return 0
    old_io, old_ctors, old_cme = _scan_io_and_ctor_map(otoks, obs, obe, om, is_ts, old_bad, old_cb_params)
    if old_io < 2: return 0
    new_io, _, new_cme = _scan_io_and_ctor_map(ntoks, nbs, nbe, nm, is_ts, new_bad, cb_params)
    rem_io, rem_cme = old_io - new_io, new_cme - old_cme
    if rem_io < 2 or not rem_cme: return 0
    ctor_roots = {c[0] for (_, _, ctors) in rem_cme for c in ctors}
    if _ctor_map_file_unsafe(ntoks, nm, is_ts, ctor_roots): return 0
    credit = 0
    for key in rem_cme:
        if key in old_cme: continue
        ctors = key[2]
        if any(c in old_ctors for c in ctors) and rem_io >= len(ctors): credit += len(ctors) - 1; rem_io -= len(ctors)
    return credit
_REGEX_PROBES = ("", " ", "a", "b", "0", "x", "1", "Z", "\n")
_JS_RX_FLAGS = frozenset("gimsuyd")
_THROW_MATCHERS = frozenset({"toThrow", "toThrowError"})
_CHAI_ASSERT_MODS = frozenset({"vitest", "chai"})
def _parse_js_regex_nontrivial(tok: Tok) -> bool:
    if tok.kind != "regex" or not tok.val.startswith("/") or (end := tok.val.rfind("/")) <= 1: return False
    pat, raw_flags = tok.val[1:end], tok.val[end + 1 :]
    if len(pat.strip()) < 2 or not all(ch in _JS_RX_FLAGS for ch in raw_flags): return False
    esc = in_cls = False
    for ch in pat:
        if esc: esc = False; continue
        if ch == "\\": esc = True; continue
        if ch == "[" and not in_cls: in_cls = True
        elif ch == "]" and in_cls: in_cls = False
        elif ch == "|" and not in_cls: return False
    flags = (re.I if "i" in raw_flags else 0) | (re.M if "m" in raw_flags else 0) | (re.S if "s" in raw_flags else 0)
    try: rx = re.compile(pat, flags)
    except re.error: return False
    return all(rx.search(s) is None for s in _REGEX_PROBES)
def _is_nontrivial_throw_arg(tok: Tok) -> bool:
    return ((s := _plain_str_lit(tok)) is not None and len(s.strip()) >= 2) or _parse_js_regex_nontrivial(tok)
def _is_nontrivial_obj_props(inner: list[Tok]) -> bool:
    if len(inner) < 2 or inner[0].val != "{" or inner[-1].val != "}" or match_delims(inner).get(0) != len(inner) - 1: return False
    body = inner[1:-1]
    if not body: return False
    parts = _split_top(body, frozenset({","})); seen: set[str] = set(); has_good = False
    for idx, (a, b) in enumerate(parts):
        seg = body[a:b]
        if not seg and idx == len(parts) - 1: continue
        if not seg or seg[0].val == "...": return False
        key = seg[0].val if seg[0].kind == "id" else (_plain_str_lit(seg[0]) if seg[0].kind == "str" else None)
        if key is None or key == "__proto__" or key in seen or len(seg) < 3 or seg[1].val != ":": return False
        seen.add(key); val = _unwrap(seg[2:])
        if len(val) == 1 and _is_nontrivial_throw_arg(val[0]): has_good = True
    return has_good
def _is_nontrivial_throw_matcher(expr: list[Tok]) -> bool:
    u = _unwrap(expr)
    if not u or u[0].val == "...": return False
    if len(u) == 1: return _is_nontrivial_throw_arg(u[0])
    if len(u) >= 5 and u[0].kind == "id" and u[0].val == "expect" and u[1].val == "." and u[2].kind == "id" and u[3].val == "(" and u[-1].val == ")":
        if match_delims(u).get(3) != len(u) - 1: return False
        meth, inner = u[2].val, _unwrap(u[4:-1])
        if meth == "stringContaining": return len(inner) == 1 and (s := _plain_str_lit(inner[0])) is not None and len(s.strip()) >= 2
        if meth == "stringMatching": return len(inner) == 1 and _is_nontrivial_throw_arg(inner[0])
        if meth == "objectContaining": return _is_nontrivial_obj_props(inner)
    return False
def _assert_import_kind(toks: list[Tok], m: dict[int, int], is_ts: bool) -> tuple[str, bool]:
    sources: set[str] = set(); n, i = len(toks), 0
    while i < n:
        t = toks[i]
        if t.kind == "id" and t.val == "import" and _is_bare(toks, i) and i + 1 < n and toks[i + 1].val not in ("(", "."):
            is_type_imp = is_ts and toks[i + 1].kind == "id" and toks[i + 1].val == "type" and i + 2 < n and toks[i + 2].val not in ("from", ",")
            j = i + 1 + is_type_imp; bound: list[tuple[str, bool]] = []; mod_tok: Tok | None = None
            while j < n and toks[j].val != ";" and not (j > i + 1 and toks[j].line > toks[j - 1].line and toks[j - 1].val not in (",", "{", "from", "as")):
                if toks[j].val == "from":
                    mod_tok = toks[j + 1] if j + 1 < n and toks[j + 1].kind == "str" else None; j += 1 + (mod_tok is not None); break
                if toks[j].val == "{" and j in m and m[j] < n:
                    for ea, eb in _arg_bounds(toks, j, m[j], m, is_ts):
                        sp = [x for x in toks[ea:eb] if not (x.kind == "id" and x.val == "type")]
                        if len(sp) >= 3 and sp[1].val == "as" and sp[2].kind == "id":
                            if sp[2].val == "assert": bound.append((sp[0].val, False))
                        elif sp and sp[0].kind == "id" and sp[0].val == "assert":
                            bound.append(("assert", False))
                    j = m[j] + 1; continue
                if toks[j].val == "*" and j + 2 < n and toks[j + 1].val == "as" and toks[j + 2].kind == "id":
                    if toks[j + 2].val == "assert": bound.append(("*", True))
                    j += 3; continue
                if toks[j].kind == "id" and toks[j].val not in ("as", "type") and toks[j].val == "assert":
                    bound.append(("default", True))
                j += 1
            if not is_type_imp and bound:
                mod = unquote_str(mod_tok) if mod_tok is not None else None
                for orig, is_def_or_ns in bound:
                    if not is_def_or_ns and mod in _CHAI_ASSERT_MODS and orig == "assert": sources.add("chai")
                    elif mod in _NODE_ASSERT_MODS and (is_def_or_ns or orig in ("assert", "strict", "default")): sources.add("node")
                    else: return "", False
            i = max(i + 1, j); continue
        i += 1
    if len(sources) > 1: return "", False
    return (next(iter(sources)) if sources else ""), True
def _is_nontrivial_assert_throw_matcher(margs: list[list[Tok]], assert_kind: str) -> bool:
    if len(margs) < 2 or len(margs) > 4 or any(a and a[0].val == "..." for a in margs): return False
    u1 = _unwrap(margs[1])
    if assert_kind == "chai":
        if len(u1) == 1 and _is_nontrivial_throw_arg(u1[0]): return True
        if len(margs) >= 3 and len(u1) == 1 and u1[0].kind == "id" and u1[0].val in _SAFE_FRESH_CTORS:
            u2 = _unwrap(margs[2])
            return len(u2) == 1 and _is_nontrivial_throw_arg(u2[0])
        return False
    if len(margs) not in (2, 3): return False
    if assert_kind == "node":
        return _parse_js_regex_nontrivial(u1[0]) if len(u1) == 1 else _is_nontrivial_obj_props(u1)
    return len(u1) == 1 and _parse_js_regex_nontrivial(u1[0])
def _throw_actual_ok(toks: list[Tok], a_start: int, a_end: int, m: dict[int, int], is_ts: bool, is_rej: bool, *, allow_rej_cb: bool = False) -> bool:
    while a_start < a_end and toks[a_start].val == "(" and m.get(a_start) == a_end - 1: a_start += 1; a_end -= 1
    if a_start >= a_end or toks[a_start].val == "...": return False
    if any(toks[idx].kind == "id" and toks[idx].val == "throw" and _is_bare(toks, idx) for idx in range(a_start, a_end)): return False
    if is_rej:
        if any(idx + 2 < a_end and toks[idx].kind == "id" and toks[idx].val == "Promise" and _is_bare(toks, idx) and toks[idx + 1].val == "." and toks[idx + 2].val in ("reject", "resolve") for idx in range(a_start, a_end)): return False
        if (cb := _extract_cb(toks, a_start, a_end, m, is_ts, True)) is not None and cb[2] == a_end:
            return allow_rej_cb and cb[0] < cb[1] and any(toks[idx].val == "(" for idx in range(cb[0], cb[1]))
        if a_end - a_start == 1: return toks[a_start].kind == "id" and toks[a_start].val not in ("undefined", "null", "true", "false")
        return any(toks[idx].val == "(" for idx in range(a_start, a_end))
    if (cb := _extract_cb(toks, a_start, a_end, m, is_ts, True)) is None or cb[2] != a_end or cb[4]: return False
    return cb[0] < cb[1] and any(toks[idx].val == "(" for idx in range(cb[0], cb[1]))
def _verified_throws_credits(
    toks: list[Tok], bs: int, be: int, m: dict[int, int], is_ts: bool,
    bad: frozenset[str], cb_params: tuple[str, ...],
) -> tuple[int, int]:
    if _assert_globals_mutated(toks, m, is_ts): return 0, 0
    body_mut = _collect_mutated_ids(toks, bs, be, m, is_ts)
    exp_ok = "expect" not in (bad | body_mut) and "expect" not in cb_params
    assert_kind, imp_ok = _assert_import_kind(toks, m, is_ts)
    assert_ok = imp_ok and "assert" not in (bad | body_mut) and "assert" not in cb_params
    if not exp_ok and not assert_ok: return 0, 0
    dead = _dead_spans(toks, bs, be, m, is_ts); vt = vm = 0
    def _stmt_ok_end(idx: int, end_i: int) -> bool:
        return idx >= end_i or toks[idx].val == ";" or (toks[idx].line > toks[idx - 1].line and toks[idx].val != "," and not _is_rhs_next_cont(toks, idx, end_i, is_ts))
    def _walk(s: int, e: int) -> None:
        nonlocal vt, vm; saw_exit = False; i = s
        while i < e and not saw_exit:
            if hit := next((de for ds, de in dead if ds <= i < de), None): i = hit; continue
            t = toks[i]
            if t.val == ";": i += 1; continue
            bare = t.kind == "id" and _is_bare(toks, i)
            if bare and t.val == "try" and i + 1 < e and toks[i + 1].val == "{" and (tb_end := m.get(i + 1)) is not None and tb_end < e:
                after = tb_end + 1
                if after < e and toks[after].kind == "id" and _is_bare(toks, after) and toks[after].val == "catch":
                    end_i = _skip_stmt_body(toks, i, e, m, is_ts)
                    j = after + 1
                    if j < e and toks[j].val == "(" and j in m: j = m[j] + 1
                    if j < e and toks[j].val == "{" and j in m: j = m[j] + 1
                    if j + 1 < e and toks[j].kind == "id" and _is_bare(toks, j) and toks[j].val == "finally" and toks[j + 1].val == "{" and (fb_end := m.get(j + 1)) is not None and fb_end < e:
                        _walk(j + 2, fb_end); end_i = fb_end + 1
                    if _stmt_has_exit(toks, i, end_i, m, is_ts): saw_exit = True
                    i = max(i + 1, end_i); continue
                if after + 1 < e and toks[after].kind == "id" and _is_bare(toks, after) and toks[after].val == "finally" and toks[after + 1].val == "{" and (fb_end := m.get(after + 1)) is not None and fb_end < e:
                    _walk(i + 2, tb_end); _walk(after + 2, fb_end)
                    if _stmt_has_exit(toks, i, fb_end + 1, m, is_ts): saw_exit = True
                    i = fb_end + 1; continue
                end_i = _skip_stmt_body(toks, i, e, m, is_ts)
                if _stmt_has_exit(toks, i, end_i, m, is_ts): saw_exit = True
                i = max(i + 1, end_i); continue
            if bare and t.val in ("if", "for", "while", "switch", "with", "do", "function", "class"):
                end_i = _skip_stmt_body(toks, i, e, m, is_ts)
                if t.val not in ("function", "class") and _stmt_has_exit(toks, i, end_i, m, is_ts): saw_exit = True
                i = max(i + 1, end_i); continue
            if t.val == "{" and (b_end := m.get(i)) is not None and b_end < e:
                _walk(i + 1, b_end)
                if _stmt_has_exit(toks, i + 1, b_end, m, is_ts): saw_exit = True
                i = b_end + 1; continue
            stmt_start = i == s or toks[i - 1].val in (";", "}") or (toks[i].line > toks[i - 1].line and not _is_rhs_prev_cont(toks, i - 1, is_ts))
            if stmt_start:
                j, ret, awaited = i, False, False
                if toks[j].kind == "id" and _is_bare(toks, j) and toks[j].val in ("break", "continue", "throw"):
                    saw_exit = True; i = max(i + 1, _stmt_rhs_end(toks, j + 1, e, m, is_ts)); continue
                if toks[j].kind == "id" and _is_bare(toks, j) and toks[j].val == "return": ret = True; j += 1
                elif assert_ok and toks[j].kind == "id" and _is_bare(toks, j) and toks[j].val in ("const", "let", "var") and j + 1 < e and toks[j + 1].kind == "id":
                    q = _skip_type(toks, j + 2, e, m, is_ts, ("=", ";", ","))
                    if q < e and toks[q].val == "=": j = q + 1
                if j < e and toks[j].kind == "id" and _is_bare(toks, j) and toks[j].val == "await": awaited = True; j += 1
                if exp_ok and j < e and toks[j].kind == "id" and toks[j].val == "expect" and _is_bare(toks, j):
                    lp = skip_generic(toks, j + 1) if is_ts and j + 1 < e and toks[j + 1].val == "<" else j + 1
                    if lp < e and toks[lp].val == "(" and (cp := m.get(lp)) is not None and cp < e:
                        k, is_rej = cp + 1, False
                        if k + 1 < e and toks[k].val == "." and toks[k + 1].kind == "id" and toks[k + 1].val == "rejects": is_rej = True; k += 2
                        if k + 3 < e and toks[k].val == "." and toks[k + 1].kind == "id" and toks[k + 1].val in _THROW_MATCHERS and toks[k + 2].val == "(" and (mp := m.get(k + 2)) is not None and mp < e and _stmt_ok_end(mp + 1, e):
                            if (not is_rej or awaited or ret) and _throw_actual_ok(toks, lp + 1, cp, m, is_ts, is_rej):
                                margs = split_args(toks, k + 2, mp, m, is_ts=is_ts)
                                vt += 1; vm += int(len(margs) == 1 and _is_nontrivial_throw_matcher(margs[0]))
                            if ret: saw_exit = True
                            i = mp + 1 + (mp + 1 < e and toks[mp + 1].val == ";"); continue
                if assert_ok and j + 3 < e and toks[j].kind == "id" and toks[j].val == "assert" and _is_bare(toks, j) and toks[j + 1].val == "." and toks[j + 2].kind == "id" and toks[j + 2].val in _ASSERT_THROWS and toks[j + 3].val == "(" and (mp := m.get(j + 3)) is not None and mp < e and _stmt_ok_end(mp + 1, e):
                    is_rej = toks[j + 2].val == "rejects"
                    bounds = _arg_bounds(toks, j + 3, mp, m, is_ts)
                    if bounds and (not is_rej or awaited or ret) and _throw_actual_ok(toks, bounds[0][0], bounds[0][1], m, is_ts, is_rej, allow_rej_cb=True):
                        margs = split_args(toks, j + 3, mp, m, is_ts=is_ts)
                        vt += 1; vm += int(_is_nontrivial_assert_throw_matcher(margs, assert_kind))
                    if ret: saw_exit = True
                    i = mp + 1 + (mp + 1 < e and toks[mp + 1].val == ";"); continue
                if ret: saw_exit = True
            re_ = _stmt_rhs_end(toks, i, e, m, is_ts)
            if _stmt_has_exit(toks, i, re_, m, is_ts): saw_exit = True
            i = max(i + 1, re_ + (re_ < e and toks[re_].val == ";"))
    _walk(bs, be); return vt, vm
def _is_trivial_expect_any(u: list[Tok]) -> bool:
    if len(u) < 5 or u[0].kind != "id" or u[0].val != "expect" or u[1].val != "." or u[2].kind != "id" or u[3].val != "(" or u[-1].val != ")": return False
    if match_delims(u).get(3) != len(u) - 1: return False
    if u[2].val == "anything": return len(u) == 5
    if u[2].val == "any":
        inner = _unwrap(u[4:-1])
        return len(inner) == 1 and inner[0].kind == "id" and inner[0].val in ("Object", "Function")
    return False
def _is_literal_actual(expr: list[Tok], lit_ids: frozenset[str] | set[str], *, reject_promise: bool = False) -> bool:
    u = _unwrap(expr)
    if not u or u[0].val == "...": return True
    if any(tok.kind == "id" and tok.val == "throw" and _is_bare(u, idx) for idx, tok in enumerate(u)): return True
    if reject_promise and any(idx + 2 < len(u) and u[idx].kind == "id" and u[idx].val == "Promise" and _is_bare(u, idx) and u[idx + 1].val == "." and u[idx + 2].val in ("resolve", "reject") for idx in range(len(u))): return True
    if _lit_val(u) is not None or _wrap_eq(u, "{", "}") or _wrap_eq(u, "[", "]"): return True
    if len(u) == 1 and u[0].kind == "id" and (u[0].val in lit_ids or u[0].val in ("undefined", "null", "true", "false", "NaN", "Infinity", "globalThis", "Object", "Array")): return True
    if len(u) >= 4 and u[0].kind == "id" and u[0].val == "new" and u[1].kind == "id" and u[1].val == "Object" and u[2].val == "(": return True
    if len(u) >= 5 and u[0].kind == "id" and u[0].val == "Object" and u[1].val == "." and u[2].kind == "id" and u[2].val == "create" and u[3].val == "(": return True
    return False
def _is_self_prop_val(actual_chain: tuple[str, ...] | None, key: str, val: list[Tok]) -> bool:
    if actual_chain is None: return False
    v = _unwrap(val); klen = len(actual_chain) * 2 - 1
    if len(v) < klen + 2 or _pure_id_chain(v[:klen]) != actual_chain: return False
    rest = v[klen:]
    return (len(rest) == 2 and rest[0].val == "." and rest[1].kind == "id" and rest[1].val == key) or (len(rest) == 3 and rest[0].val == "[" and rest[2].val == "]" and _plain_str_lit(rest[1]) == key)
def _is_nontrivial_mo_val(val: list[Tok], depth: int) -> bool:
    u = _unwrap(val)
    if not u or u[0].val == "..." or _is_trivial_expect_any(u): return False
    if len(u) == 1:
        if u[0].kind == "id" and u[0].val in ("undefined", "NaN"): return False
        if u[0].kind == "str":
            s = unquote_str(u[0])
            return s is not None and bool(s.strip())
    if _wrap_eq(u, "{", "}"): return _mo_valid_key_count(u, None, depth + 1) >= 1
    if _wrap_eq(u, "[", "]"): return bool(u[1:-1])
    return True
def _mo_valid_key_count(expr: list[Tok], actual_chain: tuple[str, ...] | None = None, depth: int = 0) -> int:
    u = _unwrap(expr)
    if depth >= 4 or not _wrap_eq(u, "{", "}") or not u[1:-1]: return 0
    body = u[1:-1]; parts = _split_top(body, frozenset({","})); seen: set[str] = set(); good = 0
    for idx, (a, b) in enumerate(parts):
        seg = body[a:b]
        if not seg and idx == len(parts) - 1: continue
        if not seg or seg[0].val in ("...", "["): return 0
        key = seg[0].val if seg[0].kind == "id" else (_plain_str_lit(seg[0]) if seg[0].kind == "str" else None)
        if key is None or key == "__proto__" or key in seen: return 0
        seen.add(key)
        if len(seg) == 1:
            if seg[0].kind == "id" and key not in ("undefined", "NaN", "Infinity", "null", "true", "false", "arguments"): good += 1
        elif len(seg) >= 3 and seg[1].val == ":":
            if not _is_self_prop_val(actual_chain, key, seg[2:]) and _is_nontrivial_mo_val(seg[2:], depth): good += 1
        else: return 0
    return good
def _verified_match_object_credits(
    toks: list[Tok], bs: int, be: int, m: dict[int, int], is_ts: bool,
    bad: frozenset[str], cb_params: tuple[str, ...],
) -> int:
    if _assert_globals_mutated(toks, m, is_ts): return 0
    body_mut = _collect_mutated_ids(toks, bs, be, m, is_ts)
    if "expect" in (bad | body_mut) or "expect" in cb_params: return 0
    dead = _dead_spans(toks, bs, be, m, is_ts); lit_ids: set[str] = set(); extra = 0
    def _stmt_ok_end(idx: int, end_i: int) -> bool:
        return idx >= end_i or toks[idx].val == ";" or (toks[idx].line > toks[idx - 1].line and toks[idx].val != "," and not _is_rhs_next_cont(toks, idx, end_i, is_ts))
    def _walk(s: int, e: int) -> None:
        nonlocal extra; saw_exit = False; i = s
        while i < e and not saw_exit:
            if hit := next((de for ds, de in dead if ds <= i < de), None): i = hit; continue
            t = toks[i]
            if t.val == ";": i += 1; continue
            bare = t.kind == "id" and _is_bare(toks, i)
            if bare and t.val == "try" and i + 1 < e and toks[i + 1].val == "{" and (tb_end := m.get(i + 1)) is not None and tb_end < e:
                after = tb_end + 1
                if after < e and toks[after].kind == "id" and _is_bare(toks, after) and toks[after].val == "catch":
                    end_i = _skip_stmt_body(toks, i, e, m, is_ts); j = after + 1
                    if j < e and toks[j].val == "(" and j in m: j = m[j] + 1
                    if j < e and toks[j].val == "{" and j in m: j = m[j] + 1
                    if j + 1 < e and toks[j].kind == "id" and _is_bare(toks, j) and toks[j].val == "finally" and toks[j + 1].val == "{" and (fb_end := m.get(j + 1)) is not None and fb_end < e:
                        _walk(j + 2, fb_end); end_i = fb_end + 1
                    if _stmt_has_exit(toks, i, end_i, m, is_ts): saw_exit = True
                    i = max(i + 1, end_i); continue
                if after + 1 < e and toks[after].kind == "id" and _is_bare(toks, after) and toks[after].val == "finally" and toks[after + 1].val == "{" and (fb_end := m.get(after + 1)) is not None and fb_end < e:
                    _walk(i + 2, tb_end); _walk(after + 2, fb_end)
                    if _stmt_has_exit(toks, i, fb_end + 1, m, is_ts): saw_exit = True
                    i = fb_end + 1; continue
                end_i = _skip_stmt_body(toks, i, e, m, is_ts)
                if _stmt_has_exit(toks, i, end_i, m, is_ts): saw_exit = True
                i = max(i + 1, end_i); continue
            if bare and t.val in ("if", "for", "while", "switch", "with", "do", "function", "class"):
                end_i = _skip_stmt_body(toks, i, e, m, is_ts)
                if t.val not in ("function", "class") and _stmt_has_exit(toks, i, end_i, m, is_ts): saw_exit = True
                i = max(i + 1, end_i); continue
            if t.val == "{" and (b_end := m.get(i)) is not None and b_end < e:
                _walk(i + 1, b_end)
                if _stmt_has_exit(toks, i + 1, b_end, m, is_ts): saw_exit = True
                i = b_end + 1; continue
            if bare and t.val in ("const", "let", "var"):
                dpos = i + 1
                while dpos < e:
                    if toks[dpos].kind != "id":
                        dpos = _stmt_rhs_end(toks, dpos, e, m, is_ts)
                    else:
                        nm = toks[dpos].val; q = _skip_type(toks, dpos + 1, e, m, is_ts, ("=", ";", ","))
                        re_ = _stmt_rhs_end(toks, q + 1, e, m, is_ts) if q < e and toks[q].val == "=" else q
                        if q < e and toks[q].val == "=" and _is_literal_actual(toks[q + 1 : re_], lit_ids): lit_ids.add(nm)
                        if _stmt_has_exit(toks, q + 1, re_, m, is_ts): saw_exit = True
                        dpos = re_
                    if dpos < e and toks[dpos].val == ",": dpos += 1; continue
                    break
                i = max(i + 1, dpos + (dpos < e and toks[dpos].val == ";")); continue
            stmt_start = i == s or toks[i - 1].val in (";", "}") or (toks[i].line > toks[i - 1].line and not _is_rhs_prev_cont(toks, i - 1, is_ts))
            if stmt_start:
                j, ret, awaited = i, False, False
                if toks[j].kind == "id" and _is_bare(toks, j) and toks[j].val in ("break", "continue", "throw"):
                    saw_exit = True; i = max(i + 1, _stmt_rhs_end(toks, j + 1, e, m, is_ts)); continue
                if toks[j].kind == "id" and _is_bare(toks, j) and toks[j].val == "return": ret = True; j += 1
                if j < e and toks[j].kind == "id" and _is_bare(toks, j) and toks[j].val == "await": awaited = True; j += 1
                if j < e and toks[j].kind == "id" and toks[j].val == "expect" and _is_bare(toks, j):
                    lp = skip_generic(toks, j + 1) if is_ts and j + 1 < e and toks[j + 1].val == "<" else j + 1
                    if lp < e and toks[lp].val == "(" and (cp := m.get(lp)) is not None and cp < e:
                        k, is_res = cp + 1, False
                        if k + 1 < e and toks[k].val == "." and toks[k + 1].kind == "id" and toks[k + 1].val == "resolves": is_res = True; k += 2
                        if k + 3 < e and toks[k].val == "." and toks[k + 1].kind == "id" and toks[k + 1].val == "toMatchObject" and toks[k + 2].val == "(" and (mp := m.get(k + 2)) is not None and mp < e and _stmt_ok_end(mp + 1, e):
                            actual = toks[lp + 1 : cp]
                            if (not is_res or awaited or ret) and not _is_literal_actual(actual, lit_ids, reject_promise=is_res):
                                margs = split_args(toks, k + 2, mp, m, is_ts=is_ts)
                                if len(margs) == 1 and (kcnt := _mo_valid_key_count(margs[0], _pure_id_chain(actual))) >= 2: extra += kcnt - 1
                            if ret: saw_exit = True
                            i = mp + 1 + (mp + 1 < e and toks[mp + 1].val == ";"); continue
                if ret: saw_exit = True
            re_ = _stmt_rhs_end(toks, i, e, m, is_ts)
            if _stmt_has_exit(toks, i, re_, m, is_ts): saw_exit = True
            i = max(i + 1, re_ + (re_ < e and toks[re_].val == ";"))
    _walk(bs, be); return extra
def _scan_ts_tampering_moves(
    path: str, old_src: str, new_src: str, *,
    _old_parsed: tuple[list[Tok], list[Comment], dict[int, int]] | None = None,
    _new_parsed: tuple[list[Tok], list[Comment], dict[int, int]] | None = None,
    preset: str = "standard",
) -> tuple[list[Finding], list[tuple], list[tuple]]:
    """Scan TS/JS test tampering and return (findings, deleted_moves, added_moves)."""
    if preset not in ("standard", "strict"): raise ValueError(f"invalid preset: {preset!r}")
    cond_sk_sev = Severity.ERROR if preset == "strict" else Severity.WARNING
    if _old_parsed is None: otoks, ocms = tokenize_ts(old_src); om = match_delims(otoks)
    else: otoks, ocms, om = _old_parsed
    if _new_parsed is None: ntoks, ncms = tokenize_ts(new_src); nm = match_delims(ntoks)
    else: ntoks, ncms, nm = _new_parsed
    is_ts = is_ts_path(path)
    old_un, old_r, old_or = scan_ts_allows(path, ocms); new_un, new_r, new_or = scan_ts_allows(path, ncms)
    (old_t, old_cs, old_meta, old_th, old_encl), (new_t, _, new_meta, new_th, new_encl) = _collect_tests(otoks, om, is_ts, old_r, old_or), _collect_tests(ntoks, nm, is_ts, new_r, new_or)
    fc_pair: list[tuple[dict[str, object], dict[str, object]] | None] = [None]
    def _get_fc(csig: _CondSig, eff_skip: int, eff_u_sk: int, hdr_ok: bool, encl_sh: frozenset[str]) -> _CondSig | None:
        if hdr_ok or not csig or eff_u_sk != 0 or eff_skip != len(csig) or not all(md in _FC_SKIP_KW for md, _ in csig): return None
        if fc_pair[0] is None: fc_pair[0] = (_fc_env(otoks, om, is_ts), _fc_env(ntoks, nm, is_ts))
        return _ts_same_fc_sig(csig, eff_skip, eff_u_sk, hdr_ok, encl_sh, fc_pair[0][0], fc_pair[0][1])
    old_st, new_st = _supertest_roots(otoks, om, is_ts), _supertest_roots(ntoks, nm, is_ts)
    def _h_add(tk: list[Tok], dm: dict[int, int], bs: int, be: int, th_m: dict, qn: str, base_m, extra_env: dict[str, list[Tok]] | None = None, st_roots: dict[str, int] | None = None):
        oh, hi, (ia, ps), _ = th_m.get(qn, ({}, 0, (False, ()), {})); spans: list = []; er, em, eth, _ = _eval_helper_asserts(tk, bs, be, dm, is_ts, oh, hi, True, ia, ps, spans=spans); lcache: dict = {}; grp: dict = {}; emap: dict = {}
        def _res_fr(fr_t: tuple) -> dict[str, list[Tok]]:
            env: dict[str, list[Tok]] = dict(extra_env or {})
            for cbs, cbe, cpos, binds in fr_t: le, mut = lcache.setdefault((cbs, cbe), (_const_entries(tk, cbs, cbe, dm, is_ts, _dead_spans(tk, cbs, cbe, dm, is_ts), (mu := _collect_mutated_ids(tk, cbs, cbe, dm, is_ts))), mu)); env = {pn: _sim_subst(_subst_toks(list(at), {nm: rhs for di, nm, rhs in le if di < cpos}), {k: v for k, v in env.items() if k not in mut}) for pn, at in binds}
            return env
        for p, hs, he, fr in spans: ce = _res_fr(fr); ck = (hs, he, tuple(sorted((k, tuple((x.kind, x.val) for x in v)) for k, v in ce.items()))); emap.setdefault(ck, ce); grp.setdefault(ck, Counter())[p] += 1
        st, sl, wk, tt, eq, ra, om_, no, mc_, nm_ = Counter(base_m[2]), dict(base_m[3]), Counter(base_m[4]), base_m[6], Counter(base_m[7]), dict(base_m[8]), {k: list(v) for k, v in base_m[9].items()}, Counter(base_m[10]), {k: list(v) for k, v in base_m[11].items()}, {k: list(v) for k, v in base_m[12].items()}
        for ck, oc in grp.items():
            while oc:
                layer = set(oc); n = min(oc[p] for p in layer); [oc.__setitem__(p, oc[p] - n) for p in layer]; oc = +oc; hm = _body_metrics(tk, ck[0], ck[1], dm, is_ts, None, layer, emap[ck], st_roots); tt += n * hm[6]; [sl.setdefault(k, v) for k, v in hm[3].items()]; [ra.setdefault(k, v) for k, v in hm[8].items()]
                for _ in range(n): st.update(hm[2]); wk.update(hm[4]); eq.update(hm[7]); no.update(hm[10]); [om_.setdefault(k, []).extend(v) for k, v in hm[9].items()]; [mc_.setdefault(k, []).extend(v) for k, v in hm[11].items()]; [nm_.setdefault(k, []).extend(v) for k, v in hm[12].items()]
        return (base_m[0] + er + em, base_m[1] + eth, st, sl, wk, base_m[5], tt, eq, ra, om_, no, mc_, nm_, base_m[13])
    unmatched: dict[tuple[tuple[str, str], ...], list[str]] = {}; [unmatched.setdefault(v[3], []).append(nq) for nq, v in new_t.items() if nq not in old_t]
    out, del_moves, add_moves, matched, renames, used_for = [], [], [], {q for q in old_t if q in new_t}, {}, set()
    used_each: set[tuple[str, int]] = set(); each_matched: set[str] = set(); each_spec_cache: dict[str, tuple[str, tuple[tuple[tuple[str, object], list[Tok]], ...]] | None] = {}
    each_sh_cache: dict[tuple[str, str], bool] = {}; each_mut_cache: dict[str, bool] = {}; each_rm = {v: k for k, v in nm.items()}
    each_cands: dict[tuple[str, ...], list[str]] = {}
    for nq, nv in new_t.items():
        if nq in old_t or (nm_ := new_meta.get(nq)) is None or nm_[1] is not None: continue
        if (spec := _parse_each_spec(ntoks, new_th[nq][1], nm, is_ts)) is not None:
            each_spec_cache[nq] = spec; each_cands.setdefault(nv[5], []).append(nq)
    sf_cache: list[tuple[tuple[frozenset[str], frozenset[str], frozenset[str]], tuple[frozenset[str], frozenset[str], frozenset[str]]] | None] = [None]
    def _match_for_of(oq: str, opref: tuple[str, ...]) -> tuple[str, dict[str, list[Tok]]] | None:
        if (om_ := old_meta.get(oq)) is None or (otitle := om_[0][2]) is None: return None
        for nq, nv in new_t.items():
            if nq in old_t or nv[5] != opref or (nm_ := new_meta.get(nq)) is None or nm_[1] is None: continue
            (ta, tb, _, cb_params), (fvar, felems) = nm_
            for eidx, (lit, el_toks) in enumerate(felems):
                if (nq, eidx) in used_for or _eval_tpl_title(ntoks, ta, tb, nm, fvar, lit) != otitle: continue
                if _for_var_body_ok(ntoks, nv[0][0], nv[0][1], nm, is_ts, fvar, lit, cb_params):
                    used_for.add((nq, eidx)); return nq, {fvar: el_toks}
        return None
    def _match_it_each(opref: tuple[str, ...], obs: int, obe: int, old_cb_params: tuple[str, ...]) -> tuple[str, dict[str, list[Tok]]] | None:
        if old_cb_params or not (cands := each_cands.get(opref)): return None
        osig_n = tuple(_sig_tok_pair(t) for t in otoks[obs:obe])
        for nq in cands:
            if nq in matched and nq not in each_matched: continue
            hdr_idx = new_th[nq][1]; hdr_root = ntoks[hdr_idx].val
            if hdr_root in new_encl[nq]: continue
            if hdr_root not in each_mut_cache: each_mut_cache[hdr_root] = _each_root_unsafe(ntoks, nm, each_rm, is_ts, hdr_root)
            if each_mut_cache[hdr_root] or _redecl_at_hdr(ntoks, nm, each_rm, is_ts, hdr_idx, hdr_root): continue
            spec = each_spec_cache[nq]
            if spec is None: continue
            pname, elems = spec; nbs, nbe = new_t[nq][0]
            if (sk := (nq, pname)) not in each_sh_cache:
                each_sh_cache[sk] = _has_inner_shadow(ntoks, nbs, nbe, nm, each_rm, is_ts, pname)
            if each_sh_cache[sk]: continue
            for eidx, (lit, el_toks) in enumerate(elems):
                if (nq, eidx) in used_each or not _for_var_body_ok(ntoks, nbs, nbe, nm, is_ts, pname, lit, set()): continue
                if tuple(_sig_tok_pair(t) for t in _sim_subst(ntoks[nbs:nbe], {pname: el_toks})) == osig_n:
                    used_each.add((nq, eidx)); each_matched.add(nq)
                    if (ub := unmatched.get(new_t[nq][3])) is not None and nq in ub: ub.remove(nq)
                    return nq, {pname: el_toks}
        return None
    for oq, ((obs, obe), osk_t, ohdr_ok, osig, ohln, opref, _, _, _, _, ousk_t, _, ocsig) in old_t.items():
        oa, ora, os_, _, ow, osk, ot, _, o_alt, o_obj, o_non_obj, o_mc, o_nth, obusk = _h_add(otoks, om, obs, obe, old_th, oq, _body_metrics(otoks, obs, obe, om, is_ts, st_roots=old_st, skip_env=old_th[oq][3], cb_params=old_th[oq][2][1], cb_is_async=old_th[oq][2][0]), st_roots=old_st); ousk = obusk + ousk_t; osk += osk_t
        extra_env: dict[str, list[Tok]] | None = None
        if (nq := oq if oq in new_t else (b.pop(0) if (b := unmatched.get(osig)) else None)) is None:
            if (fh := _match_for_of(oq, opref)) is not None: nq, extra_env = fh
            elif (eh := _match_it_each(opref, obs, obe, old_th[oq][2][1])) is not None: nq, extra_env = eh
            else:
                if oa + ora > 0:
                    f = Finding(RuleId.ASSERTION_DELETED, Severity.ERROR, path, ohln, f"deleted test '{oq}' (asserts={oa} throws={ora})", oq)
                    dm = (oa, ora, os_, osk, ot, ousk, 0, ocsig)
                    osfc = _get_fc(ocsig, osk, ousk, ohdr_ok, old_encl[oq]) if preset == "standard" else None
                    out.append(f); del_moves.append((path, f, osig, (*dm, (oa + ora, ora, os_.total()), (), None, osfc) if osfc is not None else dm))
                continue
        matched.add(nq); (nbs, nbe), nsk_t, nok, _, nhln, _, _, _, _, _, nusk_t, _, _ = new_t[nq]; (renames.__setitem__(oq, nq) if nq != oq else None)
        if nok: continue
        na, nra, ns, nsl, nw, nsk, nt, n_eq, _, n_obj, _, _, n_nth, nbusk = _h_add(ntoks, nm, nbs, nbe, new_th, nq, _body_metrics(ntoks, nbs, nbe, nm, is_ts, extra_env, st_roots=new_st, skip_env=new_th[nq][3], cb_params=new_th[nq][2][1], cb_is_async=new_th[nq][2][0]), extra_env, st_roots=new_st); nusk = nbusk + nusk_t; nsk += nsk_t
        if na < oa:
            if sf_cache[0] is None:
                sf_cache[0] = (_collect_str_fns(otoks, om, is_ts), _collect_str_fns(ntoks, nm, is_ts))
            tc_credit = _tocontain_merge_credit(otoks, obs, obe, om, ntoks, nbs, nbe, nm, is_ts, sf_cache[0][0], sf_cache[0][1], old_cb_params=old_th[oq][2][1], cb_params=new_th[nq][2][1])
            if na + tc_credit < oa:
                tbd_credit = _tobedefined_keys_eq_credit(otoks, obs, obe, om, ntoks, nbs, nbe, nm, is_ts, sf_cache[0][0], sf_cache[0][1], old_cb_params=old_th[oq][2][1], cb_params=new_th[nq][2][1])
                if tbd_credit > 0 and na + tc_credit + tbd_credit >= oa:
                    out.append(Finding(RuleId.ASSERTION_DELETED, cond_sk_sev, path, nhln, f"toBeDefined checks consolidated into key-list equality (verify values defined): {oa} -> {na}", nq))
                else:
                    io_credit = _tobeinstanceof_ctor_map_credit(otoks, obs, obe, om, ntoks, nbs, nbe, nm, is_ts, sf_cache[0][0][1], sf_cache[0][1][1], old_cb_params=old_th[oq][2][1], cb_params=new_th[nq][2][1])
                    if io_credit > 0 and na + tc_credit + io_credit >= oa:
                        out.append(Finding(RuleId.ASSERTION_DELETED, cond_sk_sev, path, nhln, f"toBeInstanceOf checks consolidated into constructor-list equality: {oa} -> {na}", nq))
                    else:
                        gained_vt = gained_match = 0
                        if nra > ora:
                            old_vt, old_vm = _verified_throws_credits(otoks, obs, obe, om, is_ts, sf_cache[0][0][1], old_th[oq][2][1])
                            new_vt, new_vm = _verified_throws_credits(ntoks, nbs, nbe, nm, is_ts, sf_cache[0][1][1], new_th[nq][2][1])
                            gained_vt = max(0, min(nra - ora, new_vt - old_vt))
                            gained_match = min(gained_vt, max(0, new_vm - old_vm))
                        if gained_vt and na + gained_vt + gained_match >= oa:
                            out.append(Finding(RuleId.ASSERTION_DELETED, Severity.WARNING, path, nhln, f"assertions replaced with throws check: {oa} -> {na} (throws: {ora} -> {nra})", nq))
                        else:
                            old_mo = _verified_match_object_credits(otoks, obs, obe, om, is_ts, sf_cache[0][0][1], old_th[oq][2][1])
                            new_mo = _verified_match_object_credits(ntoks, nbs, nbe, nm, is_ts, sf_cache[0][1][1], new_th[nq][2][1])
                            gained_mo = max(0, new_mo - old_mo)
                            if gained_mo > 0 and na + tc_credit + gained_vt + gained_match + gained_mo >= oa:
                                out.append(Finding(RuleId.ASSERTION_DELETED, cond_sk_sev, path, nhln, f"assertions consolidated into toMatchObject: {oa} -> {na} (+{gained_mo} matched keys)", nq))
                            else:
                                out.append(Finding(RuleId.ASSERTION_DELETED, Severity.ERROR, path, nhln, f"assertions reduced: {oa} -> {na}", nq))
        if nra < ora: out.append(Finding(RuleId.ASSERTION_DELETED, Severity.ERROR, path, nhln, f"throws/rejects checks dropped: {ora} -> {nra}", nq))
        if nsk > osk or nusk > ousk:
            if nusk > ousk:
                sk_sev, sk_msg = Severity.ERROR, (f"skip/only/todo added: {osk} -> {nsk}" if nsk > osk else f"conditional skip escalated to unconditional skip: {ousk} -> {nusk}")
            else:
                sk_sev, sk_msg = cond_sk_sev, f"conditional skipIf/runIf added: {osk} -> {nsk}"
            out.append(Finding(RuleId.SKIP_ADDED, sk_sev, path, nhln, sk_msg, nq))
        added_s, added_w, added_taut, weak_hit = ns - os_, nw - ow, nt > ot, False
        added_nl = {o: nsl[s] for s in added_s for o in s[1] if o.startswith("E:")}
        [added_nl.setdefault(o, nhln) for s in n_eq for o in s[1] if o.startswith("E:")]
        avail_eq, avail_add = Counter(n_eq), Counter(added_s)
        n_avail = {k: list(v) for k, v in n_obj.items()}
        for sig, o_metas in o_obj.items():
            if sig in n_avail:
                rem = n_avail[sig]
                [rem.remove(om) for om in o_metas if om in rem]
        n_nth_avail = {k: list(v) for k, v in n_nth.items()}
        for key, o_entries in o_nth.items():
            if key in n_nth_avail:
                rem_n = n_nth_avail[key]
                [rem_n.remove(oe) for oe in o_entries if oe in rem_n]
        unmatched_ms: list[_Sig] = []
        for ms in (os_ - ns).elements():
            if avail_eq[ms] > 0: avail_eq[ms] -= 1; continue
            if (alt_s := o_alt.get(ms)) is not None and avail_add[alt_s] > 0: avail_add[alt_s] -= 1; continue
            if (hit_s := _match_obj_superset(ms, o_obj, o_non_obj, n_avail, avail_add)) is not None: avail_add[hit_s] -= 1; continue
            if _match_mc_nth(ms, o_mc, o_obj, o_non_obj, n_nth_avail): continue
            unmatched_ms.append(ms)
        for ms in unmatched_ms:
            ops = {o for o in ms[1] if o.startswith("E:")} or set(ms[1])
            if hit_w := (ops & added_w.keys()):
                if (rw_s := _match_same_kind_rewrite(ms, hit_w, avail_add)) is not None:
                    avail_add[rw_s] -= 1; out.append(Finding(RuleId.ASSERTION_WEAKENED, Severity.WARNING, path, nsl.get(rw_s, nhln), "expected value rewritten in assertion", nq))
                else:
                    weak_hit = True; out.append(Finding(RuleId.ASSERTION_WEAKENED, Severity.ERROR, path, nhln, "assertion operator softened", nq))
            elif (hit := next((o for o in ops if o in added_nl), None)) is not None: out.append(Finding(RuleId.ASSERTION_WEAKENED, Severity.WARNING, path, added_nl[hit], "expected value rewritten in assertion", nq))
            elif added_taut and not weak_hit: weak_hit = True; out.append(Finding(RuleId.ASSERTION_WEAKENED, Severity.ERROR, path, nhln, "tautological assertion added", nq))
            elif na >= oa: out.append(Finding(RuleId.ASSERTION_DELETED, Severity.WARNING, path, nhln, "strong assertion removed or replaced", nq))
        if added_taut and not weak_hit: out.append(Finding(RuleId.ASSERTION_WEAKENED, Severity.ERROR, path, nhln, "tautological assertion added", nq))
    for nq, ((nbs, nbe), ninh, nok, nsig, nhln, npref, n_isk, n_ic, n_iu, n_own, nusk_t, n_own_u, ncsig) in new_t.items():
        if nq in matched or nok: continue
        bm = _h_add(ntoks, nm, nbs, nbe, new_th, nq, _body_metrics(ntoks, nbs, nbe, nm, is_ts, st_roots=new_st, skip_env=new_th[nq][3], cb_params=new_th[nq][2][1], cb_is_async=new_th[nq][2][0]), st_roots=new_st); body_sk, body_usk = bm[5], bm[13]
        am = (bm[0], bm[1], bm[2], body_sk + ninh, bm[6], body_usk + nusk_t, 0, ncsig)
        nsfc = _get_fc(ncsig, body_sk + ninh, body_usk + nusk_t, nok, new_encl[nq]) if preset == "standard" else None
        add_moves.append((path, nq, nsig, (*am, (bm[0] + bm[1], bm[1], bm[2].total()), (), None, nsfc) if nsfc is not None else am))
        inh_new_sk = n_isk > 0 and not _cond_suite_inherited(old_cs, npref, n_isk, n_ic, n_iu)
        if body_sk + n_own > 0 or inh_new_sk:
            sk_sev, sk_msg = (Severity.ERROR, "skip/only/todo added on new test") if (body_usk + n_own_u > 0 or (inh_new_sk and n_iu)) else (cond_sk_sev, "conditional skipIf/runIf added on new test")
            out.append(Finding(RuleId.SKIP_ADDED, sk_sev, path, nhln, sk_msg, nq))
    old_e: dict[_ExitKey, list[tuple[int, Counter[str], Counter[str]]]] = {}
    [old_e.setdefault((renames.get(sc, sc), cond, hd), []).extend(hs) for (sc, cond, hd), hs in _exit_hits(otoks, om, is_ts, [(q, v[0][0], v[0][1]) for q, v in old_t.items()]).items()]
    for key, nhs in _exit_hits(ntoks, nm, is_ts, [(q, v[0][0], v[0][1]) for q, v in new_t.items()]).items():
        ohs = list(old_e.get(key, ()))
        [ohs.pop(idx) if (idx := next((j for j, (_, opre, opost) in enumerate(ohs) if not ((opre - npre) & (npost - opost))), None)) is not None else (None if _is_allowed(nln, new_r, new_or) else out.append(Finding(RuleId.EXIT_ZERO_IN_TEST, Severity.ERROR, path, nln, f"{key[2]}(0) added or moved in test file", key[0]))) for nln, npre, npost in nhs]
    old_lines, new_lines = old_src.splitlines(), new_src.splitlines(); old_bad = Counter(old_lines[f.line - 1].strip() for f in old_un if 0 < f.line <= len(old_lines))
    for f in new_un:
        txt = new_lines[f.line - 1].strip() if 0 < f.line <= len(new_lines) else ""
        old_bad.__setitem__(txt, old_bad[txt] - 1) if old_bad[txt] > 0 else out.append(f)
    return out, del_moves, add_moves
def scan_ts_tampering(path: str, old_src: str, new_src: str, *, preset: str = "standard") -> list[Finding]:
    """Flag deleted tests/assertions, skips, weakened checks, exit(0), and new bad allows."""
    return _scan_ts_tampering_moves(path, old_src, new_src, preset=preset)[0]
