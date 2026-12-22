"""Tests for TS/JS stdlib lexer and structural helpers."""
from assertgate.models import RuleId
from assertgate.rules.ts_js_lexer import match_delims, norm_mod_stem, scan_ts_allows, skip_generic, split_args, tokenize_ts, unquote_str

def test_tokenize_strings_templates_regex_and_division() -> None:
    src = r"""
    const re = /it\("x", [a/b\]c]\)/gi;
    const msg = `hi ${ ({ a: `inner ${1}` }).a } / 2`;
    const plain = `static`;
    const q = 10 / 2;
    if (ok) { run(); }
    /after_block/.test(plain);
    if ((cond)) /after_if/.test(plain);
    const m = obj.if(x) / 2;
    const s = 1.toString(); const h = 0x1e+5; const u = "unclosed
    const ok2 = 3;
    """
    toks, comments = tokenize_ts(src)
    kv = [(t.kind, t.val) for t in toks]
    assert comments == [] and ("regex", r'/it\("x", [a/b\]c]\)/gi') in kv and ("regex", "/after_block/") in kv and ("regex", "/after_if/") in kv
    assert ("str", "`static`") in kv and any(k == "tpl" and v.startswith("`hi ") for k, v in kv)
    assert ("num", "1") in kv and ("id", "toString") in kv and ("num", "3") in kv and ("num", "0x1e") in kv and ("op", "+") in kv and ("num", "5") in kv
    assert [t.line for t in toks if t.kind == "op" and t.val == "/"] == [5, 9]
    assert unquote_str(next(t for t in toks if t.val == "`static`")) == "static" and unquote_str(next(t for t in toks if t.kind == "tpl")) is None and unquote_str(next(t for t in toks if t.val == '"unclosed')) is None

def test_delims_args_generics_and_stems() -> None:
    toks, _ = tokenize_ts("fn<Record<string, () => void>, { a: number }>({ x: 1 }, [2, 3], 'ok')")
    idx = skip_generic(toks, 1)
    assert toks[idx].val == "("
    m = match_delims(toks)
    args = split_args(toks, idx, m[idx], m)
    assert len(args) == 3 and [t.val for t in args[2]] == ["'ok'"]
    assert skip_generic(tokenize_ts("a < b && c > (d)")[0], 1) == 1 and skip_generic(tokenize_ts("a < b; c > (d)")[0], 1) == 1
    assert norm_mod_stem("./auth.ts") == "auth" and norm_mod_stem("../src/billing-service.ts") == "billingservice" and norm_mod_stem("@/lib/db") == "db"
    assert norm_mod_stem("src/auth/__tests__/index.test.tsx") == "auth" and norm_mod_stem("./src/index.ts") == "" and norm_mod_stem("../") == ""

def test_scan_ts_allows_single_and_block_comments() -> None:
    src = ("// theater: allow\n// assertgate: allow legacy contract check\nconst a = 1; /* theater: allow inline ok */\n"
           "/* header\n * theater: allow\n * unrelated note\n */\n/* theater: allow block ok */\n/* theater: allow trailing code ok */ const b = 2;\n")
    _, comments = tokenize_ts(src)
    findings, reasoned, only_reasoned = scan_ts_allows("src/a.test.ts", comments)
    assert [(f.rule_id, f.line) for f in findings] == [(RuleId.UNREASONED_ALLOW, 1), (RuleId.UNREASONED_ALLOW, 5)] and reasoned == {2, 3, 8, 9} and only_reasoned == {2, 8}

def test_regex_vs_div_postfix_and_for_await() -> None:
    s = (
        "const y = value! / 2; // assertgate: allow valid reason\n"
        "const z = fn(a)! / 2 + arr[0]! / 2 + value!! / 2 + await (x) / 2 + obj.return / 2 + value! /* c */ / 2; // theater: allow\n"
        "const ok = !/foo/.test(y) && !!/bar/.test(y) && `${/tpl/.test(y)}`;\n"
        "if (ok) !/baz/.test(y); for await (const x of xs) /needle/.test(x);\n"
    )
    toks, cms = tokenize_ts(s)
    f, reasoned, only = scan_ts_allows("src/a.test.ts", cms)
    assert [(x.rule_id, x.line) for x in f] == [(RuleId.UNREASONED_ALLOW, 2)] and reasoned == {1} and only == set()
    assert [t.line for t in toks if t.kind == "op" and t.val == "/"] == [1, 2, 2, 2, 2, 2, 2]
    assert [t.val for t in toks if t.kind == "regex"] == ["/foo/", "/bar/", "/tpl/", "/baz/", "/needle/"]

def test_contextual_of_vs_for_of() -> None:
    s = (
        "const of = 4; const y = of / 2; // assertgate: allow valid reason\n"
        "for (const of = 4; of / 2 > 1; ) { break; } for (const x = 1; of / 2 > 1; ) { break; }\n"
        "for (const x of [of / 2]) {} for (const x of [1].filter(of => of / 2)) {}\n"
        "for (const { a = of / 2 } of /r1/) {} for (const [a = of / 2] of /r2/) {}\n"
        "for (const of of /r3/) {} for await (const x of /r4/) {} for (obj.return of /r5/) {}\n"
        "for (const x of of / 2) {} for (obj.of of /r6/) {} for (const x of /r7/) { const q = of / 2; }\n"
    )
    toks, cms = tokenize_ts(s)
    f, reasoned, only = scan_ts_allows("src/a.test.ts", cms)
    assert f == [] and reasoned == {1} and only == set()
    assert [t.line for t in toks if t.kind == "op" and t.val == "/"] == [1, 2, 2, 3, 3, 4, 4, 6, 6]
    assert [t.val for t in toks if t.kind == "regex"] == [f"/r{i}/" for i in range(1, 8)]

def test_export_default_and_reserved_kw_regex() -> None:
    src = "export default /describe\\.skip\\(/; // assertgate: allow valid reason\nconst y = obj.default / 2 + obj?.default / 2 + obj.break / 2 + obj.extends / 2; // theater: allow\n"
    toks, cms = tokenize_ts(src)
    f, reasoned, only = scan_ts_allows("src/a.test.ts", cms)
    assert [(x.rule_id, x.line) for x in f] == [(RuleId.UNREASONED_ALLOW, 2)] and reasoned == {1} and only == set()
    assert [t.val for t in toks if t.kind == "regex"] == [r"/describe\.skip\(/"] and not {t.val for t in toks if t.kind == "id"} & {"describe", "skip"} and [t.line for t in toks if t.kind == "op" and t.val == "/"] == [2, 2, 2, 2]
    assert [([t.val for t in tokenize_ts(m)[0] if t.kind == "regex"], [t.val for t in tokenize_ts(m)[0] if t.kind == "op" and t.val == "/"]) for m in ("export default /* c */ /r1/;", "export default\n/r2/;", "const x = 4; export default x / 2;", "class C extends /r3/.constructor {} while (ok) { break\n/r4/.test(y); continue\n/r5/.test(y); } debugger\n/r6/.test(y); for (obj.default of /r7/) {}")] == [(["/r1/"], []), (["/r2/"], []), ([], ["/"]), ([f"/r{i}/" for i in range(3, 8)], [])]
