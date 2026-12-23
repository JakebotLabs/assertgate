"""Deterministic out-of-repo holdout policy evaluation for AssertGate."""
from __future__ import annotations
import ast, hashlib, io, json, posixpath, re, tokenize
from collections.abc import Mapping, Sequence
from functools import lru_cache
from assertgate.models import CloudPolicyBundle, DiffFile, Finding, RuleId, Severity
from assertgate.rules.ts_js_lexer import Tok, _SRC_EXT_RE, _paren_kw, skip_generic, tokenize_ts
_PY_EXT_RE, _HEX64_RE, _GLOB_META = re.compile(r"\.pyi?$", re.I), re.compile(r"[0-9a-f]{64}"), frozenset("*?[")
_PY_SKIP_TOK = frozenset({tokenize.COMMENT, tokenize.NL, tokenize.INDENT, tokenize.DEDENT, tokenize.ENCODING, tokenize.ENDMARKER})
_NL_SAFE_PREV, _NL_SAFE_NEXT, _NL_UNSAFE_OP, _NL_UNSAFE_NEXT_OP = frozenset("([{;,?:"), frozenset(")]};,"), frozenset({"++", "--", "=>", "...", ">", ">>", ">>>"}), frozenset({"++", "--", "=>", "...", "!", "~"})
_NL_RESTRICTED_KW, _NL_NON_END_KW, _NL_CONT_KW, _NL_BLK_KW, _NL_LET_BAD_NEXT, _NL_LET_BAD_PREV = frozenset({"return", "throw", "break", "continue", "yield", "async", "type", "debugger"}), frozenset({"const", "var", "function", "class", "export", "default", "import", "if", "else", "for", "while", "do", "switch", "case", "try", "catch", "finally", "with", "new", "typeof", "void", "delete", "in", "instanceof", "extends", "enum", "super"}), frozenset({"in", "instanceof", "extends"}), frozenset({"if", "while", "for", "with"}), frozenset({"const", "var", "function", "class", "export", "default", "import", "if", "else", "for", "while", "do", "switch", "case", "try", "catch", "finally", "with", "new", "typeof", "void", "delete", "in", "instanceof", "extends", "enum", "super", "return", "throw", "break", "continue", "debugger", "this", "true", "false", "null"}), frozenset({"const", "var", "function", "class", "default", "import", "if", "else", "for", "while", "do", "switch", "case", "try", "catch", "finally", "with", "new", "typeof", "void", "delete", "in", "instanceof", "extends", "enum", "super", "return", "throw", "break", "continue", "yield", "async", "type", "debugger", "await", "of", "let"})
_TS_DIRECTIVE_RE = re.compile(r"(?<![A-Za-z0-9._%+-])(?:@(?:(?:vitest|jest)-[a-z][\w-]*|ts-(?:check|nocheck|ignore|expect-error)|jsx(?:Frag|ImportSource|Runtime)?|flow|vite-ignore)|[@#]__(?:PURE|NO_SIDE_EFFECTS)__)\b|\b(?:(?:eslint-(?:env|disable|enable)(?:-(?:next-)?line)?|biome-ignore|oxlint-(?:disable|enable)|tslint:(?:disable|enable)|(?:c8|v8)\s+ignore|istanbul\s+(?:ignore|next)|node:coverage\s+(?:disable|enable)|(?:assertgate|theater)\s*:\s*(?:allow|ignore|disable))\b|source(?:Mapping)?URL\s*=|webpack(?:Ignore|ChunkName|Prefetch|Preload|Include|Exclude|Mode|Exports)\s*:)", re.I)
_PY_DIR_RE = re.compile(r"(?:(?:assertgate|theater)\s*:\s*(?:allow|ignore|disable)|type\s*:\s*ignore|(?:flake8|ruff)\s*:\s*noqa|pylint\s*:\s*(?:disable|enable|skip-file)|nosec|nosemgrep)\b|(?:pragma|(?:based)?pyright|mypy)\s*:\s*\S|coding[:=]\s*[-\w.]+|(?:^#|\s#)\s*noqa\b", re.I)
_TS_TRIPLE_RE, _C_EXT_RE, _SL_EXT_RE = re.compile(r"^\s*<\s*(?:reference|amd-(?:module|dependency))\b", re.I), re.compile(r"\.(?:go|rs|c|h|cc|cpp|cxx|hpp|java|kt|kts|cs|swift|scala|dart|zig|css|scss|less|proto|jsonc)$", re.I), re.compile(r"\.(?:sql|lua|hs)$", re.I)
def _norm_path(raw: str) -> str:
    if "\x00" in raw: raise ValueError("path contains null byte")
    return "" if (norm := posixpath.normpath(raw.replace("\\", "/")) if raw else "") == "." else (norm if norm.startswith("..") else norm.lstrip("/"))
def _pv(path: str, line: int, msg: str, symbol: str) -> Finding: return Finding(RuleId.POLICY_VIOLATION, Severity.ERROR, path, line, msg, symbol)
def _first_line(df: DiffFile) -> int: return df.added_lines[0][0] if df.added_lines else 0
def _str_tuple(raw: object, name: str) -> tuple[str, ...]:
    if not isinstance(raw, (list, tuple)) or not all(isinstance(x, str) and x.strip() for x in raw): raise ValueError(f"{name} must be a list of non-empty strings")
    return tuple(x.strip() for x in raw)
def _compile_pat(pattern: str) -> tuple[bool, str]:
    raw_pat = pattern.replace("\\", "/"); is_dir = raw_pat.endswith("/"); pat = _norm_path(raw_pat.rstrip("/") if is_dir else raw_pat)
    (_glob_regex(pat) if pat and not is_dir and any(c in _GLOB_META for c in pat) else None); return is_dir, pat
def _check_pat(pattern: str, name: str) -> str:
    try: _compile_pat(pattern); return pattern
    except (re.error, ValueError) as exc: raise ValueError(f"invalid {name} pattern {pattern!r}: {exc}") from exc
def _valid_pats(patterns: Sequence[str], symbol: str, findings: list[Finding]) -> list[str]:
    ok = []
    for pat in patterns:
        try: _compile_pat(pat); ok.append(pat)
        except (re.error, ValueError) as exc: findings.append(_pv("", 0, f"invalid {symbol} pattern {pat!r}: {exc}", symbol))
    return ok
def parse_policy_bundle(raw: Mapping[str, object]) -> CloudPolicyBundle:
    """Validate and deserialize a JSON holdout policy payload into CloudPolicyBundle."""
    if not isinstance(raw, Mapping): raise ValueError("policy must be a JSON object")
    locked = tuple(_check_pat(p, "locked_paths") for p in _str_tuple(raw["locked_paths"], "locked_paths")) if "locked_paths" in raw else ()
    max_added = raw.get("max_added_lines")
    if max_added is not None and (not isinstance(max_added, int) or isinstance(max_added, bool) or max_added < 0): raise ValueError("max_added_lines must be a non-negative integer")
    pairings: dict[str, tuple[str, ...]] = {}
    if "required_test_pairings" in raw:
        if not isinstance(rp := raw["required_test_pairings"], Mapping): raise ValueError("required_test_pairings must be a mapping")
        for src_pat, dst_pats in rp.items():
            if not isinstance(src_pat, str) or not src_pat.strip(): raise ValueError("required_test_pairings keys must be non-empty strings")
            vals = (dst_pats.strip(),) if isinstance(dst_pats, str) and dst_pats.strip() else _str_tuple(dst_pats, "required_test_pairings value")
            if not vals: raise ValueError("required_test_pairings values must be non-empty")
            pairings[_check_pat(src_pat.strip(), "required_test_pairings")] = tuple(_check_pat(v, "required_test_pairings") for v in vals)
    pinned: dict[str, str] = {}
    if "pinned_test_hashes" in raw:
        if not isinstance(ph := raw["pinned_test_hashes"], Mapping): raise ValueError("pinned_test_hashes must be a mapping")
        for path, digest in ph.items():
            if not isinstance(path, str) or not path.strip() or not isinstance(digest, str) or not _HEX64_RE.fullmatch(digest): raise ValueError("pinned_test_hashes requires non-empty paths and 64-char lowercase hex SHA-256")
            if not (norm := _norm_path(path.strip())) or norm.startswith(".."): raise ValueError(f"invalid pinned test path: {path!r}")
            if norm in pinned and pinned[norm] != digest: raise ValueError(f"conflicting pinned hashes for {norm!r}")
            pinned[norm] = digest
    denied = _str_tuple(raw["denied_patterns"], "denied_patterns") if "denied_patterns" in raw else ()
    for pat in denied:
        try: re.compile(pat)
        except re.error as exc: raise ValueError(f"invalid denied_patterns regex {pat!r}: {exc}") from exc
    return CloudPolicyBundle(locked, max_added, pairings, pinned, denied)
@lru_cache(maxsize=256)
def _glob_regex(pattern: str) -> re.Pattern[str]:
    out, i, n = ["^"], 0, len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*" and i + 1 < n and pattern[i + 1] == "*": is_dir = i + 2 < n and pattern[i + 2] == "/"; out.append("(?:.*/)?" if is_dir else ".*"); i += 3 if is_dir else 2
        elif ch in "*?": out.append("[^/]*" if ch == "*" else "[^/]"); i += 1
        elif ch == "[":
            j = i + 1 + (i + 1 < n and pattern[i + 1] in "!^"); j += j < n and pattern[j] == "]"
            while j < n and pattern[j] != "]": j += 1
            out.append(re.escape(ch) if j >= n else f"[{'^' + b[1:] if (b := pattern[i + 1 : j].replace(chr(92), chr(92) * 2)).startswith('!') else b}]"); i = i + 1 if j >= n else j + 1
        else: out.append(re.escape(ch)); i += 1
    return re.compile("".join(out) + "$")
def _match_path(pattern: str, path: str) -> bool:
    if not path: return False
    try: is_dir, pat = _compile_pat(pattern)
    except (re.error, ValueError): return False
    return bool(pat) and ((path == pat or path.startswith(pat + "/")) if is_dir else (bool(_glob_regex(pat).match(path)) if any(c in _GLOB_META for c in pat) else path == pat))
def _is_subseq(sub: Sequence[object], seq: Sequence[object]) -> bool: it = iter(seq); return all(item in it for item in sub)
def _py_seq(text: str) -> list[tuple[int | str, str | int]] | None:
    src = text if text.endswith("\n") else text + "\n"
    def _lex(s: str, skip_ln: int) -> list[tuple[int | str, str | int]]:
        out, start, dep, raw_dep = [], True, 0, []
        for tok in tokenize.generate_tokens(io.StringIO(s).readline):
            if tok.type in (tokenize.INDENT, tokenize.DEDENT): dep += 1 if tok.type == tokenize.INDENT else -1; continue
            if tok.start[0] <= skip_ln or tok.type in _PY_SKIP_TOK: continue
            if tok.type == tokenize.NEWLINE: out.append(("nl", "")); start = True
            else:
                if start: raw_dep.append(len(out)); out.append(("dep", dep)); start = False
                out.append((tok.type, tok.string))
        if raw_dep and (base := min(int(out[i][1]) for i in raw_dep)):
            for i in raw_dep: out[i] = ("dep", int(out[i][1]) - base)
        return out
    try: return _lex(src, 0)
    except IndentationError:
        cands = [(len((ws := ln[: len(ln) - len(ln.lstrip(" \t"))]).expandtabs()), ws) for ln in src.splitlines() if (st := ln.lstrip(" \t")) and not st.startswith("#")]
        if not cands: return None
        seen = {0: "", **{w: ws for w, ws in cands if w < cands[0][0]}}
        try: return _lex("".join(f"{seen[w]}if 1:\n" for w in sorted(seen)) + src, len(seen))
        except (tokenize.TokenError, IndentationError): return None
    except tokenize.TokenError: return None
def _needs_nl(prev: Tok, tok: Tok, prev2: Tok | None = None, in_cls: bool = False, in_mod: bool = False, let_ok: bool = False, in_for: bool = False) -> bool:
    if tok.line <= prev.line + prev.val.count("\n") or (prev.kind in ("punc", "op") and prev.val in _NL_SAFE_PREV) or (tok.kind == "punc" and tok.val in _NL_SAFE_NEXT) or (prev.kind == "op" and prev.val not in _NL_UNSAFE_OP): return False
    is_kw = prev.kind == "id" and (prev2 is None or prev2.val not in (".", "?.", "#"))
    if is_kw and prev.val in _NL_RESTRICTED_KW: return True
    if (is_kw and prev.val == "let" and let_ok and ((tok.kind == "id" and tok.val not in _NL_LET_BAD_NEXT) or (tok.kind == "punc" and tok.val in ("{", "[")))) or (in_for and ((tok.kind == "id" and tok.val == "of") or (is_kw and prev.val == "of" and (tok.kind != "op" or tok.val not in _NL_UNSAFE_NEXT_OP)))) or (not in_cls and ((is_kw and prev.val in _NL_NON_END_KW) or (tok.kind == "id" and (tok.val in _NL_CONT_KW or (prev.val == "}" and tok.val in ("else", "catch", "finally")))))) or (in_mod and ((tok.kind == "id" and tok.val in ("from", "as")) or (prev.kind == "id" and ((prev.val == "from" and tok.kind == "str") or prev.val == "as")))): return False
    return not ((tok.kind == "op" and tok.val not in _NL_UNSAFE_NEXT_OP) or (tok.kind == "punc" and (tok.val == ":" or (tok.val == "." and prev.kind != "num"))))
def _ts_norm(source: str) -> list[tuple[object, ...]]:
    toks, comments = tokenize_ts(source.replace("\r\n", "\n").replace("\r", "\n"))
    dirs = [(cm.pos, cm.line, cm.end_line, tuple(norm)) for cm in comments if (norm := [s for raw in cm.text.splitlines() if (s := raw.lstrip(" \t*").rstrip())]) and ((cm.text.startswith("/") and _TS_TRIPLE_RE.match(cm.text[1:])) or _TS_DIRECTIVE_RE.search("\n".join(norm)))]
    out, ti, di, prev, prev2, cls_wait, braces, pd, bd, gen_end, in_mod, p_stack, ckw, sw_td, p_sw, p2_sw = [], 0, 0, None, None, [], [], 0, 0, 0, False, [], "", -1, False, False
    while ti < len(toks) or di < len(dirs):
        if di < len(dirs) and (ti >= len(toks) or dirs[di][0] < toks[ti].pos):
            _, cl, ce, dlines = dirs[di]; di += 1; out.append(("dir", dlines, prev is not None and cl == prev.line + prev.val.count("\n"), min(toks[ti].line - ce, 2) if ti < len(toks) else -1))
        else:
            idx, tok = ti, toks[ti]; ti += 1; is_p, kw_ok, in_cls, cur_sw = tok.kind == "punc", prev is None or prev.val not in (".", "?.", "#"), bool(braces and braces[-1]), False; in_mod, in_for = (False if prev is not None and prev.val == "}" and tok.val != "from" else in_mod), bool(p_stack and p_stack[-1] == ("for", bd, len(braces))); let_ok = not in_cls and (prev2 is None or prev2.kind in ("num", "str", "tpl", "regex", "jsx") or (prev2.kind == "punc" and (prev2.val in (";", "{", "}", "]") or (prev2.val == "(" and in_for) or (prev2.val == ")" and ckw not in _NL_BLK_KW) or (prev2.val == ":" and p2_sw))) or (prev2.kind == "id" and prev2.val not in _NL_LET_BAD_PREV))
            (out.append(("nl", "")) if prev is not None and _needs_nl(prev, tok, prev2, in_cls, in_mod, let_ok, in_for) else None)
            in_mod = False if (is_p and tok.val == ";") or (tok.kind == "str" and prev is not None and prev.val in ("import", "from")) else (True if tok.kind == "id" and kw_ok and ((tok.val == "import" and ti < len(toks) and toks[ti].val not in ("(", ".")) or (tok.val == "export" and ti < len(toks) and toks[ti].val in ("{", "*"))) else in_mod)
            if tok.kind == "id" and kw_ok and ((tok.val == "class" and ti < len(toks) and (toks[ti].kind == "id" or toks[ti].val in ("{", "extends", "implements", "<"))) or (tok.val == "interface" and ti < len(toks) and toks[ti].kind == "id")): cls_wait.append((pd, bd))
            elif idx >= gen_end:
                if tok.kind == "op" and tok.val == "<" and cls_wait and cls_wait[-1] == (pd, bd): gen_end = skip_generic(toks, idx)
                elif (tok.kind == "id" and kw_ok and not in_cls and tok.val in ("case", "default")) or (sw_td >= 0 and ((tok.kind == "op" and tok.val == "?") or (is_p and tok.val == ":"))): cur_sw, sw_td = (False, 0) if tok.kind == "id" else ((False, sw_td + 1) if tok.val == "?" else ((True, -1) if sw_td == 0 else (False, sw_td - 1)))
                elif is_p and tok.val in "([])": p_stack.append(("" if prev2 and prev2.val == "#" else _paren_kw(toks[max(0, idx - 3) : idx]), bd, len(braces))) if tok.val == "(" else ((ckw := p_stack.pop()[0]) if tok.val == ")" and p_stack else None); pd, bd = max(0, pd + (tok.val == "(") - (tok.val == ")")), max(0, bd + (tok.val == "[") - (tok.val == "]"))
                elif is_p and tok.val == "{": braces.append(bool(cls_wait and cls_wait[-1] == (pd, bd) and cls_wait.pop() is not None)); sw_td = -1
                elif is_p and tok.val in ("}", ";"): (braces.pop() if tok.val == "}" and braces else (cls_wait.pop() if tok.val == ";" and cls_wait and cls_wait[-1] == (pd, bd) else None)); sw_td = -1
            out.append((tok.kind, tok.val)); prev2, prev, p2_sw, p_sw = prev, tok, p_sw, cur_sw
    return out
def _plain_code_lines(lines: Sequence[str], path: str) -> list[str]:
    out, in_blk, is_c, is_sl, mq = [], False, bool(_C_EXT_RE.search(path)), bool(_SL_EXT_RE.search(path)), ""
    for raw in lines:
        buf, i, n, q, sp, was_mq = [], 0, len(raw), mq, not mq, bool(mq)
        while i < n:
            ch, nxt = raw[i], raw[i + 1 : i + 2]
            if in_blk:
                if (j := raw.find("*/", i)) == -1: break
                in_blk, i, sp = False, j + 2, bool(buf and buf[-1] != " ")
            elif q: esc = ch == "\\" and q != "`" and i + 1 < n; buf.append(ch + nxt if esc else ch); q, i = ("" if not esc and ch == q else q), i + 1 + esc
            elif ch == "/" and nxt == "*": in_blk, i = True, i + 2
            elif (ch == "/" and nxt == "/" and (is_c or i == 0 or raw[i - 1] != ":")) or (ch == "#" and not is_c and (i == 0 or raw[i - 1].isspace())) or (ch == "-" and nxt == "-" and (is_sl or (i == 0 and (i + 2 == n or raw[i + 2].isspace())))): break
            elif ch.isspace(): sp, i = True, i + 1
            else: buf.append((" " if sp and buf else "") + ch); q, sp, i = (ch if ch in ("'", '"', "`") else ""), False, i + 1
        mq = q if q == "`" else ""
        if (s := "".join(buf)) or was_mq: out.append(("\x00" + s) if was_mq else s)
    return out
def _touched_paths(df: DiffFile, old_p: str, new_p: str) -> list[str]: return ([new_p] if new_p and df.status != "deleted" else []) + ([old_p] if old_p and df.status != "copied" and old_p != new_p else [])
def _has_substantive_delta(df: DiffFile, path: str) -> bool:
    if df.is_binary or df.status == "deleted" or not df.added_lines: return False
    is_py, is_ts = bool(_PY_EXT_RE.search(path)), bool(_SRC_EXT_RE.search(path))
    for h in df.hunks:
        if any(ln.kind == "add" for ln in h.lines):
            old_ls, new_ls = [ln.content for ln in h.lines if ln.kind in ("ctx", "del")], [ln.content for ln in h.lines if ln.kind in ("ctx", "add")]
            old_s, new_s = (_py_seq("\n".join(old_ls)), _py_seq("\n".join(new_ls))) if is_py else ((_ts_norm("\n".join(old_ls)), _ts_norm("\n".join(new_ls))) if is_ts else (_plain_code_lines(old_ls, path), _plain_code_lines(new_ls, path)))
            if not _is_subseq([ln for ln in new_ls if ln.strip()], [ln for ln in old_ls if ln.strip()]) if (old_s is None or new_s is None) else not _is_subseq(new_s, old_s): return True
    return False
def _py_dirs(tree: ast.Module, source: str) -> list[tuple[bool, tuple[int, ...], int, str]]:
    stmts, out, last_ln = sorted(((n.lineno, n.col_offset, n.end_lineno or n.lineno) for n in ast.walk(tree) if isinstance(n, ast.stmt))), [], 0
    for tok in tokenize.generate_tokens(io.StringIO(source).readline):
        if tok.type == tokenize.COMMENT and _PY_DIR_RE.search(tok.string):
            ln = tok.start[0]; out.append((ln == last_ln, tuple(i for i, (sl, _, el) in enumerate(stmts) if sl <= ln <= el), next((i for i, (sl, _, _) in enumerate(stmts) if sl > ln), -1), " ".join(tok.string.split())))
        elif tok.type not in _PY_SKIP_TOK and tok.type != tokenize.NEWLINE: last_ln = max(last_ln, tok.end[0])
    return out
def compute_test_ast_hash(path: str, source: str) -> str:
    """Return lowercase SHA-256 hex digest of a normalized AST or token stream."""
    if _PY_EXT_RE.search(path): tree = ast.parse(source, filename=path); payload = json.dumps({"a": ast.dump(tree, annotate_fields=True, include_attributes=False), "d": _py_dirs(tree, source)}, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    elif _SRC_EXT_RE.search(path): payload = json.dumps(_ts_norm(source), separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    else: payload = source.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
def _verify_hash(path: str, source: str, expected: str, line: int) -> Finding | None:
    try: actual = compute_test_ast_hash(path, source)
    except (SyntaxError, ValueError) as exc: return _pv(path, line, f"pinned test file could not be parsed: {exc}", "pinned_test_hashes")
    return None if actual == expected else _pv(path, line, f"pinned test hash mismatch: expected {expected[:12]}, got {actual[:12]}", "pinned_test_hashes")
def _check_pinned(norm_files: list[tuple[DiffFile, str, str]], pinned_raw: Mapping[str, str], file_sources: Mapping[str, str] | None) -> list[Finding]:
    findings, sources, pinned, checked = [], {}, {}, set()
    for raw_p, src in (file_sources or {}).items():
        try: norm = _norm_path(raw_p)
        except ValueError as exc: findings.append(_pv(raw_p, 0, f"invalid source path: {exc}", "pinned_test_hashes")); continue
        findings.append(_pv(norm, 0, f"conflicting sources provided for {norm}", "pinned_test_hashes")) if norm in sources and sources[norm] != src else sources.__setitem__(norm, src)
    for raw_k, digest in pinned_raw.items():
        try: norm_k = _norm_path(raw_k)
        except ValueError: norm_k = ""
        findings.append(_pv(norm_k or raw_k, 0, f"invalid pinned hash entry for {raw_k}", "pinned_test_hashes")) if not norm_k or not _HEX64_RE.fullmatch(digest) else pinned.__setitem__(norm_k, digest)
    for f, old_p, new_p in norm_files:
        if old_p in pinned and f.status != "copied" and old_p != new_p: checked.add(old_p); findings.append(_pv(old_p, 0, f"pinned test file was {'deleted' if f.status == 'deleted' else f'renamed to {new_p}'}", "pinned_test_hashes"))
        if new_p in pinned and f.status != "deleted":
            checked.add(new_p); err = _pv(new_p, 0, "pinned test file replaced with binary content", "pinned_test_hashes") if f.is_binary else (_pv(new_p, _first_line(f), "pinned test file modified without verified source", "pinned_test_hashes") if new_p not in sources else _verify_hash(new_p, sources[new_p], pinned[new_p], _first_line(f)))
            (findings.append(err) if err else None)
    findings.extend(err for p, exp in pinned.items() if p not in checked and p in sources and (err := _verify_hash(p, sources[p], exp, 0)))
    return findings
def evaluate_holdout_policy(files: Sequence[DiffFile], policy: CloudPolicyBundle, file_sources: Mapping[str, str] | None = None) -> list[Finding]:
    """Evaluate out-of-repo holdout policy rules; in-repo allow markers never bypass."""
    findings, norm_files = [], []
    for f in files:
        try: norm_files.append((f, _norm_path(f.old_path) if f.old_path else "", _norm_path(f.new_path) if f.new_path else ""))
        except ValueError as exc: findings.append(_pv(f.path, _first_line(f), f"invalid diff path: {exc}", "path_validation"))
    if policy.locked_paths and (locked := _valid_pats(policy.locked_paths, "locked_paths", findings)):
        findings.extend(_pv(p, _first_line(f), f"modified locked path matching {hit!r}", "locked_paths") for f, old_p, new_p in norm_files for p in _touched_paths(f, old_p, new_p) if (hit := next((pat for pat in locked if _match_path(pat, p)), None)))
    if policy.max_added_lines is not None and (total := sum(len(f.added_lines) for f in files if not f.is_binary)) > policy.max_added_lines: findings.append(_pv("", 0, f"PR adds {total} lines, exceeding max_added_lines={policy.max_added_lines}", "max_added_lines"))
    if policy.required_test_pairings:
        updated = [np for f, _, np in norm_files if np and _has_substantive_delta(f, np)]
        for src_pat, test_pats in policy.required_test_pairings.items():
            vsrc, vdst = _valid_pats((src_pat,), "required_test_pairings", findings), _valid_pats(test_pats, "required_test_pairings", findings)
            if vsrc and vdst and not any(_match_path(tp, up) for tp in vdst for up in updated):
                findings.extend(_pv(hp, _first_line(f), f"changed {hp} without updating a test matching {vdst}", "required_test_pairings") for f, old_p, new_p in norm_files if not f.is_binary and (hp := next((p for p in _touched_paths(f, old_p, new_p) if _match_path(vsrc[0], p) and not any(_match_path(tp, p) for tp in vdst)), None)))
    if policy.pinned_test_hashes: findings.extend(_check_pinned(norm_files, policy.pinned_test_hashes, file_sources))
    if policy.denied_patterns:
        compiled = []
        for pat in policy.denied_patterns:
            try: compiled.append((pat, re.compile(pat)))
            except re.error as exc: findings.append(_pv("", 0, f"invalid denied_patterns regex {pat!r}: {exc}", "denied_patterns"))
        findings.extend(_pv(np, ln, f"added line matches denied pattern {pat!r}", "denied_patterns") for f, _, np in norm_files if not f.is_binary and f.status != "deleted" and np for ln, text in f.added_lines for pat, rx in compiled if rx.search(text))
    return findings
