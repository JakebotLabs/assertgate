"""Deterministic YAML/shell scanner for newly added CI force-green bypasses."""
from __future__ import annotations
from collections import Counter
import re
from assertgate.models import Finding, RuleId, Severity
from assertgate.rules.python_ast import _ALLOW_RE, _valid_reason
_BLOCK_HDR_RE = re.compile(r"^([|>])(?:[1-9][+-]?|[+-][1-9]?)?\s*$")
_TRUE_RE = re.compile(r"^(?:true|'true'|\"true\"|\$\{\{\s*(?:true|'true'|\"true\"|!\s*false|1\s*==\s*1)\s*\}\})$", re.I)
_FALSE_RE = re.compile(r"^(?:false|'false'|\"false\"|\$\{\{\s*(?:false|'false'|\"false\"|!\s*true|1\s*==\s*0|0\s*==\s*1)\s*\}\})$", re.I)
_ENV_RE, _PLUS_E_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*="), re.compile(r"^\+[A-Za-z]*e[A-Za-z]*$")
_SHELLS, _TRUE_CMDS = frozenset({"sh", "bash", "dash", "zsh"}), frozenset({"true", "/bin/true", "/usr/bin/true"})
_WRAPPERS = frozenset({"command", "builtin", "exec", "nohup", "time", "!"})
_OPS = frozenset({"||", "&&", "|&", ";", "&", "|", "(", ")", "{", "}", "\n"})
_SKIP_SECS = frozenset({"env", "with", "outputs", "strategy", "matrix", "permissions", "concurrency", "services", "container"})
_ESC = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
_Hit = tuple[str, str, str, int, str]  # (scope, kind, detail, line, message)
def _fold_nl(m: re.Match[str]) -> str: return " " if (c := m.group(0).count("\n")) == 1 else "\n" * (c - 1)
def _sub_scope(k: str, p: str, s: str) -> str: return k if p == "jobs" else ("runs" if k == "runs" and s == "<root>" else s)
def _unquote(val: str, fold: bool = False) -> str:
    s = val.strip()
    if len(s) >= 2 and s[0] == s[-1] == "'": return (re.sub(r"[ \t]*\n(?:[ \t]*\n)*[ \t]*", _fold_nl, t) if fold else t) if (t := s[1:-1].replace("''", "'")) is not None else ""
    return re.sub(r'\\([nrt"\\]|\n[ \t]*)|[ \t]*\n(?:[ \t]*\n)*[ \t]*' if fold else r'\\([nrt"\\]|\n[ \t]*)', lambda m: _ESC[m.group(1)] if m.group(1) in _ESC else ("" if m.group(1) else _fold_nl(m)), s[1:-1]) if len(s) >= 2 and s[0] == s[-1] == '"' else s
def _scan_q(s: str, i: int, q: str) -> tuple[int, bool]:
    i += 1
    while i < len(s):
        if q == "'" and s[i] == "'":
            if i + 1 < len(s) and s[i + 1] == "'": i += 2; continue
            return i + 1, True
        if q == '"' and s[i] == "\\": i += 2; continue
        if s[i] == q: return i + 1, True
        i += 1
    return len(s), False
def _split_cmt(line: str, prev: str = " \t") -> tuple[str, str]:
    i = 0
    while i < len(line):
        if line[i] in ("'", '"'): i = _scan_q(line, i, line[i])[0]; continue
        if line[i] == "#" and (i == 0 or line[i - 1] in prev): return line[:i], line[i:]
        i += 1
    return line, ""
def _split_kv(text: str, flow: bool = False) -> tuple[str, str] | None:
    if not (s := text.strip()): return None
    if s[0] in ("'", '"'):
        end, ok = _scan_q(s, 0, s[0])
        return (_unquote(s[:end]), r[1:].strip()) if ok and (r := s[end:].lstrip(" \t")).startswith(":") and (flow or len(r) == 1 or r[1] in " \t\r\n") else None
    return next(((s[:i].strip(), s[i + 1 :].strip()) for i, ch in enumerate(s) if ch == ":" and (i + 1 == len(s) or s[i + 1] in " \t\r\n")), None)
def _split_flow(text: str, base_ln: int = 1) -> list[tuple[int, str]]:
    parts, start, depth, i = [], 0, 0, 0
    def add(end: int) -> None:
        if st := (seg := text[start:end]).strip(): parts.append((base_ln + text.count("\n", 0, start + len(seg) - len(seg.lstrip())), st))
    while i < len(text):
        if (ch := text[i]) in ("'", '"'): i = _scan_q(text, i, ch)[0]; continue
        depth += (ch in "[{") - (ch in "]}")
        if ch == "," and depth <= 0: add(i); start, depth = i + 1, 0
        i += 1
    add(len(text)); return parts
def _read_word(txt: str, i: int, stop: str, hd: bool = False) -> tuple[str, int, bool]:
    buf, q, n = [], False, len(txt)
    while i < n and (txt[i] not in stop or (hd and txt[i] == "&" and ((buf and buf[-1] in "<>") or (not buf and txt[i : i + 2] == "&>")))):
        if hd and txt[i : i + 2] == "<<": break
        if (c := txt[i]) in ("'", '"'):
            q, i = True, i + 1
            while i < n and txt[i] != c:
                if c == '"' and txt[i] == "\\" and i + 1 < n: buf.append(txt[i + 1]); i += 2
                else: buf.append(txt[i]); i += 1
            i += 1
        elif c == "\\" and i + 1 < n: buf.append(txt[i + 1]); i += 2
        else: buf.append(c); i += 1
    return "".join(buf), i, q
def _tok_shell(lines: list[tuple[int, str]], folded: bool = False) -> tuple[list[tuple[str, int, bool]], list[tuple[int, str]]]:
    if folded:
        base, merged = min((len(t) - len(t.lstrip(" \t")) for _l, t in lines if t.strip()), default=0), []
        for ln, txt in lines:
            st, wi = txt.strip(), len(txt) - len(txt.lstrip(" \t"))
            if st and merged and merged[-1][1] and wi == base == merged[-1][2]: merged[-1] = (merged[-1][0], merged[-1][1] + " " + st, base)
            else: merged.append((ln, st, wi if st else -1))
        lines = [(ln, t) for ln, t, _w in merged]
    elif lines: base = min((len(t) - len(t.lstrip(" ")) for _l, t in lines if t.strip()), default=0); lines = [(ln, t[base:] if t.startswith(" " * base) else t) for ln, t in lines]
    toks, cmts, pending, active, arith = [], [], [], False, 0
    for idx, (ln, txt) in enumerate(lines):
        if active:
            if (txt.rstrip("\r").lstrip("\t") if pending[0][1] else txt.rstrip("\r")) == pending[0][0]: pending.pop(0); active = bool(pending)
            continue
        i, n = 0, len(txt)
        while i < n:
            if (ch := txt[i]) in " \t\r": i += 1; continue
            if ch == "#" and (i == 0 or txt[i - 1] in " \t;|&(&"): cmts.append((ln, txt[i:])); break
            if ch == "\\" and i + 1 == n and idx + 1 < len(lines): break
            if txt[i : i + 2] == "((": arith += 1; toks.extend((("(", ln, False),) * 2); i += 2; continue
            if arith > 0 and txt[i : i + 2] == "))": arith -= 1; toks.extend(((")", ln, False),) * 2); i += 2; continue
            if arith == 0 and txt[i : i + 2] == "<<":
                if txt[i : i + 3] == "<<<": i += 3; continue
                i += 2; st = i < n and txt[i] == "-"; i += st
                while i < n and txt[i] in " \t": i += 1
                delim, i, dq = _read_word(txt, i, " \t\r;|&()<>{}")
                if delim or dq: pending.append((delim, st))
                continue
            if txt[i : i + 2] in ("||", "&&", "|&"): toks.append((txt[i : i + 2], ln, False)); i += 2; continue
            if ch in ";&|(){}" and not (ch == "&" and txt[i : i + 2] == "&>"): toks.append((ch, ln, False)); i += 1; continue
            word, i, q = _read_word(txt, i, " \t\r;|&(){}", hd=(arith == 0))
            if word or q: toks.append((word, ln, q))
        if not ((rt := txt.rstrip()).endswith("\\") and not rt.endswith("\\\\")): toks.append(("\n", ln, False)); active = bool(pending)
    return toks, cmts
def _scan_shell(lines: list[tuple[int, str]], scope: str, folded: bool = False, depth: int = 0, init_or: bool = False) -> tuple[list[_Hit], list[tuple[int, str]]]:
    if depth > 4: return [], []
    toks, cmts = _tok_shell(lines, folded=folded); hits, stmts, cur, sep = [], [], [], "\n"
    for tok, ln, q in toks:
        if not q and tok in _OPS:
            if cur: stmts.append((cur, sep)); cur = []
            if tok in ("(", "{", ")", "}"): stmts.append(([(tok, ln, False)], sep if tok in ("(", "{") else tok))
            sep = tok
        else: cur.append((tok, ln, q))
    if cur: stmts.append((cur, sep))
    if_d = case_d = loop_d = 0; saw_cmd, grp = False, []
    for si, (raw, psep) in enumerate(stmts):
        if len(raw) == 1 and not raw[0][2] and raw[0][0] in ("(", "{", ")", "}"):
            (grp.append((init_or or psep == "||" or (bool(grp) and grp[-1][0]), psep == "&&" or (bool(grp) and grp[-1][1]))) if raw[0][0] in ("(", "{") else (grp.pop() if grp else None)); continue
        in_or, in_and, idx = init_or or psep == "||" or (bool(grp) and grp[-1][0]), psep == "&&" or (bool(grp) and grp[-1][1]), 0
        while idx < len(raw) and raw[idx][0] in ("then", "do", "else", "elif"): idx += 1
        while idx < len(raw) and (raw[idx][0] in _WRAPPERS or _ENV_RE.match(raw[idx][0])): idx += 1
        if idx >= len(raw): continue
        cmd, cln, args = raw[idx][0], raw[idx][1], [t[0] for t in raw[idx + 1 :]]
        if cmd in ("if", "case", "for", "while", "until", "select"): if_d, case_d, loop_d, saw_cmd = if_d + (cmd == "if"), case_d + (cmd == "case"), loop_d + (cmd in ("for", "while", "until", "select")), True; continue
        if cmd in ("fi", "esac", "done"): if_d, case_d, loop_d = max(0, if_d - (cmd == "fi")), max(0, case_d - (cmd == "esac")), max(0, loop_d - (cmd == "done")); continue
        if (base := cmd.rsplit("/", 1)[-1]) in _SHELLS:
            ai = 0
            while ai < len(args):
                if args[ai] == "-o" and ai + 1 < len(args): ai += 2
                elif args[ai].startswith("-") and not args[ai].startswith("--") and "c" in args[ai][1:]:
                    if ai + 1 < len(args): hits.extend(_scan_shell([(cln, p) for p in args[ai + 1].splitlines()], scope, depth=depth + 1, init_or=in_or)[0])
                    break
                else: ai += 1
        if base == "set":
            for ai, a in enumerate(args):
                if a == "--": break
                if _PLUS_E_RE.match(a): hits.append((scope, "set-plus-e", "set +e", cln, "CI command disables fail-fast with set +e"))
                elif a == "+o" and ai + 1 < len(args) and args[ai + 1] in ("errexit", "pipefail"): hits.append((scope, f"set-plus-{args[ai + 1]}", f"set +o {args[ai + 1]}", cln, f"CI command disables {args[ai + 1]} with set +o {args[ai + 1]}"))
        if in_or and (cmd in _TRUE_CMDS or cmd == ":"): lbl = "|| true" if cmd in _TRUE_CMDS else "|| :"; hits.append((scope, "or-true" if cmd in _TRUE_CMDS else "or-colon", lbl, cln, f"CI command masks failure with {lbl}"))
        elif in_or and cmd in ("exit", "return") and args and args[0] == "0": hits.append((scope, f"or-{cmd}-0", f"|| {cmd} 0", cln, f"CI command masks failure with || {cmd} 0"))
        elif not in_or and if_d == case_d == loop_d == 0 and not grp and saw_cmd and not in_and:
            if (cmd in _TRUE_CMDS or cmd == ":") and si == len(stmts) - 1: hits.append((scope, "seq-true", f"trailing {cmd}", cln, f"CI step ends with force-green {cmd} after prior command"))
            elif cmd == "exit" and args and args[0] == "0": hits.append((scope, "seq-exit-0", "exit 0", cln, "CI step masks prior command with exit 0"))
        saw_cmd = True
    return hits, cmts
def _collect(source: str, path: str) -> tuple[list[_Hit], list[Finding], set[int], set[int]]:
    lines, hits, unallowed, reasoned, cmt_only, stack = source.splitlines(), [], [], set(), set(), []
    blk = q_buf = flow_buf = None
    def rec_cmt(ln: int, cmt: str, only: bool) -> None:
        if m := _ALLOW_RE.search(cmt): (reasoned.add(ln), cmt_only.add(ln) if only else None) if _valid_reason(m.group(1)) else unallowed.append(Finding(RuleId.UNREASONED_ALLOW, Severity.ERROR, path, ln, "allow marker missing reason"))
    def run_sh(rows: list[tuple[int, str]], scope: str, folded: bool = False, chk: bool = False) -> None:
        sh_h, sh_c = _scan_shell(rows, scope, folded=folded); hits.extend(sh_h); [rec_cmt(cln, cmt, chk and 0 < cln <= len(lines) and lines[cln - 1].lstrip().startswith("#")) for cln, cmt in sh_c]
    def flush_blk() -> None:
        nonlocal blk
        if blk and blk[1] and blk[4]: run_sh(blk[4], blk[3], folded=blk[2], chk=True)
        blk = None
    def cur_scope() -> str: keys = [k for _i, k in stack]; return next((keys[i + 1] for i, k in enumerate(keys) if k == "jobs" and i + 1 < len(keys)), "runs" if "runs" in keys else "<root>")
    def check_kv(ln: int, k: str, v: str, scope: str, allow_run: bool, fold: bool = False) -> None:
        if k == "continue-on-error" and _TRUE_RE.match(v.strip()): hits.append((scope, "continue-on-error", "continue-on-error: true", ln, "continue-on-error: true suppresses CI failures"))
        elif k == "if" and _FALSE_RE.match(v.strip()): hits.append((scope, "if-false", "if: false", ln, "if: false disables CI job or step"))
        elif allow_run and k == "run" and v.strip(): run_sh([(ln, p) for p in _unquote(v, fold=fold).splitlines()], scope)
    def scan_flow(ln: int, raw: str, scope: str, pkey: str) -> None:
        if (s := raw.strip()).startswith("[") and s.endswith("]"): [scan_flow(iln, it, scope, pkey) for iln, it in _split_flow(s[1:-1], ln)]
        elif s.startswith("{") and s.endswith("}"):
            for iln, it in _split_flow(s[1:-1], ln):
                if (kv := _split_kv(it, True)) is None: continue
                vln = iln + (it[: -len(kv[1])].count("\n") if kv[1] else 0)
                if kv[1].startswith(("{", "[")): (scan_flow(vln, kv[1], _sub_scope(kv[0], pkey, scope), kv[0]) if not (kv[0] in _SKIP_SECS and pkey != "jobs") else None)
                else: (reasoned.add(vln) if "\n" in kv[1] and kv[1][0] in ("'", '"') and (vln + kv[1].count("\n")) in reasoned else None); check_kv(vln, kv[0], kv[1], scope, allow_run=True, fold=True)
    def adv_flow(ln: int, s: str, raw_ln: bool) -> None:
        nonlocal flow_buf
        i, n, d, q = 0, len(s), flow_buf[4], flow_buf[5]
        while i < n:
            if q is not None:
                end, ok = _scan_q(q + s[i:], 0, q); q = None if ok else q; i += end - 1
                if not ok: break
                continue
            if (ch := s[i]) in ("'", '"'): end, ok = _scan_q(s, i, ch); q = None if ok else ch; i = end; continue
            if raw_ln and ch == "#" and (i == 0 or s[i - 1] in " \t"): rec_cmt(ln, s[i:], not s[:i].strip()); s = s[:i]; break
            if ch in "[{]}" and (d := d + (ch in "[{") - (ch in "]}")) == 0:
                if raw_ln and (tc := _split_cmt(s[i + 1 :])[1]): rec_cmt(ln, tc, False)
                if flow_buf[3]: scan_flow(flow_buf[0], s[: i + 1] if flow_buf[6] is None else flow_buf[6] + "\n" + s[: i + 1], flow_buf[1], flow_buf[2])
                flow_buf = None; return
            i += 1
        flow_buf[4], flow_buf[5], flow_buf[6] = d, q, (s if flow_buf[6] is None else flow_buf[6] + "\n" + s)
    def start_flow(ln: int, s: str, scope: str, pkey: str, active: bool) -> None: nonlocal flow_buf; flow_buf = [ln, scope, pkey, active, 0, None, None]; adv_flow(ln, s, False)
    for ln, raw in enumerate(lines, start=1):
        if flow_buf is not None: adv_flow(ln, raw, True); continue
        if q_buf is not None:
            q_ch, q_ln, q_sc, q_txt = q_buf; end, ok = _scan_q(q_ch + raw, 0, q_ch)
            if ok:
                if tail_c := _split_cmt(raw[end - 1 :])[1]: rec_cmt(ln, tail_c, False)
                if ln in reasoned: reasoned.add(q_ln)
                run_sh([(q_ln, p) for p in _unquote(q_ch + q_txt + "\n" + raw[: end - 1], fold=True).splitlines()], q_sc); q_buf = None
            else: q_buf = (q_ch, q_ln, q_sc, q_txt + "\n" + raw)
            continue
        ind = len(raw) - len(raw.lstrip(" \t"))
        if blk is not None:
            if not raw.strip() or ind > blk[0]: (blk[4].append((ln, raw)) if blk[1] else None); continue
            flush_blk()
        code, cmt = _split_cmt(raw)
        if cmt: rec_cmt(ln, cmt, not code.strip())
        if not (lstr := code.lstrip(" \t")): continue
        is_item = lstr.startswith("- ") or lstr == "-"
        while stack and (stack[-1][0] > ind if is_item else stack[-1][0] >= ind): stack.pop()
        body, item_ind = (lstr[2:] if lstr.startswith("- ") else ("" if is_item else lstr)), (ind + 2 if is_item else ind)
        if not body.strip(): continue
        ignored = any(k in _SKIP_SECS and not (i > 0 and stack[i - 1][1] == "jobs") for i, (_ind, k) in enumerate(stack))
        if body.strip().startswith(("{", "[")): start_flow(ln, body.strip(), cur_scope(), stack[-1][1] if stack else "", not ignored); continue
        if (kv := _split_kv(body)) is None: continue
        key, val, parent = kv[0], kv[1], (stack[-1][1] if stack else "")
        if bm := _BLOCK_HDR_RE.match(val): blk = (item_ind, key == "run" and not ignored and (parent == "steps" or is_item), bm.group(1) == ">", cur_scope(), [])
        elif val == "": stack.append((item_ind, key))
        elif key == "run" and val and val[0] in ("'", '"') and not _scan_q(val, 0, val[0])[1]: (q_buf := (val[0], ln, cur_scope(), val[1:])) if (not ignored and (parent == "steps" or is_item)) else None
        elif val.startswith(("{", "[")): start_flow(ln, val, _sub_scope(key, parent, cur_scope()), key, not ignored and not (key in _SKIP_SECS and parent != "jobs"))
        elif not ignored and (is_item or parent == "steps" or (len(stack) >= 2 and stack[-2][1] == "jobs")): check_kv(ln, key, val, cur_scope(), allow_run=(key == "run" and (is_item or parent == "steps")))
    flush_blk(); return hits, unallowed, reasoned, cmt_only
def scan_ci_force_green(path: str, old_src: str, new_src: str) -> list[Finding]:
    """Flag newly added CI force-green bypasses in workflow or composite action YAML."""
    old_hits, old_un, old_r, old_co = _collect(old_src, path); new_hits, new_un, new_r, new_co = _collect(new_src, path)
    old_lines, new_lines, old_cnt, unmatched, out = old_src.splitlines(), new_src.splitlines(), {}, [], []
    for s, k, d, ln, _m in old_hits:
        if ln not in old_r and (ln - 1) not in old_co: old_cnt.setdefault((s, k, d), Counter())[old_lines[ln - 1].strip()] += 1
    for s, k, d, ln, msg in new_hits:
        if ln in new_r or (ln - 1) in new_co: continue
        key, txt = (s, k, d), (new_lines[ln - 1].strip() if 0 < ln <= len(new_lines) else "")
        if (cnt := old_cnt.get(key)) and cnt[txt] > 0: cnt[txt] -= 1
        else: unmatched.append((key, ln, msg, s))
    for key, ln, msg, s in unmatched:
        if (cnt := old_cnt.get(key)) and (any_t := next((t for t, v in cnt.items() if v > 0), None)) is not None: cnt[any_t] -= 1
        else: out.append(Finding(RuleId.CI_FORCE_GREEN, Severity.ERROR, path, ln, msg, s))
    old_allow = Counter(old_lines[f.line - 1].strip() for f in old_un if 0 < f.line <= len(old_lines))
    for f in new_un: (old_allow.__setitem__(txt, old_allow[txt] - 1) if old_allow[txt := (new_lines[f.line - 1].strip() if 0 < f.line <= len(new_lines) else "")] > 0 else out.append(f))
    return sorted(out, key=lambda f: (f.line, f.rule_id.value, f.symbol))
