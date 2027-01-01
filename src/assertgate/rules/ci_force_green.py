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
_OR_KINDS = frozenset({"or-true", "or-colon", "or-exit-0", "or-return-0"})
_JOB_CTX_KEYS = frozenset({"if", "env", "defaults", "strategy", "continue-on-error", "container", "runs-on", "needs", "services"})
_TOP_CTX_KEYS = frozenset({"on", "env", "defaults"})
_SAFE_FETCH_FLAGS = frozenset({"--quiet", "-q", "--force", "-f", "--no-tags", "--no-write-fetch-head", "--prune", "-p", "--no-recurse-submodules", "--no-auto-gc", "--no-auto-maintenance", "--atomic", "--ipv4", "--ipv6", "-4", "-6"})
_SAFE_REV_LIST_FLAGS = frozenset({"--objects", "--no-walk", "--no-walk=sorted", "--no-walk=unsorted", "--missing=print", "--all", "--no-merges", "--first-parent"})
_SAFE_REV_PARSE_FLAGS = frozenset({"--quiet", "-q", "--verify"})
_DEVNULL_REDIRS = frozenset({">/dev/null", "1>/dev/null", "2>/dev/null", "&>/dev/null", "2>&1"})
_REMOTE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_ASSIGN_DOLLAR_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=\$$")
_SAFE_REF_RE = re.compile(r"^(?:\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z0-9][A-Za-z0-9._/~^-]*)$")
_UNSAFE_SHELL_VARS = frozenset({"PATH", "IFS", "HOME", "SHELL", "ENV", "BASH_ENV", "CDPATH", "GLOBIGNORE"})
_UNSAFE_SHELL_VAR_PFX = ("LD_", "GIT_", "GITHUB_", "ACTIONS_", "RUNNER_")
_TAG_REFSPEC_RE = re.compile(r"^\+?refs/tags/([A-Za-z0-9._/-]+):refs/tags/\1$")
_REV_PARSE_TAG_RE = re.compile(r"^refs/tags/([A-Za-z0-9._/-]+)(?:\^(?:\{(?:commit|tag|object)\})?)?$")
_YAML_ANCHOR_RE = re.compile(r"(?:^|[\s:,\[{])(?:<<\s*:|[&*][A-Za-z0-9_-]+)")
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
            if (ch in ";&|()" and not (ch == "&" and txt[i : i + 2] == "&>")) or (ch == "{" and (i + 1 == n or txt[i + 1] in " \t\r;|&()")) or (ch == "}" and (i + 1 == n or txt[i + 1] in " \t\r;|&()<>")): toks.append((ch, ln, False)); i += 1; continue
            word, i, q = _read_word(txt, i, " \t\r;|&()", hd=(arith == 0))
            if word or q: toks.append((word, ln, q))
        if not ((rt := txt.rstrip()).endswith("\\") and not rt.endswith("\\\\")): toks.append(("\n", ln, False)); active = bool(pending)
    return toks, cmts
def _valid_tag_name(tag: str) -> bool:
    return bool(tag) and ".." not in tag and "//" not in tag and not tag.startswith((".", "/")) and not tag.endswith((".", "/", ".lock"))
def _is_optional_tag_fetch_or_true(stmts: list[tuple[list[tuple[str, int, bool]], str]], si: int, raw: list[tuple[str, int, bool]], idx: int, psep: str, init_or: bool, grp: list[tuple[bool, bool]]) -> bool:
    if init_or or grp or psep != "||" or idx != 0 or len(raw) != 1 or raw[0][2] or raw[0][0] != "true" or si <= 0 or si + 2 >= len(stmts): return False
    prev_raw, prev_psep = stmts[si - 1]
    if prev_psep not in ("\n", ";") or len(prev_raw) < 4 or prev_raw[0][2] or prev_raw[1][2] or prev_raw[0][0] not in ("git", "/usr/bin/git") or prev_raw[1][0] != "fetch": return False
    remote = tag = None
    for tok, _ln, q in prev_raw[2:]:
        if not q and (tok in _DEVNULL_REDIRS or tok in _SAFE_FETCH_FLAGS): continue
        if (rm := _TAG_REFSPEC_RE.fullmatch(tok)) is not None:
            if tag is not None or not _valid_tag_name(rm.group(1)): return False
            tag = rm.group(1)
        elif not q and remote is None and tag is None and _REMOTE_NAME_RE.fullmatch(tok) and ".." not in tok: remote = tok
        else: return False
    if remote is None or tag is None: return False
    nxt_raw, nxt_psep = stmts[si + 1]
    if nxt_psep not in ("\n", ";") or len(nxt_raw) < 5 or nxt_raw[0][2] or nxt_raw[0][0] != "if" or nxt_raw[1][2] or nxt_raw[1][0] not in ("git", "/usr/bin/git") or nxt_raw[2][2] or nxt_raw[2][0] != "rev-parse": return False
    saw_verify = saw_ref = False
    for tok, _ln, q in nxt_raw[3:]:
        if not q and tok in _DEVNULL_REDIRS: continue
        if not q and tok in _SAFE_REV_PARSE_FLAGS: saw_verify = saw_verify or tok == "--verify"
        elif not saw_ref and (vm := _REV_PARSE_TAG_RE.fullmatch(tok)) is not None and vm.group(1) == tag: saw_ref = True
        else: return False
    then_raw, then_psep = stmts[si + 2]
    return saw_verify and saw_ref and then_psep in (";", "\n") and bool(then_raw) and not then_raw[0][2] and then_raw[0][0] == "then"
def _is_var_ref(tok: str, var: str) -> bool:
    return tok == f"${var}" or tok == f"${{{var}}}"
def _safe_echo_args(args: list[tuple[str, int, bool]], var: str) -> bool:
    count_re = re.compile(rf"\$\(echo (?:\${var}|\$\{{{var}\}}) \| wc -l\)")
    for tok, _ln, _q in args:
        if ">" in tok or "<" in tok: return False
        cleaned = count_re.sub("", tok)
        if "`" in cleaned or "$(" in cleaned: return False
    return True
def _consume_safe_echos(stmts: list[tuple[list[tuple[str, int, bool]], str]], k: int, var: str) -> int | None:
    start = k
    while k < len(stmts):
        sr, sp = stmts[k]
        if sp in ("\n", ";") and sr and not sr[0][2] and sr[0][0] == "echo" and _safe_echo_args(sr[1:], var): k += 1
        else: break
    return k if k > start else None
def _is_git_missing_prefetch_or_true(stmts: list[tuple[list[tuple[str, int, bool]], str]], si: int, raw: list[tuple[str, int, bool]], idx: int, psep: str, init_or: bool, grp: list[tuple[bool, bool]]) -> bool:
    if init_or or grp or psep != "||" or idx != 0 or len(raw) != 1 or raw[0][2] or raw[0][0] != "true" or si < 5 or si + 8 >= len(stmts): return False
    base_ln = raw[0][1]
    a_raw, a_psep = stmts[si - 5]
    if a_psep not in ("\n", ";") or len(a_raw) != 1 or a_raw[0][2] or a_raw[0][1] != base_ln or (m_var := _ASSIGN_DOLLAR_RE.fullmatch(a_raw[0][0])) is None: return False
    var = m_var.group(1)
    if var in _UNSAFE_SHELL_VARS or var.startswith(_UNSAFE_SHELL_VAR_PFX): return False
    if stmts[si - 4] != ([("(", base_ln, False)], "\n") or stmts[si - 1] != ([(")", base_ln, False)], ")"): return False
    rl_raw, rl_psep = stmts[si - 3]
    if rl_psep != "(" or len(rl_raw) < 5 or rl_raw[0][2] or rl_raw[1][2] or rl_raw[0][0] not in ("git", "/usr/bin/git") or rl_raw[1][0] != "rev-list" or any(ln != base_ln for _t, ln, _q in rl_raw): return False
    saw_obj = saw_miss = False; ref: str | None = None
    for tok, _ln, q in rl_raw[2:]:
        if not q and tok in _DEVNULL_REDIRS: continue
        if not q and tok in _SAFE_REV_LIST_FLAGS: saw_obj = saw_obj or tok == "--objects"; saw_miss = saw_miss or tok == "--missing=print"
        elif ref is None and _SAFE_REF_RE.fullmatch(tok) and ".." not in tok: ref = tok
        else: return False
    if not (saw_obj and saw_miss and ref is not None): return False
    sd_raw, sd_psep = stmts[si - 2]
    if sd_psep != "|" or len(sd_raw) != 3 or sd_raw[0][2] or sd_raw[1][2] or sd_raw[0][0] != "sed" or sd_raw[1][0] != "-n" or sd_raw[2][0] not in ("s/^?//p", r"s/^\?//p") or any(ln != base_ln for _t, ln, _q in sd_raw): return False
    if_raw, if_psep = stmts[si + 1]
    if if_psep not in ("\n", ";"): return False
    if_br = len(if_raw) == 5 and not if_raw[0][2] and not if_raw[1][2] and not if_raw[2][2] and not if_raw[4][2] and if_raw[0][0] == "if" and if_raw[1][0] == "[" and if_raw[2][0] == "-z" and if_raw[4][0] == "]" and _is_var_ref(if_raw[3][0], var)
    if_ts = len(if_raw) == 4 and not if_raw[0][2] and not if_raw[1][2] and not if_raw[2][2] and if_raw[0][0] == "if" and if_raw[1][0] == "test" and if_raw[2][0] == "-z" and _is_var_ref(if_raw[3][0], var)
    if not (if_br or if_ts) or stmts[si + 2][1] not in (";", "\n") or len(stmts[si + 2][0]) != 1 or stmts[si + 2][0][0][2] or stmts[si + 2][0][0][0] != "then": return False
    if (k := _consume_safe_echos(stmts, si + 3, var)) is None or k + 4 >= len(stmts): return False
    el_raw, el_psep = stmts[k]
    if el_psep not in ("\n", ";") or len(el_raw) != 3 or el_raw[0][2] or el_raw[1][2] or el_raw[0][0] != "elif" or el_raw[1][0] != "echo" or not _is_var_ref(el_raw[2][0], var): return False
    ft_raw, ft_psep = stmts[k + 1]
    if ft_psep != "|" or len(ft_raw) < 4 or ft_raw[0][2] or ft_raw[0][0] not in ("git", "/usr/bin/git"): return False
    fi_idx = 3 if (len(ft_raw) >= 6 and not ft_raw[1][2] and not ft_raw[2][2] and ft_raw[1][0] == "-c" and ft_raw[2][0] == "fetch.negotiationAlgorithm=noop") else 1
    if fi_idx >= len(ft_raw) or ft_raw[fi_idx][2] or ft_raw[fi_idx][0] != "fetch": return False
    saw_stdin = False; remote: str | None = None
    for tok, _ln, q in ft_raw[fi_idx + 1 :]:
        if not q and tok in _DEVNULL_REDIRS: continue
        if not q and (tok in _SAFE_FETCH_FLAGS or tok == "--stdin"): saw_stdin = saw_stdin or tok == "--stdin"
        elif not q and remote is None and _REMOTE_NAME_RE.fullmatch(tok) and ".." not in tok: remote = tok
        else: return False
    if not (saw_stdin and remote is not None) or stmts[k + 2][1] not in (";", "\n") or len(stmts[k + 2][0]) != 1 or stmts[k + 2][0][0][2] or stmts[k + 2][0][0][0] != "then": return False
    if (k := _consume_safe_echos(stmts, k + 3, var)) is None or k >= len(stmts): return False
    if stmts[k][1] in ("\n", ";") and len(stmts[k][0]) == 1 and not stmts[k][0][0][2] and stmts[k][0][0][0] == "else":
        if (k := _consume_safe_echos(stmts, k + 1, var)) is None or k >= len(stmts): return False
    return stmts[k][1] in ("\n", ";") and len(stmts[k][0]) == 1 and not stmts[k][0][0][2] and stmts[k][0][0][0] == "fi"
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
        if in_or and (cmd in _TRUE_CMDS or cmd == ":"):
            if not _is_optional_tag_fetch_or_true(stmts, si, raw, idx, psep, init_or, grp) and not _is_git_missing_prefetch_or_true(stmts, si, raw, idx, psep, init_or, grp):
                lbl = "|| true" if cmd in _TRUE_CMDS else "|| :"; hits.append((scope, "or-true" if cmd in _TRUE_CMDS else "or-colon", lbl, cln, f"CI command masks failure with {lbl}"))
        elif in_or and cmd in ("exit", "return") and args and args[0] == "0": hits.append((scope, f"or-{cmd}-0", f"|| {cmd} 0", cln, f"CI command masks failure with || {cmd} 0"))
        elif not in_or and if_d == case_d == loop_d == 0 and not grp and saw_cmd and not in_and:
            if (cmd in _TRUE_CMDS or cmd == ":") and si == len(stmts) - 1: hits.append((scope, "seq-true", f"trailing {cmd}", cln, f"CI step ends with force-green {cmd} after prior command"))
            elif cmd == "exit" and args and args[0] == "0": hits.append((scope, "seq-exit-0", "exit 0", cln, "CI step masks prior command with exit 0"))
        saw_cmd = True
    return hits, cmts
def _collect(source: str, path: str) -> tuple[list[_Hit], list[Finding], set[int], set[int], list[tuple | None], list[tuple | None], bool, list[int | None], dict]:
    lines, hits, hit_steps, unallowed, reasoned, cmt_only, stack = source.splitlines(), [], [], [], set(), set(), []
    job_ctx: dict[str, list[str]] = {}; job_rename_ctx: dict[str, list[str]] = {}; job_bad: set[str] = set(); job_unsafe: set[str] = set()
    job_counts: Counter[str] = Counter(); flow_jobs: set[str] = set(); jobs_flow = False; job_step_ids: dict[str, list[int]] = {}
    step_ctx: dict[int, list[str]] = {}; step_or_ctx: dict[int, list[str]] = {}; step_bad: set[int] = set(); step_job: dict[int, str] = {}
    top_ctx: list[str] = []; top_bad = False; cur_step: int | None = None; next_step = 0
    blk = q_buf = flow_buf = None
    def mark_step_bad(sid: int) -> None:
        step_bad.add(sid)
        if sid in step_job: job_unsafe.add(step_job[sid])
    def add_ctx(tgt: tuple[str, object] | None, text: str, is_run: bool = False, add_rename: bool = True, add_step_or: bool = True) -> None:
        nonlocal top_bad
        if tgt is None or not (st := text.strip()): return
        kind_t, tid = tgt
        bad_a = (not is_run) and bool(_YAML_ANCHOR_RE.search(st))
        if kind_t == "step":
            assert isinstance(tid, int)
            step_ctx.setdefault(tid, []).append(st)
            if add_step_or: step_or_ctx.setdefault(tid, []).append(st)
            if bad_a: mark_step_bad(tid)
        elif kind_t == "job":
            assert isinstance(tid, str)
            job_ctx.setdefault(tid, []).append(st)
            if add_rename: job_rename_ctx.setdefault(tid, []).append(st)
            if bad_a: job_bad.add(tid); job_unsafe.add(tid)
        elif kind_t == "top":
            top_ctx.append(st)
            if bad_a: top_bad = True
    def rec_cmt(ln: int, cmt: str, only: bool) -> None:
        if m := _ALLOW_RE.search(cmt): (reasoned.add(ln), cmt_only.add(ln) if only else None) if _valid_reason(m.group(1)) else unallowed.append(Finding(RuleId.UNREASONED_ALLOW, Severity.ERROR, path, ln, "allow marker missing reason"))
    def run_sh(rows: list[tuple[int, str]], scope: str, folded: bool = False, chk: bool = False, step_id: int | None = None) -> None:
        sh_h, sh_c = _scan_shell(rows, scope, folded=folded)
        hits.extend(sh_h); hit_steps.extend((step_id,) * len(sh_h))
        [rec_cmt(cln, cmt, chk and 0 < cln <= len(lines) and lines[cln - 1].lstrip().startswith("#")) for cln, cmt in sh_c]
    def flush_blk() -> None:
        nonlocal blk
        if blk and blk[1] and blk[4]: run_sh(blk[4], blk[3], folded=blk[2], chk=True, step_id=blk[5])
        elif blk and blk[7]:
            raw_lines = [r for _l, r in blk[4] if r.strip()]
            joined = " ".join(r.strip() for r in raw_lines)
            if not raw_lines or _FALSE_RE.match(joined) or any(_YAML_ANCHOR_RE.search(r) for r in raw_lines):
                assert blk[6] is not None and isinstance(blk[6][1], str)
                job_bad.add(blk[6][1]); job_unsafe.add(blk[6][1])
        blk = None
    def cur_scope() -> str: keys = [k for _i, k in stack]; return next((keys[i + 1] for i, k in enumerate(keys) if k == "jobs" and i + 1 < len(keys)), "runs" if "runs" in keys else "<root>")
    def check_kv(ln: int, k: str, v: str, scope: str, allow_run: bool, fold: bool = False, step_id: int | None = None) -> None:
        if k == "continue-on-error" and _TRUE_RE.match(v.strip()):
            hits.append((scope, "continue-on-error", "continue-on-error: true", ln, "continue-on-error: true suppresses CI failures")); hit_steps.append(step_id)
            if step_id is not None: step_bad.add(step_id)
            elif scope not in ("<root>", "runs"): job_bad.add(scope)
        elif k == "if" and _FALSE_RE.match(v.strip()):
            hits.append((scope, "if-false", "if: false", ln, "if: false disables CI job or step")); hit_steps.append(step_id)
            if step_id is not None: step_bad.add(step_id)
            elif scope not in ("<root>", "runs"): job_bad.add(scope); job_unsafe.add(scope)
        elif allow_run and k == "run" and v.strip(): run_sh([(ln, p) for p in _unquote(v, fold=fold).splitlines()], scope, step_id=step_id)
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
        if flow_buf[7] is not None:
            tk, tid = flow_buf[7]
            if tk == "step": mark_step_bad(tid)
            elif tk == "job": job_bad.add(tid); job_unsafe.add(tid)
            elif tk == "top":
                nonlocal top_bad
                top_bad = True
        flow_buf[4], flow_buf[5], flow_buf[6] = d, q, (s if flow_buf[6] is None else flow_buf[6] + "\n" + s)
    def start_flow(ln: int, s: str, scope: str, pkey: str, active: bool, ctx_tgt: tuple[str, object] | None = None) -> None:
        nonlocal flow_buf; flow_buf = [ln, scope, pkey, active, 0, None, None, ctx_tgt]; adv_flow(ln, s, False)
    for ln, raw in enumerate(lines, start=1):
        if flow_buf is not None: adv_flow(ln, raw, True); continue
        if q_buf is not None:
            q_ch, q_ln, q_sc, q_txt, q_sid = q_buf; end, ok = _scan_q(q_ch + raw, 0, q_ch)
            if ok:
                if tail_c := _split_cmt(raw[end - 1 :])[1]: rec_cmt(ln, tail_c, False)
                if ln in reasoned: reasoned.add(q_ln)
                if q_sid is not None: mark_step_bad(q_sid)
                run_sh([(q_ln, p) for p in _unquote(q_ch + q_txt + "\n" + raw[: end - 1], fold=True).splitlines()], q_sc, step_id=q_sid); q_buf = None
            else: q_buf = (q_ch, q_ln, q_sc, q_txt + "\n" + raw, q_sid)
            continue
        ind = len(raw) - len(raw.lstrip(" \t"))
        if blk is not None:
            if not raw.strip() or ind > blk[0]:
                if blk[1] or blk[7]: blk[4].append((ln, raw))
                if raw.strip(): add_ctx(blk[6], raw if (blk[1] or blk[7]) else _split_cmt(raw)[0], is_run=blk[1])
                continue
            flush_blk()
        code, cmt = _split_cmt(raw)
        if cmt: rec_cmt(ln, cmt, not code.strip())
        if not (lstr := code.lstrip(" \t")): continue
        is_item = lstr.startswith("- ") or lstr == "-"
        while stack and (stack[-1][0] > ind if is_item else stack[-1][0] >= ind): stack.pop()
        keys = [k for _i, k in stack]
        body, item_ind = (lstr[2:] if lstr.startswith("- ") else ("" if is_item else lstr)), (ind + 2 if is_item else ind)
        in_job_steps = len(keys) >= 3 and keys[0] == "jobs" and keys[2] == "steps"
        if not in_job_steps: cur_step = None
        elif len(keys) == 3 and is_item: cur_step = next_step; next_step += 1; step_job[cur_step] = keys[1]; job_step_ids.setdefault(keys[1], []).append(cur_step)
        ctx_tgt: tuple[str, object] | None = None
        if in_job_steps and cur_step is not None: ctx_tgt = ("step", cur_step)
        elif len(keys) >= 3 and keys[0] == "jobs" and keys[2] in _JOB_CTX_KEYS: ctx_tgt = ("job", keys[1])
        elif keys and keys[0] in _TOP_CTX_KEYS: ctx_tgt = ("top", "top")
        if not body.strip():
            if is_item and ctx_tgt is not None: add_ctx(ctx_tgt, "-")
            continue
        ignored = any(k in _SKIP_SECS and not (i > 0 and stack[i - 1][1] == "jobs") for i, (_ind, k) in enumerate(stack))
        if body.strip().startswith(("{", "[")):
            if ctx_tgt is not None: add_ctx(ctx_tgt, body.strip())
            if in_job_steps and cur_step is not None: job_unsafe.add(step_job[cur_step])
            start_flow(ln, body.strip(), cur_scope(), keys[-1] if keys else "", not ignored, ctx_tgt); continue
        if (kv := _split_kv(body)) is None:
            if ctx_tgt is not None: add_ctx(ctx_tgt, body.strip())
            continue
        key, val, parent = kv[0], kv[1], (keys[-1] if keys else "")
        if parent == "jobs" and not ignored:
            job_counts[key] += 1
            if val != "": job_unsafe.add(key); flow_jobs.add(key)
        elif not keys and key == "jobs" and val.startswith(("{", "[")):
            jobs_flow = True
        if ctx_tgt is None:
            if len(keys) == 2 and keys[0] == "jobs" and key in _JOB_CTX_KEYS: ctx_tgt = ("job", keys[1])
            elif not keys and key in _TOP_CTX_KEYS: ctx_tgt = ("top", "top")
        skip_rename = (len(keys) == 2 and keys[0] == "jobs" and key == "continue-on-error" and bool(_TRUE_RE.match(val.strip()))) or (len(keys) == 3 and keys[0] == "jobs" and keys[2] == "strategy" and key == "fail-fast" and bool(_TRUE_RE.match(val.strip()) or _FALSE_RE.match(val.strip())))
        skip_step_or = len(keys) == 3 and in_job_steps and key == "name" and bool(val) and not _BLOCK_HDR_RE.match(val) and not val.startswith(("{", "[")) and not (val[0] in ("'", '"') and not _scan_q(val, 0, val[0])[1])
        if ctx_tgt is not None: add_ctx(ctx_tgt, body.strip(), add_rename=not skip_rename, add_step_or=not skip_step_or)
        if bm := _BLOCK_HDR_RE.match(val):
            is_run = key == "run" and not ignored and (parent == "steps" or is_item)
            is_job_if = not is_run and key == "if" and ctx_tgt is not None and ctx_tgt[0] == "job" and len(keys) == 2 and keys[0] == "jobs"
            if ctx_tgt is not None and not is_run and not is_job_if and key in ("if", "continue-on-error"):
                (mark_step_bad(ctx_tgt[1]) if ctx_tgt[0] == "step" else ((job_bad.add(ctx_tgt[1]), job_unsafe.add(ctx_tgt[1])) if ctx_tgt[0] == "job" else None))
            blk = (item_ind, is_run, bm.group(1) == ">", cur_scope(), [], cur_step if in_job_steps else None, ctx_tgt, is_job_if)
        elif val == "": stack.append((item_ind, key))
        elif key == "run" and val and val[0] in ("'", '"') and not _scan_q(val, 0, val[0])[1]:
            if not ignored and (parent == "steps" or is_item): q_buf = (val[0], ln, cur_scope(), val[1:], cur_step if in_job_steps else None)
        elif key in ("if", "continue-on-error") and val and val[0] in ("'", '"') and not _scan_q(val, 0, val[0])[1]:
            if ctx_tgt is not None: (mark_step_bad(ctx_tgt[1]) if ctx_tgt[0] == "step" else ((job_bad.add(ctx_tgt[1]), job_unsafe.add(ctx_tgt[1])) if ctx_tgt[0] == "job" else None))
        elif val.startswith(("{", "[")): start_flow(ln, val, _sub_scope(key, parent, cur_scope()), key, not ignored and not (key in _SKIP_SECS and parent != "jobs"), ctx_tgt)
        elif not ignored and (is_item or parent == "steps" or (len(stack) >= 2 and stack[-2][1] == "jobs")):
            if len(keys) == 2 and keys[0] == "jobs" and key in ("if", "continue-on-error"):
                if (key == "if" and _FALSE_RE.match(val.strip())) or (key == "continue-on-error" and _TRUE_RE.match(val.strip())): job_bad.add(keys[1])
            check_kv(ln, key, val, cur_scope(), allow_run=(key == "run" and (is_item or parent == "steps")), step_id=(cur_step if in_job_steps else None))
    flush_blk()
    move_sigs: list[tuple | None] = []
    rename_or_sigs: list[tuple | None] = []
    for (sc, k, _d, _ln, _m), sid in zip(hits, hit_steps):
        if k in _OR_KINDS and sid is not None and sc not in ("<root>", "runs") and sc not in job_bad and sid not in step_bad and not top_bad and step_job.get(sid) == sc:
            move_sigs.append((tuple(top_ctx), tuple(job_ctx.get(sc, ())), tuple(step_ctx.get(sid, ()))))
            rename_or_sigs.append((tuple(top_ctx), tuple(job_ctx.get(sc, ())), tuple(step_or_ctx.get(sid, ()))))
        else:
            move_sigs.append(None)
            rename_or_sigs.append(None)
    job_info = {
        "bad_top": top_bad or jobs_flow or bool(flow_jobs),
        "top_ctx": tuple(top_ctx),
        "counts": job_counts,
        "unsafe": job_unsafe,
        "ctx": {j: tuple(v) for j, v in job_rename_ctx.items()},
        "steps": {j: tuple(tuple(step_ctx.get(sid, ())) for sid in sids) for j, sids in job_step_ids.items()},
    }
    return hits, unallowed, reasoned, cmt_only, move_sigs, rename_or_sigs, top_bad, hit_steps, job_info
def _job_rename_match(new_job: str, old_job: str, old_info: dict, new_info: dict) -> bool:
    if old_info["bad_top"] or new_info["bad_top"] or old_info["top_ctx"] != new_info["top_ctx"]:
        return False
    if old_info["counts"][new_job] != 0 or new_info["counts"][old_job] != 0:
        return False
    if old_info["counts"][old_job] != 1 or new_info["counts"][new_job] != 1:
        return False
    if old_job in old_info["unsafe"] or new_job in new_info["unsafe"]:
        return False
    if old_info["ctx"].get(old_job, ()) != new_info["ctx"].get(new_job, ()):
        return False
    old_steps, new_steps = old_info["steps"].get(old_job, ()), new_info["steps"].get(new_job, ())
    if len(old_steps) < 2 or len(new_steps) < 2:
        return False
    new_c = Counter(new_steps)
    score = sum((Counter(old_steps) & new_c).values())
    if score < 3 or score * 2 < max(len(old_steps), len(new_steps)):
        return False
    return all(
        oj == old_job or sum((Counter(old_info["steps"].get(oj, ())) & new_c).values()) < score
        for oj in old_info["counts"]
    )
def scan_ci_force_green(path: str, old_src: str, new_src: str) -> list[Finding]:
    """Flag newly added CI force-green bypasses in workflow or composite action YAML."""
    old_hits, old_un, old_r, old_co, old_ms, old_rms, _, old_sids, old_info = _collect(old_src, path)
    new_hits, new_un, new_r, new_co, new_ms, new_rms, _, new_sids, new_info = _collect(new_src, path)
    old_lines, new_lines, old_entries, rem_new, out = old_src.splitlines(), new_src.splitlines(), [], [], []
    for (s, k, d, ln, _m), ms, rms, sid in zip(old_hits, old_ms, old_rms, old_sids):
        if ln not in old_r and (ln - 1) not in old_co: old_entries.append([s, k, d, old_lines[ln - 1].strip() if 0 < ln <= len(old_lines) else "", ms, False, sid, rms])
    for (s, k, d, ln, msg), ms, rms, sid in zip(new_hits, new_ms, new_rms, new_sids):
        if ln in new_r or (ln - 1) in new_co: continue
        txt = new_lines[ln - 1].strip() if 0 < ln <= len(new_lines) else ""
        if (oe := next((e for e in old_entries if not e[5] and e[0] == s and e[1] == k and e[2] == d and e[3] == txt), None)) is not None: oe[5] = True
        else: rem_new.append((s, k, d, txt, ms, rms, ln, msg, sid))
    still_new = []
    for s, k, d, txt, ms, rms, ln, msg, sid in rem_new:
        if ms is not None and (oe := next((e for e in old_entries if not e[5] and e[4] is not None and e[0] != s and e[1] == k and e[2] == d and e[3] == txt and e[4] == ms), None)) is not None: oe[5] = True
        elif sid is None and k == "continue-on-error" and s not in ("<root>", "runs") and (oe := next((e for e in old_entries if not e[5] and e[6] is None and e[0] != s and e[1] == k and e[2] == d and e[3] == txt and _job_rename_match(s, e[0], old_info, new_info)), None)) is not None: oe[5] = True
        elif sid is not None and k in _OR_KINDS and rms is not None and s not in ("<root>", "runs") and (oe := next((e for e in old_entries if not e[5] and e[7] is not None and e[0] != s and e[1] == k and e[2] == d and e[3] == txt and e[7] == rms and _job_rename_match(s, e[0], old_info, new_info)), None)) is not None: oe[5] = True
        else: still_new.append((s, k, d, ln, msg))
    for s, k, d, ln, msg in still_new:
        if (oe := next((e for e in old_entries if not e[5] and e[0] == s and e[1] == k and e[2] == d), None)) is not None: oe[5] = True
        else: out.append(Finding(RuleId.CI_FORCE_GREEN, Severity.ERROR, path, ln, msg, s))
    old_allow = Counter(old_lines[f.line - 1].strip() for f in old_un if 0 < f.line <= len(old_lines))
    for f in new_un: (old_allow.__setitem__(txt, old_allow[txt] - 1) if old_allow[txt := (new_lines[f.line - 1].strip() if 0 < f.line <= len(new_lines) else "")] > 0 else out.append(f))
    return sorted(out, key=lambda f: (f.line, f.rule_id.value, f.symbol))
