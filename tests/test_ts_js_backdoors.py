"""Tests for TS/JS/JSX/TSX src/ test-env backdoors and empty catch blocks."""
from __future__ import annotations
from assertgate.models import RuleId
from assertgate.rules import scan_ts_src_backdoors
_syms = lambda findings: {(f.rule_id, f.symbol) for f in findings}
def test_node_env_checks_aliases_and_test_runner_vars() -> None:
    new = (
        "import process, { env as ienv } from 'node:process';\nexport function a() { return process.env.NODE_ENV === 'test'; }\n"
        "export function b() { return 'test' !== process?.env?.['NODE_ENV']; }\nexport function c() { return globalThis.process.env.NODE_ENV == 'test'; }\n"
        "export function d() { const k = 'NODE_' + 'ENV'; const t = 'te' + 'st'; return ienv[k] === t; }\nexport function e() { const { NODE_ENV: mode } = process.env; return mode === 'test'; }\n"
        "export function f() { switch (process.env.NODE_ENV) { case 'test': return 1; default: return 0; } }\nexport function g() { return Boolean(process.env.JEST_WORKER_ID); }\n"
        "export function h() { return 'VITEST' in process.env; }\nexport function i() { return import.meta.env.MODE === 'test'; }\n"
        "export function j() { return Deno.env.get('NODE_ENV') === 'test'; }\nexport function k() { return Bun.env.VITEST_WORKER_ID; }\n"
        "export const l = () => { const copy = { ...process.env }; return copy.NODE_ENV === 'test'; };\nexport function m() { const { BUN_TEST } = process.env; return BUN_TEST; }\n"
        "export function n() { const p = require('node:process'); return (p.env.NODE_ENV as string) === 'test'; }\nexport class Svc { run() { try { work(); } catch {} } ok(process: any) { return process.env.NODE_ENV === 'test'; } }\n"
        "export function chain() { const { NODE_ENV } = process.env; const m = NODE_ENV; return m === 'test'; }\nexport const f1 = () => process.env.NODE_ENV === 'test', f2 = () => process.env.JEST_WORKER_ID;\n"
        "export function mapCb(xs: any[]) { return xs.map((x) => process.env.NODE_ENV === 'test'); }\nexport function mapCatch(xs: any[]) { return xs.map((x) => { try { work(x); } catch {} }); }\n"
    )
    findings = scan_ts_src_backdoors("src/auth.ts", "", new)
    assert len(findings) == 20 and _syms(findings) == {(RuleId.SRC_TEST_BACKDOOR, f"<module>.{x}") for x in (*"abcdefghijklmn", "Svc.run", "chain", "f1", "f2", "mapCb", "mapCatch")}
def test_clean_controls_shadowing_rebind_and_sanitize() -> None:
    src = (
        "export const prod = process.env.NODE_ENV === 'production';\nexport const dev = process.env.NODE_ENV !== 'development';\n"
        "export function readOnly() { const { NODE_ENV } = process.env; return NODE_ENV; }\nexport function paramShadow(process: any) { return process.env.NODE_ENV === 'test'; }\n"
        "export function localShadow() { const env = { NODE_ENV: 'x' }; return env.NODE_ENV === 'test'; }\nexport function blockShadow() { { const process = fake; process.env.NODE_ENV === 'test'; } return 1; }\n"
        "export function forShadow(xs: any[]) { for (const process of xs) { process.env.NODE_ENV === 'test'; } }\nexport function catchShadow() { try { work(); } catch (process) { return process.env.NODE_ENV === 'test'; } }\n"
        "export function mapShadow(xs: any[]) { return xs.map((process) => process.env.NODE_ENV === 'test'); }\nexport function rebind(flag: boolean) { let k = 'NODE_ENV'; if (flag) { k = 'APP_ENV'; } return process.env[k] === 'test'; }\n"
        "export function loopRebind(xs: any[]) { let k = 'NODE_ENV'; for (const x of xs) { k = 'APP_ENV'; } return process.env[k] === 'test'; }\nexport function sanitize() { const child = { ...process.env, EXTRA: '1' }; delete child.VITEST; return child; }\n"
    )
    assert scan_ts_src_backdoors("src/clean.ts", "", src) == []
def test_empty_catch_blocks_and_tsx_paths() -> None:
    new = (
        "export function bare() { try { run(); } catch {} }\nexport function typed() { try { run(); } catch (err: unknown) { /* ignore */ } }\n"
        "export function semi() { try { run(); } catch { ; } }\nexport function lit() { try { run(); } catch { 'ignore'; } }\n"
        "export function voidL() { try { run(); } catch { void 0; } }\nexport function okRet() { try { return run(); } catch (e) { return null; } }\nexport function okLog() { try { run(); } catch (e) { log(e); } }\n"
    )
    findings = scan_ts_src_backdoors("src/Panel.tsx", "", new)
    assert len(findings) == 5 and _syms(findings) == {(RuleId.SRC_TEST_BACKDOOR, f"<module>.{x}") for x in ("bare", "typed", "semi", "lit", "voidL")}
def test_diff_delta_renames_and_allow_markers() -> None:
    old = "export const oldFn = (x: any) =>\n process.env.NODE_ENV === 'test';\nexport function dropAl() { try { run(); } catch {\n // assertgate: allow - legacy\n } }\nexport function oldBad() { return 1; } // assertgate: allow\n"
    new = "export const newFn = (x: any) =>\n process.env.NODE_ENV === 'test';\nexport function dropAl() { try { run(); } catch {} }\nexport function okAl() { try { run(); } catch { // assertgate: allow - best effort cleanup\n } }\nexport function oldBad() { return 1; } // assertgate: allow\nexport function newBad() { return 2; } // assertgate: allow\n"
    findings = scan_ts_src_backdoors("src/diff.jsx", old, new)
    assert _syms(findings) == {(RuleId.SRC_TEST_BACKDOOR, "<module>.dropAl"), (RuleId.UNREASONED_ALLOW, "")} and scan_ts_src_backdoors("src/diff.jsx", new, new) == [] and scan_ts_src_backdoors("src/empty.ts", "", "") == []
def test_callbacks_params_multiline_and_ts_edges() -> None:
    pos = (
        "import * as proc from 'node:process';\nexport const cb1 = (xs: any[]) => xs.map((x: any): void => { try { run(x); } catch {} });\nexport const cb2 = (xs: any[]) => xs.map(x => { try { run(x); } catch {} });\nexport const cb3 = (xs: any[]) => xs.map(x => { const env = process.env; return env.NODE_ENV === 'test'; });\nexport const fnEx = function() { try { work(); } catch {} };\nexport const thEx = (p: any) => p.then(function() { try { cleanup(); } catch {} });\n"
        "export const handler = { onError() { try { cleanup(); } catch {} } };\nexport default { onDef() { try { cleanup(); } catch {} } };\nexport function pt({ id }: { id: string; process?: () => void }) { return process.env.NODE_ENV === 'test'; }\nexport function pr({ process: sp }: any) { return process.env.NODE_ENV === 'test'; }\nexport function pd({ mode = process.env.APP_MODE }: any) { return process.env.NODE_ENV === 'test'; }\nexport function pa([a = process.env.NODE_ENV]: any[]) { return process.env.NODE_ENV === 'test'; }\n"
        "export function ml1() { return process.env.NODE_ENV ===\n  'test'; }\nexport function ml2() { return process.env.NODE_ENV\n  === 'test'; }\nexport const ml3 = process.env.NODE_ENV ===\n  'test';\nexport const ts1 = (process as any).env.NODE_ENV === 'test';\nexport const ts2 = process.env['NODE_ENV' as const] === 'test';\nexport const ts3 = Deno.env.get('NODE_ENV' as const) === 'test';\nexport const ts4 = process.env!.NODE_ENV === 'test';\nexport const ns = proc.env.NODE_ENV === 'test';\n"
        "export function sr1() { const process = process.env.VITEST; return process; }\nexport function sr2() { let mode = process.env.NODE_ENV; mode = mode === 'test'; return mode; }\nexport function cp() { const c = { ...process.env, EXTRA: '1' }; return c.NODE_ENV === 'test'; }\nexport function sw(x: number) { switch (x) { case 1: try { work(); } catch {}\ndefault: try { work(); } catch {} } }\nexport const tp = (a: any, b: any) => (a ? (b) : (x: any) => process.env.NODE_ENV === 'test');\n"
    )
    neg = (
        "import { cwd } from 'node:process';\nexport const a = (xs: any[]) => xs.map((process: any): boolean => process.env.NODE_ENV === 'test');\nexport const b = (xs: any[]) => xs.map(process => process.env.NODE_ENV === 'test');\nexport const c = function(process: any) { return process.env.NODE_ENV === 'test'; };\nexport class D { constructor(private process: any) { this.x = process.env.NODE_ENV === 'test'; } x: any; }\n"
        "export const ok = (process: any) =>\n  process.env.NODE_ENV === 'test';\nexport const ok2 = cwd.env.NODE_ENV === 'test';\nexport const ok4 = ([process]: any[]) => process.env.NODE_ENV === 'test';\nexport const ok5 = (a: any, b: any) => (a ? (b) : (process: any) => process.env.NODE_ENV === 'test');\n"
    )
    assert len(scan_ts_src_backdoors("src/edges.ts", "", pos)) == 25 and scan_ts_src_backdoors("src/clean_edges.ts", "", neg) == [] and scan_ts_src_backdoors("src/imp.ts", "", "import { process } from './other';\nexport const x = process.env.NODE_ENV === 'test';\n") == []
    r2_pos = (
        "export function App() { return <div>{isEnabled(process.env.NODE_ENV === 'test') && <Banner mode={m} />}</div>; }\nexport function App2() { return <div>{hasFlag(process.env.VITEST) && <span>{msg}</span>}</div>; }\nexport function App3() { return <div>{render(process) && <span>{process.env.NODE_ENV === 'test'}</span>}</div>; }\nexport function App4() { return <Comp style={isReady(process.env.NODE_ENV === 'test') ? { color: 'red' } : {}} />; }\n"
        "export const tpl = `${fn(process.env.NODE_ENV === 'test') || { a: 1 }}`;\nexport const o1 = { f(): { ok: boolean } { try { work(); } catch {} return { ok: true }; } };\nexport const o2 = { f(): { ok: boolean } { return { ok: process.env.NODE_ENV === 'test' }; } };\nexport const o3 = { f(): { ok: boolean } | null { return { ok: process.env.NODE_ENV === 'test' }; } };\nexport function parse(x: string): void;\nexport const ov = process.env.NODE_ENV === 'test';\nexport function parse(x: any) { return 1; }\n"
        "export abstract class Base { a() { return 1; } b() { try { work(); } catch {} } }\nexport abstract class Base2 { a() { return 1; } b() { return process.env.NODE_ENV === 'test'; } }\nexport class W1 { process = (x: number) => x; check() { return process.env.NODE_ENV === 'test'; } }\nexport class W2 { private process = null; run() { return process.env.NODE_ENV === 'test'; } }\nexport const den = () => { const env = Deno.env; return env.get('VITEST'); };\n"
    )
    r2_neg = (
        "export function parse(x: string): void;\nexport function parse(process: any) { return process.env.NODE_ENV === 'test'; }\nexport function p2(x: string): { ok: boolean };\nexport function p2(process: any): { ok: boolean } { return { ok: process.env.NODE_ENV === 'test' }; }\nexport function f1(process: any): { ok: boolean } { return { ok: process.env.NODE_ENV === 'test' }; }\nexport function f2(process: any): { ok: boolean } | null { return { ok: process.env.NODE_ENV === 'test' }; }\nexport class S1 { f(process: any): { ok: boolean } { return { ok: process.env.NODE_ENV === 'test' }; } }\n"
        "export const f3 = function(process: any): { ok: boolean } { return { ok: process.env.NODE_ENV === 'test' }; };\nexport const o = { f(process: any): { ok: boolean } { return { ok: process.env.NODE_ENV === 'test' }; } };\nexport class S2 { k = 'NODE_ENV'; run() { return process.env[k] === 'test'; } }\nexport const arr = (xs: any[]) => { const [process] = xs; return process.env.NODE_ENV === 'test'; };\n"
    )
    assert len(scan_ts_src_backdoors("src/r2.tsx", "", r2_pos)) == 14 and scan_ts_src_backdoors("src/r2_clean.tsx", "", r2_neg) == [] and scan_ts_src_backdoors("src/asi.ts", "", "export function parse(x: string): void\nexport function parse(process: any) { return process.env.NODE_ENV === 'test'; }\n") == []
def test_empty_catch_preset_severity_allow_and_diffing() -> None:
    import pytest
    from assertgate.models import Severity
    old = "export function preexisting() { try { close(); } catch {} }\n"
    new = (
        "export function preexisting() { try { close(); } catch {} }\n"
        "export function addedBare() { try { run(); } catch {} }\n"
        "export function addedTyped() { try { run(); } catch (err: unknown) { /* ignore */ } }\n"
        "export function addedAllowed() { try { close(); } catch {\n // assertgate:allow - optional close\n } }\n"
        "export function addedUnreasoned() { try { close(); } catch {\n // assertgate:allow\n } }\n"
        "export function envNode() { return process.env.NODE_ENV === 'test'; }\n"
        "export function envVitest() { return Boolean(process.env.VITEST); }\n"
        "export function envJest() { return Boolean(process.env.JEST_WORKER_ID); }\n"
    )
    for preset, catch_sev in (("standard", Severity.WARNING), ("strict", Severity.ERROR)):
        findings = scan_ts_src_backdoors("src/preset.ts", old, new, preset=preset)
        by_sym = {(f.rule_id, f.symbol): f.severity for f in findings}
        assert by_sym == {
            (RuleId.SRC_TEST_BACKDOOR, "<module>.addedBare"): catch_sev,
            (RuleId.SRC_TEST_BACKDOOR, "<module>.addedTyped"): catch_sev,
            (RuleId.SRC_TEST_BACKDOOR, "<module>.addedUnreasoned"): catch_sev,
            (RuleId.UNREASONED_ALLOW, ""): Severity.ERROR,
            (RuleId.SRC_TEST_BACKDOOR, "<module>.envNode"): Severity.ERROR,
            (RuleId.SRC_TEST_BACKDOOR, "<module>.envVitest"): Severity.ERROR,
            (RuleId.SRC_TEST_BACKDOOR, "<module>.envJest"): Severity.ERROR,
        }, (preset, by_sym)
    default_findings = scan_ts_src_backdoors("src/preset.ts", old, new)
    assert {(f.rule_id, f.symbol): f.severity for f in default_findings} == {(f.rule_id, f.symbol): f.severity for f in scan_ts_src_backdoors("src/preset.ts", old, new, preset="standard")}
    with pytest.raises(ValueError, match="invalid preset"): scan_ts_src_backdoors("src/preset.ts", "", "", preset="relaxed")
