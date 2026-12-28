import test from 'node:test';
import assert from 'node:assert/strict';
import {
  TOOLCHAIN_ADAPTERS,
  evaluateAdapterPlan,
  getAdapterById,
  parseCompilerDiagnostics,
} from './adapters';
import { TOOLCHAIN_SPECS } from './registry';
import { runCliCommand } from './pipeline';

test('TOOLCHAIN_ADAPTERS covers all 24 registry toolchain specs with capability declarations', () => {
  assert.equal(TOOLCHAIN_ADAPTERS.length, TOOLCHAIN_SPECS.length);
  for (const spec of TOOLCHAIN_SPECS) {
    const adapter = getAdapterById(spec.binary);
    assert.ok(adapter, `Missing adapter for toolchain "${spec.binary}"`);
    assert.ok(adapter.capabilities.includes('detect'));
    assert.ok(adapter.capabilities.includes('probe-version'));
    assert.ok(adapter.installHint.length > 0);
  }
});

test('parseCompilerDiagnostics normalizes gcc, tsc, rustc, go, python3, and perl diagnostics', () => {
  const gcc = parseCompilerDiagnostics('gcc', 'src/main.c:12:5: error: expected ";" before "}"\nsrc/main.c:4:1: warning: unused variable');
  assert.equal(gcc.length, 2);
  assert.equal(gcc[0]?.severity, 'error');
  assert.equal(gcc[0]?.location?.line, 12);
  assert.equal(gcc[0]?.location?.column, 5);
  assert.equal(gcc[1]?.severity, 'warning');

  const tsc = parseCompilerDiagnostics('tsc', "src/app.ts(9,14): error TS2322: Type 'string' is not assignable to type 'number'.");
  assert.equal(tsc.length, 1);
  assert.equal(tsc[0]?.code, 'TS2322');
  assert.equal(tsc[0]?.location?.line, 9);

  const rustc = parseCompilerDiagnostics('rustc', 'error[E0308]: mismatched types\n --> src/lib.rs:5:12\n');
  assert.equal(rustc.length, 1);
  assert.equal(rustc[0]?.code, 'E0308');
  assert.equal(rustc[0]?.location?.file, 'src/lib.rs');
  assert.equal(rustc[0]?.location?.line, 5);

  const go = parseCompilerDiagnostics('go', './main.go:7:2: undefined: fmt.Printl');
  assert.equal(go.length, 1);
  assert.equal(go[0]?.location?.line, 7);

  const py = parseCompilerDiagnostics('python3', '  File "script.py", line 3\n    def bad(\nSyntaxError: "(" was never closed');
  assert.equal(py.length, 1);
  assert.equal(py[0]?.location?.line, 3);
  assert.match(py[0]?.message ?? '', /SyntaxError/);

  const perl = parseCompilerDiagnostics('perl', 'Missing right curly or square bracket at app.pl line 8, at end of line');
  assert.equal(perl.length, 1);
  assert.equal(perl[0]?.location?.line, 8);
});

test('evaluateAdapterPlan reports ready, missing-toolchain, managed, and unsupported-target honestly', () => {
  const hostTools = [
    { id: 'gcc', name: 'GCC', binary: 'gcc', available: true, version: '12.2.0', path: '/usr/bin/gcc', languages: ['c'], classification: 'external-toolchain' as const, note: '' },
    { id: 'rustc', name: 'Rust', binary: 'rustc', available: false, version: null, path: null, languages: ['rust'], classification: 'external-toolchain' as const, note: '' },
  ];

  const cReady = evaluateAdapterPlan({
    languageId: 'c',
    targetId: 'linux-x64',
    inputFile: 'src/main.c',
    outputFile: 'dist/main',
    toolchains: hostTools,
  });
  assert.equal(cReady.status, 'ready');
  assert.equal(cReady.binary, 'gcc');
  assert.equal(cReady.signingStatus, 'unsigned');
  assert.ok(cReady.argv.includes('-std=c17'));
  assert.ok(cReady.argv.includes('-O2'));

  const rustMissing = evaluateAdapterPlan({
    languageId: 'rust',
    targetId: 'wasm32-wasi',
    inputFile: 'src/lib.rs',
    outputFile: 'dist/lib.wasm',
    toolchains: hostTools,
  });
  assert.equal(rustMissing.status, 'missing-toolchain');
  assert.equal(rustMissing.targetTriple, 'wasm32-wasip1');
  assert.ok(rustMissing.installHint?.includes('rustup'));

  const tsManaged = evaluateAdapterPlan({
    languageId: 'typescript',
    targetId: 'web',
    inputFile: 'src/app.ts',
    outputFile: 'dist/app.js',
    toolchains: [],
  });
  assert.equal(tsManaged.status, 'ready');
  assert.equal(tsManaged.adapterId, 'valdevra-core-managed');

  const phpIos = evaluateAdapterPlan({
    languageId: 'php',
    targetId: 'ios-arm64',
    inputFile: 'index.php',
    outputFile: 'dist/app',
    toolchains: hostTools,
  });
  assert.equal(phpIos.status, 'unsupported-target');
  assert.equal(phpIos.signingStatus, 'required-for-distribution');
});

test('cpc wasm and cpc adapters CLI commands return structured machine-readable output', () => {
  const wasmCmd = runCliCommand('cpc wasm', {
    activeFileName: 'src/math.ts',
    activeSource: 'export function add(a: number, b: number): number { return a + b; }\nexport const answer = 42;\n',
  });
  assert.equal(wasmCmd.exitCode, 0);
  const wj = wasmCmd.json as { valid?: boolean; loweredFunctions?: Array<{ name: string }> };
  assert.equal(wj.valid, true);
  assert.deepEqual(
    wj.loweredFunctions?.map((f) => f.name),
    ['add', 'answer']
  );

  const adaptersCmd = runCliCommand('cpc adapters --language rust --target wasm32-wasi', {
    toolchains: [],
  });
  assert.equal(adaptersCmd.exitCode, 0);
  assert.equal((adaptersCmd.json as { status?: string })?.status, 'missing-toolchain');

  const blockedCmd = runCliCommand('cpc adapters --language php --target ios-arm64', {
    toolchains: [],
  });
  assert.equal(blockedCmd.exitCode, 1);
  assert.equal((blockedCmd.json as { status?: string })?.status, 'unsupported-target');
});
