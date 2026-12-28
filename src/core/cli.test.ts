import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createCompiler } from './compiler';

const CPC_BIN = path.resolve('bin/cpc.ts');
const TSX_BIN = path.resolve('node_modules/.bin/tsx');

function runCpc(args: string[], cwd: string) {
  return spawnSync(TSX_BIN, [CPC_BIN, ...args], { cwd, encoding: 'utf8' });
}

test('cpc CLI end-to-end: init, build, verify (pass + tamper), clean, wasm, abi, signing, and path guard', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cpc-cli-suite-'));
  try {
    // 1) init --write and refuse overwrite
    const initOk = runCpc(['init', '--name', 'e2e-app', '--write', '--json'], tmp);
    assert.equal(initOk.status, 0, initOk.stderr);
    assert.ok(fs.existsSync(path.join(tmp, 'cpc.config.json')));
    const initDup = runCpc(['init', '--name', 'e2e-app', '--write'], tmp);
    assert.notEqual(initDup.status, 0);

    // 2) path traversal refusal
    const escape = runCpc(['init', '--write', '--out', '../escape.json'], tmp);
    assert.notEqual(escape.status, 0);

    // 3) build --write -> verify ok -> tamper -> verify fails -> clean --write
    fs.mkdirSync(path.join(tmp, 'src'), { recursive: true });
    fs.mkdirSync(path.join(tmp, 'public'), { recursive: true });
    fs.writeFileSync(path.join(tmp, 'src/app.ts'), 'export function triple(n: number): number { return n * 3; }\nexport const base = 10;\n');
    fs.writeFileSync(path.join(tmp, 'public/index.html'), '<!doctype html><html lang="en"><head><title>T</title></head><body><main><h1>T</h1></main></body></html>');
    fs.writeFileSync(path.join(tmp, 'public/styles.css'), 'body { color: #0f172a; }\n');

    const buildRes = runCpc(['build', '--dir', '.', '--optimize', '--write', '--json'], tmp);
    assert.equal(buildRes.status, 0, buildRes.stderr);
    const verifyOk = runCpc(['verify', '--out', 'dist', '--json'], tmp);
    assert.equal(verifyOk.status, 0, verifyOk.stdout);
    const manifest = JSON.parse(fs.readFileSync(path.join(tmp, 'dist/manifest.json'), 'utf8')) as { hashedJsFile: string };

    // Tamper with emitted bundle JS and confirm verify catches SHA-256 mismatch
    const jsPath = path.join(tmp, 'dist', manifest.hashedJsFile);
    fs.appendFileSync(jsPath, '\n/* tamper */\n');
    const verifyBad = runCpc(['verify', '--out', 'dist', '--json'], tmp);
    assert.equal(verifyBad.status, 1);
    const verifyJson = JSON.parse(verifyBad.stdout) as { ok?: boolean; failed?: number };
    assert.equal(verifyJson.ok, false);
    assert.ok((verifyJson.failed ?? 0) >= 1);

    const cleanRes = runCpc(['clean', '--out', 'dist', '--write', '--json'], tmp);
    assert.equal(cleanRes.status, 0, cleanRes.stderr);
    assert.equal(fs.existsSync(path.join(tmp, 'dist')), false);

    // 4) wasm --file --write produces valid executable WebAssembly matching SHA-256
    const wasmRes = runCpc(['wasm', '--file', 'src/app.ts', '--write', '--out', 'dist/app.wasm', '--json'], tmp);
    assert.equal(wasmRes.status, 0, wasmRes.stderr);
    const wasmJson = JSON.parse(wasmRes.stdout) as { valid?: boolean; sha256?: string };
    assert.equal(wasmJson.valid, true);
    const wasmBuf = fs.readFileSync(path.join(tmp, 'dist/app.wasm'));
    assert.equal(createHash('sha256').update(wasmBuf).digest('hex'), wasmJson.sha256);
    const inst = new WebAssembly.Instance(new WebAssembly.Module(wasmBuf));
    assert.equal((inst.exports.triple as (n: number) => number)(6), 18);

    // 5) abi --file --format c --write compiles cleanly under host gcc
    const abiRes = runCpc(['abi', '--file', 'src/app.ts', '--format', 'c', '--write', '--out', 'dist/app.h', '--json'], tmp);
    assert.equal(abiRes.status, 0, abiRes.stderr);
    fs.writeFileSync(path.join(tmp, 'abi_check.c'), '#include "dist/app.h"\nint ok(void) { return 0; }\n');
    execFileSync('gcc', ['-std=c17', '-Wall', '-Wextra', '-fsyntax-only', path.join(tmp, 'abi_check.c')], { stdio: 'pipe' });

    // 6) signing reports honest requirements
    const sigRes = runCpc(['signing', '--target', 'ios-arm64', '--json'], tmp);
    assert.equal(sigRes.status, 0, sigRes.stderr);
    assert.equal((JSON.parse(sigRes.stdout) as { status?: string }).status, 'requires-signing-tool');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('createCompiler session enforces wildcard permission ban and exposes WASM, ABI, adapter, and signing helpers', () => {
  const compiler = createCompiler({ projectName: 'session-ext' });
  const badWild = compiler.registerPlugin({
    id: 'bad-wild-plugin',
    name: 'Bad Wild',
    version: '1.0.0',
    kind: 'optimizer',
    status: 'active',
    sandboxed: true,
    permissions: ['fs:*'],
    description: 'Should be blocked.',
  });
  assert.equal(badWild.ok, false);
  assert.match(badWild.error ?? '', /forbidden unrestricted permission/);

  assert.equal(compiler.listAdapters().length, 24);
  const wasm = compiler.emitWasm({
    source: 'export function sub(a: number, b: number): number { return a - b; }\n',
    fileName: 'src/sub.ts',
    languageId: 'typescript',
    targetId: 'wasm32-wasi',
    optimize: true,
  });
  assert.equal(wasm.ok, true);

  const stub = compiler.generateAbi({
    moduleName: 'sub_mod',
    functions: wasm.loweredFunctions,
    format: 'dts',
  });
  assert.match(stub.content, /sub\(a: number, b: number\): number;/);

  const sig = compiler.signingPlan({ targetId: 'web' });
  assert.equal(sig.status, 'unsigned-dev-allowed');
  compiler.dispose();
});
