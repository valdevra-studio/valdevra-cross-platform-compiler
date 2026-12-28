import test from 'node:test';
import assert from 'node:assert/strict';
import { compileSource } from './pipeline';
import {
  compileVuirToWasm,
  createWasiMemoryHost,
  encodeSignedLeb128,
  encodeUnsignedLeb128,
  executeWasmInternal,
  inspectWasmBinary,
  parseWatSubset,
  validateWasmInternal,
} from './wasm';

test('LEB128 encoders produce valid variable-length encodings', () => {
  assert.deepEqual(encodeUnsignedLeb128(0), [0x00]);
  assert.deepEqual(encodeUnsignedLeb128(624485), [0xe5, 0x8e, 0x26]);
  assert.deepEqual(encodeSignedLeb128(42), [0x2a]);
  assert.deepEqual(encodeSignedLeb128(-1), [0x7f]);
  assert.deepEqual(encodeSignedLeb128(-123456), [0xc0, 0xbb, 0x78]);
});

test('compileVuirToWasm emits valid executable WebAssembly v1 binary for i32 subset', () => {
  const source = [
    'export function add(a: number, b: number): number {',
    '  return a + b;',
    '}',
    'export const formula = (x: number, y: number): number => (x - y) * 3;',
    'export const answer = 42;',
    'export function unsupported(name: string) { return name; }',
  ].join('\n');

  const compiled = compileSource({
    source,
    fileName: 'src/math.ts',
    languageId: 'typescript',
    targetId: 'wasm32-wasi',
    optimize: true,
  });
  const res = compileVuirToWasm(compiled.vuir, source);

  assert.equal(res.ok, true);
  assert.equal(res.valid, true);
  assert.ok(res.byteLength > 8);
  assert.deepEqual(
    res.loweredFunctions.map((f) => f.name),
    ['add', 'formula', 'answer']
  );
  assert.ok(res.skippedDeclarations.includes('unsupported'));
  assert.ok(res.diagnostics.some((d) => d.code === 'WASM-001' && d.severity === 'warning'));

  // Internal Valdevra validator (no host WebAssembly.validate delegation)
  const internalVal = validateWasmInternal(res.bytes);
  assert.equal(internalVal.valid, true);
  assert.equal(internalVal.engine, 'valdevra-internal-wasm-validator');
  assert.equal(internalVal.functionCount, 3);

  // Structural parser checks
  const info = inspectWasmBinary(res.bytes);
  assert.equal(info.validHeader, true);
  assert.equal(info.version, 1);
  assert.equal(info.runtimeValidated, true);
  assert.deepEqual(
    info.sections.map((s) => s.name),
    ['type', 'function', 'export', 'code']
  );
  assert.deepEqual(
    info.exports.map((e) => e.name),
    ['add', 'formula', 'answer']
  );

  // Internal pure-TS interpreter checks (no host WebAssembly.instantiate delegation)
  assert.equal(executeWasmInternal(res.bytes, 'add', [17, 25]).value, 42);
  assert.equal(executeWasmInternal(res.bytes, 'formula', [10, 4]).value, 18);
  assert.equal(executeWasmInternal(res.bytes, 'answer', []).value, 42);
  assert.equal(executeWasmInternal(res.bytes, 'missing', []).ok, false);
});

test('executeWasmInternal handles div/rem traps, step budgets, and parseWatSubset modules', () => {
  const source = [
    'export function div(a: number, b: number): number { return a / b; }',
    'export function rem(a: number, b: number): number { return a % b; }',
  ].join('\n');
  const compiled = compileSource({ source, fileName: 'src/div.ts', languageId: 'typescript', targetId: 'wasm32-wasi', optimize: true });
  const wasm = compileVuirToWasm(compiled.vuir, source);
  assert.equal(wasm.ok, true);

  assert.equal(executeWasmInternal(wasm.bytes, 'div', [20, 3]).value, 6);
  assert.equal(executeWasmInternal(wasm.bytes, 'rem', [20, 3]).value, 2);

  const divZero = executeWasmInternal(wasm.bytes, 'div', [10, 0]);
  assert.equal(divZero.ok, false);
  assert.match(divZero.error ?? '', /divide by zero/);

  const budget = executeWasmInternal(wasm.bytes, 'div', [10, 2], { maxSteps: 1 });
  assert.equal(budget.ok, false);
  assert.match(budget.error ?? '', /step budget/);

  const wat = `(module
    (func (export "sum") (param $a i32) (param $b i32) (result i32)
      local.get $a local.get $b i32.add)
  )`;
  const parsed = parseWatSubset(wat);
  assert.equal(parsed.ok, true);
  assert.equal(executeWasmInternal(parsed.bytes, 'sum', [12, 30]).value, 42);
});

test('internal WASM engine executes linear memory, globals, structured loop/if-else, and in-memory WASI host', () => {
  const wat = `(module
    (memory 1 2)
    (global $counter (mut i32) (i32.const 10))
    (func (export "sumToN") (param $n i32) (result i32)
      (local $i i32)
      (local $acc i32)
      i32.const 1 local.set $i
      i32.const 0 local.set $acc
      block
        loop
          local.get $i
          local.get $n
          i32.gt_s
          br_if 1
          local.get $acc
          local.get $i
          i32.add
          local.set $acc
          local.get $i
          i32.const 1
          i32.add
          local.set $i
          br 0
        end
      end
      i32.const 0
      local.get $acc
      i32.store
      global.get $counter
      i32.const 0
      i32.load
      i32.add
      global.set $counter
      global.get $counter)
    (func (export "abs") (param $x i32) (result i32)
      local.get $x
      i32.const 0
      i32.lt_s
      if (result i32)
        i32.const 0 local.get $x i32.sub
      else
        local.get $x
      end)
    (func (export "oob") (result i32)
      i32.const 90000
      i32.load)
  )`;
  const parsed = parseWatSubset(wat);
  assert.equal(parsed.ok, true, parsed.error);

  const val = validateWasmInternal(parsed.bytes);
  assert.equal(val.valid, true, val.errors.join(' '));
  assert.equal(val.memoryCount, 1);
  assert.equal(val.globalCount, 1);

  // sum(1..5) = 15, + global counter initial 10 = 25
  const sumRes = executeWasmInternal(parsed.bytes, 'sumToN', [5]);
  assert.equal(sumRes.ok, true, sumRes.error);
  assert.equal(sumRes.value, 25);
  assert.equal(sumRes.memoryBytes, 65536);

  assert.equal(executeWasmInternal(parsed.bytes, 'abs', [-19]).value, 19);
  assert.equal(executeWasmInternal(parsed.bytes, 'abs', [19]).value, 19);

  const oob = executeWasmInternal(parsed.bytes, 'oob', []);
  assert.equal(oob.ok, false);
  assert.match(oob.error ?? '', /out-of-bounds/);

  // Isolated in-memory WASI Preview 1 host check
  const wasi = createWasiMemoryHost();
  const mem = new Uint8Array(128);
  const msg = new TextEncoder().encode('valdevra-wasi');
  mem.set(msg, 32);
  const view = new DataView(mem.buffer);
  view.setUint32(0, 32, true);
  view.setUint32(4, msg.length, true);
  const wr = wasi.fd_write(1, mem, 0, 1);
  assert.equal(wr.errno, 0);
  assert.equal(wr.nwritten, msg.length);
  assert.equal(wasi.readStdout(), 'valdevra-wasi');
  wasi.proc_exit(0);
  assert.equal(wasi.getExitCode(), 0);
});

test('internal WASM interpreter executes real WASI Preview 1 fd_write/proc_exit imports with data segment', () => {
  const wat = `(module
    (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $proc_exit (param i32)))
    (memory 1)
    (data (i32.const 16) "Hello from Valdevra WASI!\\n")
    (func (export "_start")
      ;; iovec[0] at offset 0: ptr = 16, len = 26
      i32.const 0
      i32.const 16
      i32.store
      i32.const 4
      i32.const 26
      i32.store
      ;; fd_write(1, 0, 1, 8)
      i32.const 1
      i32.const 0
      i32.const 1
      i32.const 8
      call $fd_write
      drop
      i32.const 0
      call $proc_exit)
  )`;
  const parsed = parseWatSubset(wat);
  assert.equal(parsed.ok, true, parsed.error);

  const val = validateWasmInternal(parsed.bytes);
  assert.equal(val.valid, true, val.errors.join(' '));

  const wasi = createWasiMemoryHost();
  const res = executeWasmInternal(parsed.bytes, '_start', [], { wasiHost: wasi });
  assert.equal(res.ok, true, res.error);
  assert.equal(res.stdout, 'Hello from Valdevra WASI!\n');
  assert.equal(res.exitCode, 0);

  // Calling without wasiHost fails cleanly instead of silently ignoring imports
  const unbound = executeWasmInternal(parsed.bytes, '_start', []);
  assert.equal(unbound.ok, false);
  assert.match(unbound.error ?? '', /Unbound host import/);
});

test('compileVuirToWasm fails explicitly with WASM-002 when no i32 declarations exist', () => {
  const source = 'export function greet(name: string): string { return "hi " + name; }\n';
  const compiled = compileSource({
    source,
    fileName: 'src/greet.ts',
    languageId: 'typescript',
    targetId: 'wasm32-wasi',
    optimize: true,
  });
  const res = compileVuirToWasm(compiled.vuir, source);
  assert.equal(res.ok, false);
  assert.equal(res.byteLength, 0);
  assert.ok(res.diagnostics.some((d) => d.code === 'WASM-002' && d.severity === 'error'));
});

test('inspectWasmBinary rejects truncated and malformed buffers safely without throwing', () => {
  assert.equal(inspectWasmBinary(new Uint8Array([0x00, 0x61])).validHeader, false);
  assert.equal(inspectWasmBinary(new Uint8Array([0xde, 0xad, 0xbe, 0xef, 1, 0, 0, 0])).validHeader, false);
  const truncated = inspectWasmBinary(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x10, 0x00]));
  assert.equal(truncated.validHeader, true);
  assert.match(truncated.error ?? '', /Truncated section/);
  assert.equal(validateWasmInternal(new Uint8Array([0x00, 0x61])).valid, false);
});

test('validateWasmInternal enforces operand-stack types, arities, and polymorphic unreachable code', () => {
  // 1. Operand stack underflow in i32.add
  const underflow = parseWatSubset(`(module
    (func (export "bad") (result i32)
      i32.const 1 i32.add)
  )`);
  assert.equal(underflow.ok, false);
  assert.match(underflow.error ?? '', /stack underflow/);

  // 2. Leftover extra operand on stack at function END
  const extra = parseWatSubset(`(module
    (func (export "bad") (result i32)
      i32.const 1 i32.const 2)
  )`);
  assert.equal(extra.ok, false);
  assert.match(extra.error ?? '', /stack height mismatch/);

  // 3. Value-producing IF missing ELSE branch
  const missingElse = parseWatSubset(`(module
    (func (export "bad") (param i32) (result i32)
      local.get 0 if (result i32) i32.const 1 end)
  )`);
  assert.equal(missingElse.ok, false);
  assert.match(missingElse.error ?? '', /requires an ELSE/);

  // 4. Polymorphic unreachable code after early return is valid
  const poly = parseWatSubset(`(module
    (func (export "early") (result i32)
      i32.const 42
      return
      i32.add)
  )`);
  assert.equal(poly.ok, true, poly.error);
  assert.equal(executeWasmInternal(poly.bytes, 'early', []).value, 42);
});

test('internal WASM engine validates and executes funcref tables, elem segments, and call_indirect', () => {
  const wat = `(module
    (table 4 funcref)
    (elem (i32.const 0) $add $mul $unary)
    (func $add (export "add") (param i32) (param i32) (result i32)
      local.get 0 local.get 1 i32.add)
    (func $mul (export "mul") (param i32) (param i32) (result i32)
      local.get 0 local.get 1 i32.mul)
    (func $unary (export "unary") (param i32) (result i32)
      local.get 0 i32.const 10 i32.add)
    (func (export "dispatch") (param $idx i32) (param $a i32) (param $b i32) (result i32)
      local.get $a
      local.get $b
      local.get $idx
      call_indirect (param i32) (param i32) (result i32))
  )`;
  const parsed = parseWatSubset(wat);
  assert.equal(parsed.ok, true, parsed.error);

  const val = validateWasmInternal(parsed.bytes);
  assert.equal(val.valid, true, val.errors.join(' '));
  assert.equal(val.tableCount, 1);
  assert.equal(val.elementCount, 1);

  assert.equal(executeWasmInternal(parsed.bytes, 'dispatch', [0, 19, 23]).value, 42);
  assert.equal(executeWasmInternal(parsed.bytes, 'dispatch', [1, 6, 7]).value, 42);

  // Signature mismatch trap (slot 2 is (i32)->i32, expected (i32,i32)->i32)
  const mismatch = executeWasmInternal(parsed.bytes, 'dispatch', [2, 1, 2]);
  assert.equal(mismatch.ok, false);
  assert.match(mismatch.error ?? '', /type mismatch/);

  // Uninitialized null slot trap (slot 3)
  const nullSlot = executeWasmInternal(parsed.bytes, 'dispatch', [3, 1, 2]);
  assert.equal(nullSlot.ok, false);
  assert.match(nullSlot.error ?? '', /uninitialized element/);

  // Out-of-bounds table index trap (slot 9)
  const oob = executeWasmInternal(parsed.bytes, 'dispatch', [9, 1, 2]);
  assert.equal(oob.ok, false);
  assert.match(oob.error ?? '', /undefined element/);
});

test('inspectWasmBinary validates strictly through Valdevra engine without host WebAssembly delegation', () => {
  const wat = `(module (func (export "id") (param i32) (result i32) local.get 0))`;
  const parsed = parseWatSubset(wat);
  assert.equal(parsed.ok, true);

  const origWasm = globalThis.WebAssembly;
  Object.defineProperty(globalThis, 'WebAssembly', { value: undefined, configurable: true, writable: true });
  try {
    const info = inspectWasmBinary(parsed.bytes);
    assert.equal(info.validHeader, true);
    assert.equal(info.runtimeValidated, true);
  } finally {
    Object.defineProperty(globalThis, 'WebAssembly', { value: origWasm, configurable: true, writable: true });
  }
});

