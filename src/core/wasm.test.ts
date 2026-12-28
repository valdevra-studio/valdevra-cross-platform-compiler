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

test('internal WASM engine executes Bulk Memory ops: DataCount, passive data, memory.init, data.drop, memory.copy, memory.fill', () => {
  const wat = `(module
    (memory 1)
    (data "ABCDEF")
    (func (export "test_init") (param $dst i32) (param $src i32) (param $len i32) (result i32)
      local.get $dst
      local.get $src
      local.get $len
      memory.init 0
      local.get $dst
      i32.load8_u)
    (func (export "peek") (param $addr i32) (result i32)
      local.get $addr
      i32.load8_u)
    (func (export "test_drop_then_init") (param $len i32) (result i32)
      data.drop 0
      i32.const 16
      i32.const 0
      local.get $len
      memory.init 0
      i32.const 77)
    (func (export "test_copy_overlap") (result i32)
      i32.const 0
      i32.const 0
      i32.const 6
      memory.init 0
      i32.const 2
      i32.const 0
      i32.const 4
      memory.copy
      i32.const 5
      i32.load8_u)
    (func (export "test_fill") (param $dst i32) (param $val i32) (param $len i32) (result i32)
      local.get $dst
      local.get $val
      local.get $len
      memory.fill
      local.get $dst
      local.get $len
      i32.add
      i32.const 1
      i32.sub
      i32.load8_u)
  )`;

  const parsed = parseWatSubset(wat);
  assert.equal(parsed.ok, true, parsed.error);

  // Verify DataCount (id=12) section is emitted before Code (id=10)
  const inspected = inspectWasmBinary(parsed.bytes);
  assert.equal(inspected.validHeader, true);
  assert.equal(inspected.runtimeValidated, true);
  const sectionNames = inspected.sections.map((s) => s.name);
  assert.ok(sectionNames.includes('data-count'), `Expected data-count in ${sectionNames.join(',')}`);
  assert.ok(sectionNames.indexOf('data-count') < sectionNames.indexOf('code'));

  // Passive data is NOT copied into memory at instantiation
  assert.equal(executeWasmInternal(parsed.bytes, 'peek', [0]).value, 0);

  // memory.init copies partial slice "CDE" (offset 2, len 3) to dst=10 -> 'C' (67)
  assert.equal(executeWasmInternal(parsed.bytes, 'test_init', [10, 2, 3]).value, 67);

  // data.drop allows len=0 memory.init (no-op) and traps on len=1
  assert.equal(executeWasmInternal(parsed.bytes, 'test_drop_then_init', [0]).value, 77);
  const droppedTrap = executeWasmInternal(parsed.bytes, 'test_drop_then_init', [1]);
  assert.equal(droppedTrap.ok, false);
  assert.match(droppedTrap.error ?? '', /out of bounds memory access \(memory\.init\)/);

  // Overlap-safe memory.copy shifts "ABCD" from [0..4] to [2..6] -> byte 5 is 'D' (68)
  assert.equal(executeWasmInternal(parsed.bytes, 'test_copy_overlap', []).value, 68);

  // memory.fill writes 0x5A ('Z') to [32..40]
  assert.equal(executeWasmInternal(parsed.bytes, 'test_fill', [32, 0x5a, 8]).value, 0x5a);

  // Out-of-bounds memory.fill traps cleanly
  const fillTrap = executeWasmInternal(parsed.bytes, 'test_fill', [65532, 1, 8]);
  assert.equal(fillTrap.ok, false);
  assert.match(fillTrap.error ?? '', /out of bounds memory access \(memory\.fill\)/);

  // Validator rejects out-of-range data segment index in memory.init
  const badDataIdx = parseWatSubset(`(module
    (memory 1)
    (data "hi")
    (func (export "bad")
      i32.const 0 i32.const 0 i32.const 1 memory.init 3)
  )`);
  assert.equal(badDataIdx.ok, false);
  assert.match(badDataIdx.error ?? '', /out of bounds/);
});

test('internal WASM engine validates and executes IEEE-754 f64 ops, globals, memory, and conversions', () => {
  const wat = `(module
    (memory 1)
    (global $pi f64 (f64.const 3.141592653589793))
    (func (export "hypot") (param $a f64) (param $b f64) (result f64)
      local.get $a local.get $a f64.mul
      local.get $b local.get $b f64.mul
      f64.add
      f64.sqrt)
    (func (export "circle_area") (param $r i32) (result f64)
      global.get $pi
      local.get $r f64.convert_i32_s
      local.get $r f64.convert_i32_s
      f64.mul
      f64.mul)
    (func (export "roundtrip_mem") (param $x f64) (result f64)
      i32.const 16
      local.get $x
      f64.store
      i32.const 16
      f64.load
      f64.abs)
    (func (export "trunc_i32") (param $x f64) (result i32)
      local.get $x
      i32.trunc_f64_s)
    (func (export "gt") (param $a f64) (param $b f64) (result i32)
      local.get $a local.get $b f64.gt)
  )`;

  const parsed = parseWatSubset(wat);
  assert.equal(parsed.ok, true, parsed.error);
  const val = validateWasmInternal(parsed.bytes);
  assert.equal(val.valid, true, val.errors.join(' '));

  // Classic 3-4-5 right triangle
  assert.equal(executeWasmInternal(parsed.bytes, 'hypot', [3, 4]).value, 5);
  // Circle area for r=2 -> 4 * pi
  assert.equal(executeWasmInternal(parsed.bytes, 'circle_area', [2]).value, Math.PI * 4);
  // Linear memory f64 store/load + abs
  assert.equal(executeWasmInternal(parsed.bytes, 'roundtrip_mem', [-42.75]).value, 42.75);
  // Comparisons & truncation
  assert.equal(executeWasmInternal(parsed.bytes, 'gt', [3.5, 2.5]).value, 1);
  assert.equal(executeWasmInternal(parsed.bytes, 'gt', [1.5, 2.5]).value, 0);
  assert.equal(executeWasmInternal(parsed.bytes, 'trunc_i32', [-12.9]).value, -12);

  // Traps on NaN, Infinity, and out-of-range integer truncation
  const nanTrap = executeWasmInternal(parsed.bytes, 'trunc_i32', [NaN]);
  assert.equal(nanTrap.ok, false);
  assert.match(nanTrap.error ?? '', /NaN/);
  const infTrap = executeWasmInternal(parsed.bytes, 'trunc_i32', [Infinity]);
  assert.equal(infTrap.ok, false);
  assert.match(infTrap.error ?? '', /Infinity/);
  const rangeTrap = executeWasmInternal(parsed.bytes, 'trunc_i32', [1e12]);
  assert.equal(rangeTrap.ok, false);
  assert.match(rangeTrap.error ?? '', /out of range/);

  // Validator rejects mixing i32.add on f64 operands
  const badMix = parseWatSubset(`(module
    (func (export "bad") (param f64) (param f64) (result i32)
      local.get 0 local.get 1 i32.add)
  )`);
  assert.equal(badMix.ok, false);
  assert.match(badMix.error ?? '', /type mismatch.*\(expected i32, got f64\)/);
});

test('internal WASM engine validates and executes IEEE-754 f32 ops, rounding, memory, globals, and f32/f64 conversions', () => {
  const wat = `(module
    (memory 1)
    (global $scale f32 (f32.const 1.5))
    (func (export "scale_add") (param f32) (param f32) (result f32)
      local.get 0 local.get 1 f32.add global.get $scale f32.mul)
    (func (export "roundtrip_f32") (param f32) (result f32)
      i32.const 8 local.get 0 f32.store
      i32.const 8 f32.load f32.abs)
    (func (export "demote_promote") (param f64) (result f64)
      local.get 0 f32.demote_f64 f64.promote_f32)
    (func (export "trunc_f32") (param f32) (result i32)
      local.get 0 i32.trunc_f32_s)
    (func (export "lt_f32") (param f32) (param f32) (result i32)
      local.get 0 local.get 1 f32.lt)
  )`;
  const parsed = parseWatSubset(wat);
  assert.equal(parsed.ok, true, parsed.error);
  const val = validateWasmInternal(parsed.bytes);
  assert.equal(val.valid, true, val.errors.join(' '));

  assert.equal(executeWasmInternal(parsed.bytes, 'scale_add', [2.0, 4.0]).value, 9.0);
  assert.equal(executeWasmInternal(parsed.bytes, 'roundtrip_f32', [-3.25]).value, 3.25);
  // Verifies real IEEE-754 binary32 rounding via f32.demote_f64 -> f64.promote_f32
  assert.equal(executeWasmInternal(parsed.bytes, 'demote_promote', [0.1]).value, Math.fround(0.1));
  assert.notEqual(executeWasmInternal(parsed.bytes, 'demote_promote', [0.1]).value, 0.1);
  assert.equal(executeWasmInternal(parsed.bytes, 'lt_f32', [1.5, 2.5]).value, 1);
  assert.equal(executeWasmInternal(parsed.bytes, 'trunc_f32', [-7.9]).value, -7);

  // Exact IEEE-754 traps on NaN, Infinity, and 2^31 (representable in f32, overflows signed i32)
  assert.match(executeWasmInternal(parsed.bytes, 'trunc_f32', [NaN]).error ?? '', /NaN/);
  assert.match(executeWasmInternal(parsed.bytes, 'trunc_f32', [Infinity]).error ?? '', /Infinity/);
  assert.match(executeWasmInternal(parsed.bytes, 'trunc_f32', [2147483648]).error ?? '', /out of range/);

  // Validator rejects mixing f32 with f64
  const badMix = parseWatSubset(`(module
    (func (export "bad") (param f32) (param f64) (result f64)
      local.get 0 local.get 1 f64.add)
  )`);
  assert.equal(badMix.ok, false);
  assert.match(badMix.error ?? '', /type mismatch.*\(expected f64, got f32\)/);
});

test('internal WASM engine validates and executes 64-bit i64 ops, globals, memory, wrap/extend, and traps', () => {
  const wat = `(module
    (memory 1)
    (global $base i64 (i64.const 9007199254740993))
    (func (export "add_big") (param i64) (result i64)
      global.get $base local.get 0 i64.add)
    (func (export "roundtrip_i64") (param i64) (result i64)
      i32.const 16 local.get 0 i64.store
      i32.const 16 i64.load)
    (func (export "extend_wrap") (param i32) (result i32)
      local.get 0 i64.extend_i32_u i64.const 32 i64.shl i64.const 32 i64.shr_u i32.wrap_i64)
    (func (export "div_i64") (param i64) (param i64) (result i64)
      local.get 0 local.get 1 i64.div_s)
    (func (export "rem_i64") (param i64) (param i64) (result i64)
      local.get 0 local.get 1 i64.rem_s)
    (func (export "cmp_i64") (param i64) (param i64) (result i32)
      local.get 0 local.get 1 i64.gt_s)
  )`;
  const parsed = parseWatSubset(wat);
  assert.equal(parsed.ok, true, parsed.error);
  const val = validateWasmInternal(parsed.bytes);
  assert.equal(val.valid, true, val.errors.join(' '));

  // Beyond JS Number.MAX_SAFE_INTEGER (2^53 + 1 + 1 = 2^53 + 2, exact in BigInt)
  const big = executeWasmInternal(parsed.bytes, 'add_big', [1n]);
  assert.equal(big.ok, true);
  assert.equal(big.valueI64, 9007199254740994n);

  // Full signed 64-bit memory store/load roundtrip
  const rt = executeWasmInternal(parsed.bytes, 'roundtrip_i64', [-9223372036854775807n]);
  assert.equal(rt.valueI64, -9223372036854775807n);
  assert.equal(rt.value, undefined); // unsafe as JS number

  // i64.extend_i32_u + shifts + wrap preserves exact 32-bit pattern
  assert.equal(executeWasmInternal(parsed.bytes, 'extend_wrap', [-1]).value, -1);
  assert.equal(executeWasmInternal(parsed.bytes, 'cmp_i64', [9007199254740994n, 9007199254740993n]).value, 1);

  // Exact i64.div_s / i64.rem_s traps & INT64_MIN % -1 == 0
  const i64Min = -(1n << 63n);
  assert.match(executeWasmInternal(parsed.bytes, 'div_i64', [10n, 0n]).error ?? '', /divide by zero/);
  assert.match(executeWasmInternal(parsed.bytes, 'div_i64', [i64Min, -1n]).error ?? '', /overflow/);
  assert.equal(executeWasmInternal(parsed.bytes, 'rem_i64', [i64Min, -1n]).valueI64, 0n);

  // Validator rejects mixing i64 with i32
  const badMix = parseWatSubset(`(module
    (func (export "bad") (param i64) (param i32) (result i64)
      local.get 0 local.get 1 i64.add)
  )`);
  assert.equal(badMix.ok, false);
  assert.match(badMix.error ?? '', /type mismatch.*\(expected i64, got i32\)/);
});

test('internal WASM engine executes full i32/i64 unsigned ops, bit ops, rotates, and sub-word memory loads/stores', () => {
  const wat = `(module
    (memory 1)
    (func (export "u_div32") (param i32) (param i32) (result i32)
      local.get 0 local.get 1 i32.div_u)
    (func (export "u_rem32") (param i32) (param i32) (result i32)
      local.get 0 local.get 1 i32.rem_u)
    (func (export "u_cmp32") (param i32) (param i32) (result i32)
      local.get 0 local.get 1 i32.lt_u
      local.get 0 local.get 1 i32.gt_u i32.const 1 i32.shl i32.or
      local.get 0 local.get 1 i32.le_u i32.const 2 i32.shl i32.or
      local.get 0 local.get 1 i32.ge_u i32.const 3 i32.shl i32.or)
    (func (export "bits32") (param i32) (result i32)
      local.get 0 i32.clz
      local.get 0 i32.ctz i32.const 8 i32.shl i32.or
      local.get 0 i32.popcnt i32.const 16 i32.shl i32.or)
    (func (export "rot32") (param i32) (param i32) (result i32)
      local.get 0 local.get 1 i32.rotl)
    (func (export "rotr32") (param i32) (param i32) (result i32)
      local.get 0 local.get 1 i32.rotr)
    (func (export "shr_u32") (param i32) (param i32) (result i32)
      local.get 0 local.get 1 i32.shr_u)
    (func (export "u_div64") (param i64) (param i64) (result i64)
      local.get 0 local.get 1 i64.div_u)
    (func (export "u_rem64") (param i64) (param i64) (result i64)
      local.get 0 local.get 1 i64.rem_u)
    (func (export "bits64") (param i64) (result i64)
      local.get 0 i64.clz
      local.get 0 i64.ctz i64.const 8 i64.shl i64.or
      local.get 0 i64.popcnt i64.const 16 i64.shl i64.or)
    (func (export "rotl64") (param i64) (param i64) (result i64)
      local.get 0 local.get 1 i64.rotl)
    (func (export "rotr64") (param i64) (param i64) (result i64)
      local.get 0 local.get 1 i64.rotr)
    (func (export "u_lt64") (param i64) (param i64) (result i32)
      local.get 0 local.get 1 i64.lt_u)
    (func (export "mem_sub32") (param i32) (result i32)
      i32.const 0 local.get 0 i32.store16
      i32.const 0 i32.load8_s
      i32.const 0 i32.load16_s i32.add
      i32.const 0 i32.load16_u i32.add)
    (func (export "mem_sub64") (param i64) (result i64)
      i32.const 16 local.get 0 i64.store32
      i32.const 16 i64.load32_s
      i32.const 16 i64.load32_u i64.sub)
    (func (export "mem_b16_64") (param i64) (result i64)
      i32.const 32 local.get 0 i64.store8
      i32.const 40 local.get 0 i64.store16
      i32.const 32 i64.load8_s
      i32.const 32 i64.load8_u i64.add
      i32.const 40 i64.load16_s i64.add
      i32.const 40 i64.load16_u i64.add)
  )`;

  const parsed = parseWatSubset(wat);
  assert.equal(parsed.ok, true, parsed.error);

  // i32 unsigned div/rem & zero traps
  assert.equal(executeWasmInternal(parsed.bytes, 'u_div32', [-2, 2]).value, 0x7fffffff);
  assert.equal(executeWasmInternal(parsed.bytes, 'u_rem32', [-1, 10]).value, 5);
  assert.match(executeWasmInternal(parsed.bytes, 'u_div32', [5, 0]).error ?? '', /divide by zero/);
  assert.match(executeWasmInternal(parsed.bytes, 'u_rem32', [5, 0]).error ?? '', /divide by zero/);

  // Unsigned comparison: -1 (0xffffffff) > 1
  assert.equal(executeWasmInternal(parsed.bytes, 'u_cmp32', [-1, 1]).value, 0b1010); // gt_u | ge_u
  assert.equal(executeWasmInternal(parsed.bytes, 'u_cmp32', [1, -1]).value, 0b0101); // lt_u | le_u

  // clz / ctz / popcnt / shr_u / rotl / rotr
  assert.equal(executeWasmInternal(parsed.bytes, 'bits32', [0]).value, (0 << 16) | (32 << 8) | 32);
  assert.equal(executeWasmInternal(parsed.bytes, 'bits32', [0x00001080]).value, (2 << 16) | (7 << 8) | 19);
  assert.equal(executeWasmInternal(parsed.bytes, 'shr_u32', [-1, 24]).value, 0xff);
  assert.equal(executeWasmInternal(parsed.bytes, 'rot32', [0x12345678, 8]).value, 0x34567812);
  assert.equal(executeWasmInternal(parsed.bytes, 'rotr32', [0x12345678, 8]).value, 0x78123456 | 0);
  assert.equal(executeWasmInternal(parsed.bytes, 'rot32', [42, 0]).value, 42);

  // i64 unsigned div/rem, cmp, bit ops, rotates
  assert.equal(executeWasmInternal(parsed.bytes, 'u_div64', [-2n, 2n]).valueI64, 0x7fffffffffffffffn);
  assert.equal(executeWasmInternal(parsed.bytes, 'u_rem64', [-1n, 10n]).valueI64, 5n);
  assert.match(executeWasmInternal(parsed.bytes, 'u_div64', [1n, 0n]).error ?? '', /divide by zero/);
  assert.equal(executeWasmInternal(parsed.bytes, 'u_lt64', [1n, -1n]).value, 1);
  assert.equal(executeWasmInternal(parsed.bytes, 'bits64', [0n]).valueI64, (0n << 16n) | (64n << 8n) | 64n);
  assert.equal(executeWasmInternal(parsed.bytes, 'bits64', [-1n]).valueI64, (64n << 16n) | (0n << 8n) | 0n);
  assert.equal(executeWasmInternal(parsed.bytes, 'rotl64', [1n, 63n]).valueI64, -(1n << 63n));
  assert.equal(executeWasmInternal(parsed.bytes, 'rotr64', [1n, 1n]).valueI64, -(1n << 63n));

  // Sub-word memory sign/zero extension: 0xffff -> load8_s=-1, load16_s=-1, load16_u=65535
  assert.equal(executeWasmInternal(parsed.bytes, 'mem_sub32', [0xffff]).value, 65533);
  // i64.store32(-1): load32_s(-1) - load32_u(0xffffffff) = -0x100000000
  assert.equal(executeWasmInternal(parsed.bytes, 'mem_sub64', [-1n]).valueI64, -0x100000000n);
  // i64.store8/16(0xffff): (-1 + 255) + (-1 + 65535) = 65788
  assert.equal(executeWasmInternal(parsed.bytes, 'mem_b16_64', [0xffffn]).valueI64, 65788n);
});







