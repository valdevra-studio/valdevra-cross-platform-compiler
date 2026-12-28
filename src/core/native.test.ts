import test from 'node:test';
import assert from 'node:assert/strict';
import { compileSource } from './pipeline';
import { lowerVuirToVlir, optimizeVlir } from './vlir';
import { emitNativeObject, encodeArm64Function, encodeX86_64Function, inspectNativeObject } from './native';

test('encodeX86_64Function and encodeArm64Function emit canonical instruction bytes', () => {
  const source = 'export const zero = 0;\nexport const answer = 42;\nexport function add(a: number, b: number): number { return a + b; }\n';
  const compiled = compileSource({ source, fileName: 'src/k.ts', languageId: 'typescript', targetId: 'linux-x64', optimize: true });
  const vlir = optimizeVlir(lowerVuirToVlir(compiled.vuir, source)).module;

  const byName = (name: string) => vlir.functions.find((f) => f.name === name)!;

  const zeroX64 = encodeX86_64Function(byName('zero'))!;
  assert.deepEqual(Array.from(zeroX64), [0x31, 0xc0, 0xc3]); // xor eax, eax; ret

  const answerX64 = encodeX86_64Function(byName('answer'))!;
  assert.deepEqual(Array.from(answerX64), [0xb8, 42, 0, 0, 0, 0xc3]); // mov eax, 42; ret

  const addX64 = encodeX86_64Function(byName('add'))!;
  assert.equal(addX64[addX64.length - 1], 0xc3); // ends with ret

  const addArm = encodeArm64Function(byName('add'))!;
  assert.equal(addArm.length % 4, 0);
  // Last 32-bit word is AArch64 RET (0xd65f03c0 little-endian)
  assert.deepEqual(Array.from(addArm.slice(addArm.length - 4)), [0xc0, 0x03, 0x5f, 0xd6]);
});

test('emitNativeObject produces valid ELF64, PE/COFF, and Mach-O 64 relocatable objects for x86-64 and ARM64', () => {
  const source = [
    'export function add(a: number, b: number): number { return a + b; }',
    'export function subMul(a: number, b: number): number { return (a - b) * 3; }',
    'export const answer = 42;',
  ].join('\n');
  const compiled = compileSource({ source, fileName: 'src/lib.ts', languageId: 'typescript', targetId: 'linux-x64', optimize: true });
  const vlir = optimizeVlir(lowerVuirToVlir(compiled.vuir, source)).module;

  for (const arch of ['x86-64', 'arm64'] as const) {
    for (const format of ['elf64', 'pe-coff', 'macho64'] as const) {
      const emitted = emitNativeObject(vlir, { arch, format });
      assert.equal(emitted.ok, true, `${format}/${arch} failed: ${emitted.note}`);
      assert.ok(emitted.byteLength > 64);

      const check = inspectNativeObject(emitted.bytes);
      assert.equal(check.valid, true);
      assert.equal(check.format, format);
      assert.equal(check.arch, arch);
      assert.equal(check.symbols.length, 3);
      assert.ok(check.sections.length >= 1);

      const expectedFirst = format === 'macho64' ? '_add' : 'add';
      assert.equal(check.symbols[0].name, expectedFirst);
    }
  }
});

test('emitNativeObject reports NAT-002 when no functions match encoder subset and validator rejects garbage', () => {
  const source = 'export function greet(s: string): string { return s; }\n';
  const compiled = compileSource({ source, fileName: 'src/s.ts', languageId: 'typescript', targetId: 'linux-x64', optimize: true });
  const vlir = lowerVuirToVlir(compiled.vuir, source);
  const res = emitNativeObject(vlir, { arch: 'x86-64', format: 'elf64' });
  assert.equal(res.ok, false);
  assert.ok(res.diagnostics.some((d) => d.code === 'NAT-002'));

  assert.equal(inspectNativeObject(new Uint8Array([1, 2, 3])).valid, false);
  assert.equal(inspectNativeObject(new Uint8Array(64)).valid, false);
});
