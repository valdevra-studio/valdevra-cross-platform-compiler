import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { generateAbiStub, sanitizeIdent } from './abi';
import { runCliCommand } from './pipeline';

const SAMPLE_FNS = [
  { name: 'add', params: ['a', 'b'], signature: '(i32, i32) -> i32', kind: 'function' as const },
  { name: 'answer', params: [], signature: '() -> i32', kind: 'const-getter' as const },
];

test('sanitizeIdent handles reserved C keywords and leading digits safely', () => {
  assert.equal(sanitizeIdent('return'), 'vdv_return');
  assert.equal(sanitizeIdent('42math'), 'fn_42math');
  assert.equal(sanitizeIdent('a-b.c'), 'a_b_c');
});

test('generateAbiStub emits valid C, TypeScript .d.ts, Rust, and C# bindings', () => {
  const cHeader = generateAbiStub({ moduleName: 'math-core', functions: SAMPLE_FNS, format: 'c' });
  assert.equal(cHeader.extension, '.h');
  assert.match(cHeader.content, /#ifndef VALDEVRA_MATH_CORE_H/);
  assert.match(cHeader.content, /int32_t add\(int32_t a, int32_t b\);/);
  assert.match(cHeader.content, /int32_t answer\(void\);/);

  // Verify the emitted C header parses cleanly with real host gcc if installed
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cpc-abi-'));
  try {
    const headerPath = path.join(tmp, 'math_core.h');
    const cPath = path.join(tmp, 'check.c');
    fs.writeFileSync(headerPath, cHeader.content, 'utf8');
    fs.writeFileSync(cPath, '#include "math_core.h"\nint use_abi(void) { return 0; }\n', 'utf8');
    execFileSync('gcc', ['-std=c17', '-Wall', '-Wextra', '-fsyntax-only', cPath], { stdio: 'pipe' });
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  const dts = generateAbiStub({ moduleName: 'math-core', functions: SAMPLE_FNS, format: 'dts' });
  assert.equal(dts.extension, '.d.ts');
  assert.match(dts.content, /export interface MathCoreWasmExports/);
  assert.match(dts.content, /add\(a: number, b: number\): number;/);

  const rs = generateAbiStub({ moduleName: 'math-core', functions: SAMPLE_FNS, format: 'rust', libraryName: 'valcore' });
  assert.equal(rs.extension, '.rs');
  assert.match(rs.content, /#\[link\(name = "valcore"\)\]/);
  assert.match(rs.content, /pub fn add\(a: i32, b: i32\) -> i32;/);

  const cs = generateAbiStub({ moduleName: 'math-core', functions: SAMPLE_FNS, format: 'csharp', libraryName: 'valcore' });
  assert.equal(cs.extension, '.cs');
  assert.match(cs.content, /CallingConvention\.Cdecl/);
  assert.match(cs.content, /public static extern int add\(int a, int b\);/);
});

test('cpc abi CLI command generates stubs and reports all 10 test suites in cpc test', () => {
  const abiCmd = runCliCommand('cpc abi --format c --name demo', {
    activeFileName: 'src/math.ts',
    activeSource: 'export function mul(x: number, y: number): number { return x * y; }\nexport const seed = 7;\n',
  });
  assert.equal(abiCmd.exitCode, 0);
  const aj = abiCmd.json as { format?: string; functionCount?: number; content?: string };
  assert.equal(aj.format, 'c');
  assert.equal(aj.functionCount, 2);
  assert.match(aj.content ?? '', /int32_t mul\(int32_t x, int32_t y\);/);

  const badFmt = runCliCommand('cpc abi --format cobol');
  assert.equal(badFmt.exitCode, 1);

  const testCmd = runCliCommand('cpc test');
  assert.equal(testCmd.exitCode, 0);
  const suites = (testCmd.json as { suites?: string[] })?.suites ?? [];
  assert.ok(suites.length >= 10);
  assert.ok(suites.includes('wasm.test.ts'));
  assert.ok(suites.includes('adapters.test.ts'));
  assert.ok(suites.includes('abi.test.ts'));
});
