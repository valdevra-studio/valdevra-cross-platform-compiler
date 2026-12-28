import test from 'node:test';
import assert from 'node:assert/strict';
import { compileSource } from './pipeline';
import { lowerVuirToVlir, optimizeVlir } from './vlir';
import { VMIR_VERSION, deserializeVmir, lowerVlirToVmir, serializeVmir, validateVmir } from './vmir';

test('lowerVlirToVmir generates valid SysV AMD64 and AAPCS64 machine IR', () => {
  const source = [
    'export function add(a: number, b: number): number { return a + b; }',
    'export function divRem(a: number, b: number): number { return a % b; }',
  ].join('\n');
  const compiled = compileSource({ source, fileName: 'src/m.ts', languageId: 'typescript', targetId: 'linux-x64', optimize: true });
  const vlir = optimizeVlir(lowerVuirToVlir(compiled.vuir, source)).module;

  const x64 = lowerVlirToVmir(vlir, 'x86-64');
  assert.equal(x64.vmirVersion, VMIR_VERSION);
  assert.equal(x64.abi, 'sysv-amd64');
  assert.deepEqual(validateVmir(x64), []);
  assert.ok(x64.functions[1].instructions.some((i) => i.mnemonic === 'idiv'));

  const arm = lowerVlirToVmir(vlir, 'arm64');
  assert.equal(arm.abi, 'aapcs64');
  assert.deepEqual(validateVmir(arm), []);
  assert.ok(arm.functions[1].instructions.some((i) => i.mnemonic === 'msub'));

  const rt = deserializeVmir(serializeVmir(arm));
  assert.deepEqual(rt.diagnostics, []);
  assert.equal(rt.module?.arch, 'arm64');
});

test('validateVmir catches ABI mismatches and illegal register references', () => {
  const errs = validateVmir({
    vmirVersion: VMIR_VERSION,
    arch: 'x86-64',
    abi: 'aapcs64',
    sourceFile: 'x.ts',
    language: 'typescript',
    originVlirVersion: '1.0.0',
    functions: [
      {
        name: 'f',
        exported: true,
        paramCount: 0,
        abi: 'aapcs64',
        stackFrameBytes: 0,
        usedRegisters: ['w0'],
        instructions: [{ mnemonic: 'nop', operands: [] }],
      },
    ],
    metadata: { owner: 'Valdevra Studio', thirdPartyDependencies: 0, functionCount: 1, instructionCount: 1 },
  });
  assert.ok(errs.some((d) => d.code === 'VMIR-002'));
  assert.ok(errs.some((d) => d.code === 'VMIR-003'));
  assert.ok(errs.some((d) => d.code === 'VMIR-004'));
});
