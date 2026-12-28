import test from 'node:test';
import assert from 'node:assert/strict';
import { compileSource } from './pipeline';
import {
  VLIR_VERSION,
  deserializeVlir,
  lowerVuirToVlir,
  optimizeVlir,
  serializeVlir,
  validateVlir,
} from './vlir';

test('lowerVuirToVlir lowers i32 functions/constants and explicitly reports skipped declarations', () => {
  const source = [
    'export function calc(a: number, b: number): number {',
    '  return (a + b) * 2 - 4 / 2;',
    '}',
    'export const remFn = (x: number, y: number): number => x % y;',
    'export const answer = 20 + 22;',
    'export function greet(name: string): string { return name; }',
  ].join('\n');
  const compiled = compileSource({ source, fileName: 'src/calc.ts', languageId: 'typescript', targetId: 'linux-x64', optimize: true });
  const vlir = lowerVuirToVlir(compiled.vuir, source);

  assert.equal(vlir.vlirVersion, VLIR_VERSION);
  assert.equal(vlir.metadata.owner, 'Valdevra Studio');
  assert.equal(vlir.metadata.thirdPartyDependencies, 0);
  assert.deepEqual(
    vlir.functions.map((f) => f.name),
    ['calc', 'remFn', 'answer']
  );
  assert.ok(vlir.skippedDeclarations.includes('greet'));
  assert.deepEqual(validateVlir(vlir), []);

  // Round-trip serialization
  const round = deserializeVlir(serializeVlir(vlir));
  assert.deepEqual(round.diagnostics, []);
  assert.equal(round.module?.functions.length, 3);
});

test('optimizeVlir performs constant folding, algebraic simplification, and dead-block elimination', () => {
  const source = 'export function foldMe(a: number): number { return (a + 0) * 1 + (3 * 4); }\n';
  const compiled = compileSource({ source, fileName: 'src/fold.ts', languageId: 'typescript', targetId: 'linux-x64', optimize: true });
  const vlir = lowerVuirToVlir(compiled.vuir, source);

  // Add an unreachable dead block to test CFG pruning
  vlir.functions[0].blocks.push({
    label: 'dead_block',
    instructions: [{ op: 'ret', value: '%t0' }],
  });

  const opt = optimizeVlir(vlir);
  assert.ok(opt.constantsFolded >= 1);
  assert.ok(opt.algebraicSimplifications >= 2);
  assert.equal(opt.deadBlocksRemoved, 1);
  assert.ok(opt.instructionsAfter < opt.instructionsBefore);
  assert.equal(opt.module.functions[0].blocks.length, 1);
  assert.deepEqual(validateVlir(opt.module), []);
});

test('validateVlir rejects invalid versions, undefined registers, and missing terminators', () => {
  const bad = validateVlir({
    vlirVersion: '9.9.9' as '1.0.0',
    sourceFile: 'bad.ts',
    language: 'typescript',
    originVuirVersion: '1.0.0',
    functions: [
      {
        name: 'broken',
        params: [],
        returnType: 'i32',
        exported: true,
        blocks: [{ label: 'entry', instructions: [{ op: 'neg', dest: '%x', type: 'i32', operand: '%missing' }] }],
      },
    ],
    skippedDeclarations: [],
    optimizationPasses: [],
    metadata: { owner: 'Valdevra Studio', thirdPartyDependencies: 0, functionCount: 1, instructionCount: 1 },
  });
  assert.ok(bad.some((d) => d.code === 'VLIR-001'));
  assert.ok(bad.some((d) => d.code === 'VLIR-006'));
  assert.ok(bad.some((d) => d.code === 'VLIR-005'));
});
