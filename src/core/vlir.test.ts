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
  type VlirModule,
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

test('optimizeVlir inlines pure-leaf helpers, folds constant branches, and simplifies bitwise/self identities', () => {
  const vlir: VlirModule = {
    vlirVersion: VLIR_VERSION,
    sourceFile: 'opt.ts',
    language: 'typescript',
    originVuirVersion: '1.0.0',
    functions: [
      {
        name: 'identities',
        params: [{ name: 'x', type: 'i32' as const, index: 0 }],
        returnType: 'i32' as const,
        exported: true,
        blocks: [
          {
            label: 'entry',
            instructions: [
              { op: 'param' as const, dest: '%x', type: 'i32' as const, index: 0, name: 'x' },
              { op: 'const' as const, dest: '%z', type: 'i32' as const, value: 0 },
              { op: 'bin' as const, dest: '%t0', type: 'i32' as const, kind: 'xor' as const, lhs: '%x', rhs: '%x' }, // -> 0
              { op: 'bin' as const, dest: '%t1', type: 'i32' as const, kind: 'or' as const, lhs: '%x', rhs: '%z' }, // -> %x
              { op: 'bin' as const, dest: '%t2', type: 'i32' as const, kind: 'shl' as const, lhs: '%t1', rhs: '%z' }, // -> %x
              { op: 'bin' as const, dest: '%t3', type: 'i32' as const, kind: 'add' as const, lhs: '%t2', rhs: '%t0' }, // -> %x
              { op: 'ret' as const, value: '%t3' },
            ],
          },
        ],
      },
    ],
    skippedDeclarations: [],
    optimizationPasses: [],
    metadata: { owner: 'Valdevra Studio' as const, thirdPartyDependencies: 0 as const, functionCount: 1, instructionCount: 7 },
  };

  // Add pure leaf helper: add2(a, b) = a + b
  vlir.functions.push({
    name: 'add2',
    params: [
      { name: 'a', type: 'i32', index: 0 },
      { name: 'b', type: 'i32', index: 1 },
    ],
    returnType: 'i32',
    exported: true,
    blocks: [
      {
        label: 'entry',
        instructions: [
          { op: 'param', dest: '%a', type: 'i32', index: 0, name: 'a' },
          { op: 'param', dest: '%b', type: 'i32', index: 1, name: 'b' },
          { op: 'bin', dest: '%sum', type: 'i32', kind: 'add', lhs: '%a', rhs: '%b' },
          { op: 'ret', value: '%sum' },
        ],
      },
    ],
  });

  // Add caller with constant args + constant br_if whose else block must be eliminated
  vlir.functions.push({
    name: 'main',
    params: [],
    returnType: 'i32',
    exported: true,
    blocks: [
      {
        label: 'entry',
        instructions: [
          { op: 'const', dest: '%c19', type: 'i32', value: 19 },
          { op: 'const', dest: '%c23', type: 'i32', value: 23 },
          { op: 'call', dest: '%r', type: 'i32', callee: 'add2', args: ['%c19', '%c23'] },
          { op: 'const', dest: '%always', type: 'i32', value: 1 },
          { op: 'br_if', cond: '%always', thenTarget: 'live_then', elseTarget: 'dead_else' },
        ],
      },
      {
        label: 'live_then',
        instructions: [{ op: 'ret', value: '%r' }],
      },
      {
        label: 'dead_else',
        instructions: [
          { op: 'const', dest: '%bad', type: 'i32', value: 99 },
          { op: 'ret', value: '%bad' },
        ],
      },
    ],
  });

  const opt = optimizeVlir(vlir);
  assert.deepEqual(validateVlir(opt.module), []);
  assert.equal(opt.callsInlined, 1);
  assert.equal(opt.branchesFolded, 1);
  assert.equal(opt.deadBlocksRemoved, 1);
  assert.ok(opt.passes.includes('vlir-leaf-inline'));
  assert.ok(opt.passes.includes('vlir-branch-folding'));
  assert.ok(opt.passes.includes('vlir-dead-block-elim'));
  assert.ok(opt.algebraicSimplifications >= 2);

  // Callee symbol is preserved for ABI/linker compatibility
  assert.ok(opt.module.functions.some((f) => f.name === 'add2'));

  // main() no longer contains the call, folds 19 + 23 -> 42, and prunes dead_else
  const mainFn = opt.module.functions.find((f) => f.name === 'main')!;
  assert.deepEqual(mainFn.blocks.map((b) => b.label), ['entry', 'live_then']);
  const entryInsts = mainFn.blocks[0].instructions;
  assert.ok(!entryInsts.some((i) => i.op === 'call'));
  assert.ok(entryInsts.some((i) => i.op === 'const' && i.value === 42));
  assert.equal(entryInsts[entryInsts.length - 1].op, 'br');
});

test('optimizeVlir runs dominator-based LICM, commutative local CSE, and fixed-point DCE', () => {
  const vlir: VlirModule = {
    vlirVersion: VLIR_VERSION,
    sourceFile: 'licm_cse_dce.ts',
    language: 'typescript',
    originVuirVersion: '1.0.0',
    functions: [
      {
        name: 'loopAndDedupe',
        params: [
          { name: 'a', type: 'i32', index: 0 },
          { name: 'b', type: 'i32', index: 1 },
          { name: 'n', type: 'i32', index: 2 },
        ],
        returnType: 'i32',
        exported: true,
        blocks: [
          {
            label: 'preheader',
            instructions: [
              { op: 'param', dest: '%a', type: 'i32', index: 0, name: 'a' },
              { op: 'param', dest: '%b', type: 'i32', index: 1, name: 'b' },
              { op: 'param', dest: '%n', type: 'i32', index: 2, name: 'n' },
              { op: 'const', dest: '%zero', type: 'i32', value: 0 },
              { op: 'store_local', slot: 'i', type: 'i32', value: '%zero' },
              { op: 'store_local', slot: 'acc', type: 'i32', value: '%zero' },
              // Commutative duplicate (a + b) vs (b + a) for CSE
              { op: 'bin', dest: '%s1', type: 'i32', kind: 'add', lhs: '%a', rhs: '%b' },
              { op: 'bin', dest: '%s2', type: 'i32', kind: 'add', lhs: '%b', rhs: '%a' },
              // Dead dependency chain for DCE
              { op: 'const', dest: '%c7', type: 'i32', value: 7 },
              { op: 'bin', dest: '%dead1', type: 'i32', kind: 'mul', lhs: '%a', rhs: '%c7' },
              { op: 'bin', dest: '%dead2', type: 'i32', kind: 'add', lhs: '%dead1', rhs: '%s2' },
              { op: 'br', target: 'loop_hdr' },
            ],
          },
          {
            label: 'loop_hdr',
            instructions: [
              { op: 'load_local', dest: '%i', type: 'i32', slot: 'i' },
              { op: 'bin', dest: '%cond', type: 'i32', kind: 'lt_s', lhs: '%i', rhs: '%n' },
              { op: 'br_if', cond: '%cond', thenTarget: 'loop_body', elseTarget: 'done' },
            ],
          },
          {
            label: 'loop_body',
            instructions: [
              // Loop-invariant chain: must hoist into preheader
              { op: 'const', dest: '%k3', type: 'i32', value: 3 },
              { op: 'bin', dest: '%inv1', type: 'i32', kind: 'mul', lhs: '%s1', rhs: '%k3' },
              { op: 'bin', dest: '%inv2', type: 'i32', kind: 'add', lhs: '%inv1', rhs: '%s2' },
              // Loop-variant update: must stay inside loop_body
              { op: 'load_local', dest: '%acc', type: 'i32', slot: 'acc' },
              { op: 'bin', dest: '%acc2', type: 'i32', kind: 'add', lhs: '%acc', rhs: '%inv2' },
              { op: 'store_local', slot: 'acc', type: 'i32', value: '%acc2' },
              { op: 'const', dest: '%one', type: 'i32', value: 1 },
              { op: 'bin', dest: '%i2', type: 'i32', kind: 'add', lhs: '%i', rhs: '%one' },
              { op: 'store_local', slot: 'i', type: 'i32', value: '%i2' },
              { op: 'br', target: 'loop_hdr' },
            ],
          },
          {
            label: 'done',
            instructions: [
              { op: 'load_local', dest: '%res', type: 'i32', slot: 'acc' },
              { op: 'ret', value: '%res' },
            ],
          },
        ],
      },
    ],
    skippedDeclarations: [],
    optimizationPasses: [],
    metadata: { owner: 'Valdevra Studio', thirdPartyDependencies: 0, functionCount: 1, instructionCount: 27 },
  };

  const opt = optimizeVlir(vlir);
  assert.deepEqual(validateVlir(opt.module), []);
  assert.ok(opt.hoistedInstructions >= 3, `expected >= 3 hoisted, got ${opt.hoistedInstructions}`);
  assert.ok(opt.cseEliminations >= 1, `expected >= 1 CSE, got ${opt.cseEliminations}`);
  assert.ok(opt.deadInstructionsRemoved >= 3, `expected >= 3 DCE, got ${opt.deadInstructionsRemoved}`);
  assert.ok(opt.passes.includes('vlir-licm'));
  assert.ok(opt.passes.includes('vlir-cse'));
  assert.ok(opt.passes.includes('vlir-dce'));

  const fn = opt.module.functions[0];
  const pre = fn.blocks.find((b) => b.label === 'preheader')!;
  const body = fn.blocks.find((b) => b.label === 'loop_body')!;

  // Invariant instructions moved to preheader, dead chain removed
  assert.ok(pre.instructions.some((i) => i.op === 'bin' && i.dest === '%inv1'));
  assert.ok(pre.instructions.some((i) => i.op === 'bin' && i.dest === '%inv2'));
  assert.ok(!pre.instructions.some((i) => i.op === 'bin' && (i.dest === '%dead1' || i.dest === '%dead2')));
  assert.ok(!pre.instructions.some((i) => i.op === 'bin' && i.dest === '%s2'));

  // Loop body retains only loop-variant instructions + back-edge
  assert.ok(!body.instructions.some((i) => i.op === 'bin' && (i.dest === '%inv1' || i.dest === '%inv2')));
  assert.ok(body.instructions.some((i) => i.op === 'bin' && i.dest === '%acc2'));
  assert.ok(body.instructions.some((i) => i.op === 'bin' && i.dest === '%i2'));
  assert.ok(opt.instructionsAfter < opt.instructionsBefore);
});

test('optimizeVlir applies strength reduction, double-negation, degenerate br_if folding, and store-to-load forwarding', () => {
  const vlir: VlirModule = {
    vlirVersion: VLIR_VERSION,
    sourceFile: 'sr_fwd.ts',
    language: 'typescript',
    originVuirVersion: '1.0.0',
    functions: [
      {
        name: 'reduceAndForward',
        params: [{ name: 'x', type: 'i32', index: 0 }],
        returnType: 'i32',
        exported: true,
        blocks: [
          {
            label: 'entry',
            instructions: [
              { op: 'param', dest: '%x', type: 'i32', index: 0, name: 'x' },
              // Double negation -> %x
              { op: 'neg', dest: '%n1', type: 'i32', operand: '%x' },
              { op: 'neg', dest: '%n2', type: 'i32', operand: '%n1' },
              // Strength reduction: %n2 * 8 -> shl %x, 3
              { op: 'const', dest: '%c8', type: 'i32', value: 8 },
              { op: 'bin', dest: '%scaled', type: 'i32', kind: 'mul', lhs: '%n2', rhs: '%c8' },
              // Store-to-load forwarding: load tmp reuses %scaled directly
              { op: 'store_local', slot: 'tmp', type: 'i32', value: '%scaled' },
              { op: 'load_local', dest: '%reloaded', type: 'i32', slot: 'tmp' },
              // mul by -1 -> neg, div_s by 1 -> identity
              { op: 'const', dest: '%cm1', type: 'i32', value: -1 },
              { op: 'bin', dest: '%negated', type: 'i32', kind: 'mul', lhs: '%reloaded', rhs: '%cm1' },
              { op: 'const', dest: '%c1', type: 'i32', value: 1 },
              { op: 'bin', dest: '%final', type: 'i32', kind: 'div_s', lhs: '%negated', rhs: '%c1' },
              // Degenerate br_if with same then/else target -> br
              { op: 'br_if', cond: '%x', thenTarget: 'exit', elseTarget: 'exit' },
            ],
          },
          {
            label: 'exit',
            instructions: [{ op: 'ret', value: '%final' }],
          },
        ],
      },
    ],
    skippedDeclarations: [],
    optimizationPasses: [],
    metadata: { owner: 'Valdevra Studio', thirdPartyDependencies: 0, functionCount: 1, instructionCount: 14 },
  };

  const opt = optimizeVlir(vlir);
  assert.deepEqual(validateVlir(opt.module), []);
  assert.equal(opt.strengthReductions, 2); // mul 8 -> shl 3, mul -1 -> neg
  assert.equal(opt.localsForwarded, 1); // load_local tmp -> %scaled
  assert.equal(opt.branchesFolded, 1); // br_if exit/exit -> br exit
  assert.ok(opt.passes.includes('vlir-strength-reduction'));
  assert.ok(opt.passes.includes('vlir-store-load-fwd'));

  const entry = opt.module.functions[0].blocks[0].instructions;
  assert.ok(entry.some((i) => i.op === 'bin' && i.kind === 'shl' && i.lhs === '%x'));
  assert.ok(!entry.some((i) => i.op === 'bin' && i.kind === 'mul'));
  assert.ok(!entry.some((i) => i.op === 'bin' && i.kind === 'div_s'));
  assert.ok(!entry.some((i) => i.op === 'load_local'));
  assert.equal(entry[entry.length - 1].op, 'br');
});



