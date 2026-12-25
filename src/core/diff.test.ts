import test from 'node:test';
import assert from 'node:assert/strict';
import { computeLineDiff, formatUnifiedPatch } from './diff';

test('computeLineDiff reports identical inputs with zero additions or removals', () => {
  const src = 'const a = 1;\nconst b = 2;\n';
  const diff = computeLineDiff(src, src);
  assert.equal(diff.added, 0);
  assert.equal(diff.removed, 0);
  assert.equal(diff.unchanged, 2);
});

test('computeLineDiff detects stripped TypeScript interface and folded constant', () => {
  const source = [
    'export interface Box {',
    '  x: number;',
    '}',
    'export function run() {',
    '  const n = 128 + 256;',
    '  return n;',
    '}',
  ].join('\n');
  const output = [
    'export function run() {',
    '  const n = 384;',
    '  return n;',
    '}',
  ].join('\n');

  const diff = computeLineDiff(source, output);
  assert.equal(diff.unchanged, 3);
  assert.equal(diff.removed, 4);
  assert.equal(diff.added, 1);
  assert.ok(diff.lines.some((l) => l.kind === 'removed' && l.text.includes('interface Box')));
  assert.ok(diff.lines.some((l) => l.kind === 'added' && l.text.includes('const n = 384;')));
});

test('computeLineDiff preserves line numbers accurately', () => {
  const diff = computeLineDiff('line1\nold\nline3', 'line1\nnew\nline3');
  const rem = diff.lines.find((l) => l.kind === 'removed');
  const add = diff.lines.find((l) => l.kind === 'added');
  assert.equal(rem?.sourceLine, 2);
  assert.equal(rem?.outputLine, null);
  assert.equal(add?.sourceLine, null);
  assert.equal(add?.outputLine, 2);
});

test('formatUnifiedPatch emits standard unified diff headers and prefixed lines', () => {
  const diff = computeLineDiff('const x = 1;\nconst y = 2;', 'const x = 1;\nconst y = 3;');
  const patch = formatUnifiedPatch('src/a.ts', 'dist/a.js', diff);
  assert.ok(patch.startsWith('--- a/src/a.ts\n+++ b/dist/a.js\n@@ -1,2 +1,2 @@'));
  assert.ok(patch.includes('\n-const y = 2;'));
  assert.ok(patch.includes('\n+const y = 3;'));
  assert.ok(patch.includes('\n const x = 1;'));
});

