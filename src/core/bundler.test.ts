import test from 'node:test';
import assert from 'node:assert/strict';
import { bundleWebProject } from './bundler';
import { SAMPLE_FILES } from './samples';

test('web bundler resolves multi-file project, emits content-hashed assets, and injects runtime output', () => {
  const webFiles = SAMPLE_FILES.filter((s) => s.group === 'web-project').map((s) => ({
    id: s.id,
    fileName: s.fileName,
    languageId: s.languageId,
    content: s.content,
  }));

  const bundle = bundleWebProject(webFiles, { entryFile: 'src/app.ts', optimize: true });
  assert.equal(bundle.ok, true);
  assert.match(bundle.hashedJsFile, /^dist\/assets\/app\.[0-9a-f]{8}\.js$/);
  assert.match(bundle.hashedCssFile, /^dist\/assets\/styles\.[0-9a-f]{8}\.css$/);
  assert.ok(bundle.bundledJs.includes('function formatBytes'));
  assert.ok(bundle.bundledJs.includes('function createSummary'));
  assert.ok(!bundle.bundledJs.includes('interface BuildSummary'));
  assert.ok(bundle.bundledJs.includes('= 384'));
  assert.ok(bundle.bundleHtml.includes('<style>'));
  assert.ok(bundle.bundleHtml.includes('<script>'));
  assert.ok(bundle.treeShaking.usedExports.includes('formatBytes'));
  assert.ok(bundle.treeShaking.unusedExports.includes('computeChecksumLabel'));
  assert.equal(bundle.graph.unresolved.length, 0);
  assert.equal(bundle.graph.cycles.length, 0);
  assert.ok(bundle.bundleHtml.includes("source: 'valdevra-preview'"));
  assert.ok(bundle.bundleHtml.includes('Executed createSummary()'));
});

test('web bundler catches circular dependencies and reports BND-CYCLE error', () => {
  const bundle = bundleWebProject([
    { id: 'a', fileName: 'src/a.ts', languageId: 'typescript', content: `import { b } from './b.js';\nexport const a = 1;` },
    { id: 'b', fileName: 'src/b.ts', languageId: 'typescript', content: `import { a } from './a.js';\nexport const b = 2;` },
  ]);
  assert.equal(bundle.ok, false);
  assert.ok(bundle.diagnostics.some((d) => d.code === 'BND-CYCLE'));
});

test('web bundler emits deterministic hashes for identical inputs', () => {
  const files = SAMPLE_FILES.filter((s) => s.group === 'web-project').map((s) => ({
    id: s.id,
    fileName: s.fileName,
    languageId: s.languageId,
    content: s.content,
  }));
  const first = bundleWebProject(files, { optimize: true });
  const second = bundleWebProject(files, { optimize: true });
  assert.equal(first.hashedJsFile, second.hashedJsFile);
  assert.equal(first.hashedCssFile, second.hashedCssFile);
});

test('web bundler safely escapes </script> and $-tokens and preserves primary config JSON', () => {
  const bundle = bundleWebProject([
    {
      id: 'app',
      fileName: 'src/app.ts',
      languageId: 'typescript',
      content: `export const marker = "</script>$&";\nexport function createSummary(name) { return { name, bytes: 10 }; }\nexport function renderBanner(s) { return s.name; }\n`,
    },
    {
      id: 'cfg',
      fileName: 'cpc.config.json',
      languageId: 'json',
      content: '{"name":"primary-app"}',
    },
    {
      id: 'extra',
      fileName: 'data/extra.json',
      languageId: 'json',
      content: '{"name":"other-data"}',
    },
    {
      id: 'html',
      fileName: 'public/index.html',
      languageId: 'html',
      content: '<!doctype html><html lang="en"><head><title>T</title></head><body><main></main></body></html>',
    },
  ]);
  assert.equal(bundle.ok, true);
  assert.ok(bundle.bundleHtml.includes('<\\/script>'));
  assert.ok(bundle.bundleHtml.includes('$&'));
  assert.ok(bundle.bundleHtml.includes('primary-app'));
  assert.ok(!bundle.bundleHtml.includes('createSummary("other-data"'));
});

test('web bundler orders scripts topologically and escapes fallback HTML without </body>', () => {
  const bundle = bundleWebProject([
    {
      id: 'app',
      fileName: 'src/app.ts',
      languageId: 'typescript',
      content: `import { aVal } from './a.js';\nexport function createSummary(n) { return { name: n, bytes: aVal }; }\nexport function renderBanner(s) { return s.name; }\n`,
    },
    {
      id: 'a',
      fileName: 'src/a.ts',
      languageId: 'typescript',
      content: `import { zBase } from './z.js';\nexport const aVal = zBase + 1;\nexport const marker = "</script>";\n`,
    },
    {
      id: 'z',
      fileName: 'src/z.ts',
      languageId: 'typescript',
      content: `export const zBase = 41;\n`,
    },
    {
      id: 'html',
      fileName: 'public/index.html',
      languageId: 'html',
      content: '<main><h1>Minimal</h1></main>',
    },
  ]);
  const zIdx = bundle.bundledJs.indexOf('/* Module: src/z.ts */');
  const aIdx = bundle.bundledJs.indexOf('/* Module: src/a.ts */');
  const appIdx = bundle.bundledJs.indexOf('/* Module: src/app.ts */');
  assert.ok(zIdx >= 0 && aIdx > zIdx && appIdx > aIdx, 'Expected z.ts before a.ts before app.ts');
  assert.ok(bundle.bundleHtml.includes('<\\/script>'));
  assert.ok(!bundle.bundleHtml.includes('"</script>"'));
});
