import test from 'node:test';
import assert from 'node:assert/strict';
import { bundleWebProject } from './bundler';
import { createCompilationCache } from './pipeline';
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

test('web bundler preserves aliased named imports as local bindings', () => {
  const bundle = bundleWebProject([
    {
      id: 'app',
      fileName: 'src/app.ts',
      languageId: 'typescript',
      content: `import { computeValue as calc } from './lib.js';\nexport function createSummary(n: string) { return { name: n, bytes: calc() }; }\nexport function renderBanner(s: { name: string; bytes: number }) { return s.name + ':' + s.bytes; }\n`,
    },
    {
      id: 'lib',
      fileName: 'src/lib.ts',
      languageId: 'typescript',
      content: `export function computeValue(): number { return 64; }\n`,
    },
  ]);
  assert.equal(bundle.ok, true);
  assert.ok(bundle.bundledJs.includes('const calc = computeValue;'));
  assert.ok(bundle.treeShaking.usedExports.includes('computeValue'));
});

test('web bundler marks exports as used when imported via namespace wildcard', () => {
  const bundle = bundleWebProject([
    {
      id: 'app',
      fileName: 'src/app.ts',
      languageId: 'typescript',
      content: `import * as lib from './lib.js';\nexport const run = () => lib;\n`,
    },
    {
      id: 'lib',
      fileName: 'src/lib.ts',
      languageId: 'typescript',
      content: `export function alpha() { return 1; }\nexport function beta() { return 2; }\n`,
    },
  ]);
  assert.equal(bundle.ok, true);
  assert.deepEqual(bundle.treeShaking.unusedExports, []);
  assert.ok(bundle.treeShaking.usedExports.includes('alpha'));
  assert.ok(bundle.treeShaking.usedExports.includes('beta'));
});

test('web bundler ignores inline type-only import specifiers while preserving runtime aliases', () => {
  const bundle = bundleWebProject([
    {
      id: 'app',
      fileName: 'src/app.ts',
      languageId: 'typescript',
      content: `import { type Foo as FooAlias, helper as runHelper } from './lib.js';\nexport const out = runHelper();\n`,
    },
    {
      id: 'lib',
      fileName: 'src/lib.ts',
      languageId: 'typescript',
      content: `export interface Foo { id: string; }\nexport function helper() { return 7; }\nexport function unusedHelper() { return 8; }\n`,
    },
  ]);
  assert.equal(bundle.ok, true);
  assert.ok(bundle.bundledJs.includes('const runHelper = helper;'));
  assert.ok(!bundle.bundledJs.includes('const FooAlias ='));
  assert.deepEqual(bundle.treeShaking.usedExports, ['helper']);
  assert.deepEqual(bundle.treeShaking.unusedExports, ['unusedHelper']);
});

test('web bundler orders CSS topologically, strips resolved local @import, and keeps external @import', () => {
  const bundle = bundleWebProject(
    [
      {
        id: 'app',
        fileName: 'src/app.ts',
        languageId: 'typescript',
        content: `export const ok = true;\n`,
      },
      {
        id: 'styles',
        fileName: 'public/styles.css',
        languageId: 'css',
        content: [
          '@import "./tokens.css";',
          '@import url("https://fonts.example/a.css");',
          '/* @import "./tokens.css"; */',
          'body { color: var(--fg); }',
        ].join('\n'),
      },
      {
        id: 'tokens',
        fileName: 'public/tokens.css',
        languageId: 'css',
        content: ':root { --fg: #0f172a; }',
      },
    ],
    { optimize: false },
  );
  assert.equal(bundle.ok, true);
  const tokensIdx = bundle.bundledCss.indexOf('--fg: #0f172a');
  const bodyIdx = bundle.bundledCss.indexOf('color: var(--fg)');
  assert.ok(tokensIdx >= 0 && bodyIdx > tokensIdx, 'Expected tokens.css before styles.css rules');
  assert.ok(
    !bundle.bundledCss.replace(/\/\*[\s\S]*?\*\//g, '').includes('./tokens.css'),
    'Expected resolved local @import to be stripped',
  );
  assert.ok(
    bundle.bundledCss.includes('/* @import "./tokens.css"; */'),
    'Expected commented @import to be preserved when unoptimized',
  );
  assert.ok(
    bundle.bundledCss.includes('https://fonts.example/a.css'),
    'Expected external @import to be preserved',
  );
});

test('web bundler strips barrel re-exports and local export lists and escapes </style> in HTML', () => {
  const bundle = bundleWebProject(
    [
      {
        id: 'app',
        fileName: 'src/app.ts',
        languageId: 'typescript',
        content: [
          "import { runHelper } from './index.js';",
          'const localVal = runHelper();',
          'export { localVal };',
        ].join('\n'),
      },
      {
        id: 'barrel',
        fileName: 'src/index.ts',
        languageId: 'typescript',
        content: [
          "export { type Foo, helper as runHelper } from './lib.js';",
          "export * from './extra.js';",
        ].join('\n'),
      },
      {
        id: 'lib',
        fileName: 'src/lib.ts',
        languageId: 'typescript',
        content: 'export interface Foo { n: number }\nexport function helper() { return 9; }\n',
      },
      {
        id: 'extra',
        fileName: 'src/extra.ts',
        languageId: 'typescript',
        content: 'export const extraFlag = true;\n',
      },
      {
        id: 'styles',
        fileName: 'public/styles.css',
        languageId: 'css',
        content: 'a::after { content: "</style><script>bad()</script>"; }',
      },
      {
        id: 'html',
        fileName: 'public/index.html',
        languageId: 'html',
        content: '<!doctype html><HTML><HEAD><TITLE>Up</TITLE></HEAD><BODY><MAIN></MAIN></BODY></HTML>',
      },
    ],
    { optimize: false },
  );
  assert.equal(bundle.ok, true);
  assert.ok(bundle.bundledJs.includes('const runHelper = helper;'));
  assert.ok(!/\bexport\b/.test(bundle.bundledJs), `Unexpected export keyword left in bundle:\n${bundle.bundledJs}`);
  assert.ok(bundle.bundleHtml.includes('<\\/style>'));
  assert.ok(!bundle.bundleHtml.includes('"</style><script>bad()'));
  assert.ok(bundle.bundleHtml.includes('<style>'));
  assert.ok(bundle.bundleHtml.includes('</HEAD>'));
  assert.ok(bundle.bundleHtml.includes('</BODY>'));
});

test('web bundler reuses incremental CompilationCache across rebuilds', () => {
  const files = SAMPLE_FILES.filter((s) => s.group === 'web-project').map((s) => ({
    id: s.id,
    fileName: s.fileName,
    languageId: s.languageId,
    content: s.content,
  }));
  const cache = createCompilationCache();
  const first = bundleWebProject(files, { optimize: true, cache });
  const statsAfterFirst = cache.stats();
  assert.equal(first.ok, true);
  assert.equal(statsAfterFirst.hits, 0);
  assert.ok(statsAfterFirst.misses >= 4);

  const second = bundleWebProject(files, { optimize: true, cache });
  const statsAfterSecond = cache.stats();
  assert.equal(second.hashedJsFile, first.hashedJsFile);
  assert.equal(statsAfterSecond.hits, statsAfterFirst.misses);
  assert.equal(statsAfterSecond.misses, statsAfterFirst.misses);
});

test('web bundler emits valid v3 VLQ source maps and preserves external CDN tags', () => {
  const bundle = bundleWebProject([
    {
      id: 'app',
      fileName: 'src/app.ts',
      languageId: 'typescript',
      content: 'export const answer: number = 40 + 2;\nexport const label = "ok";\n',
    },
    {
      id: 'html',
      fileName: 'public/index.html',
      languageId: 'html',
      content: [
        '<!doctype html><html lang="en"><head><title>SM</title>',
        '<link rel="stylesheet" href="./styles.css">',
        '<link href="https://cdn.example/ui.css" rel="stylesheet">',
        '</head><body><main></main>',
        '<script src="./app.js">\n</script>',
        '<script src="https://cdn.example/analytics.js"></script>',
        '</body></html>',
      ].join('\n'),
    },
  ]);
  assert.equal(bundle.ok, true);
  assert.equal(bundle.hashedSourceMapFile, `${bundle.hashedJsFile}.map`);
  assert.ok(bundle.assets.some((a) => a.emittedPath === bundle.hashedSourceMapFile && a.kind === 'data'));
  const map = JSON.parse(bundle.sourceMapJson) as {
    version: number;
    sources: string[];
    sourcesContent: string[];
    mappings: string;
    file: string;
  };
  assert.equal(map.version, 3);
  assert.ok(map.sources.includes('src/app.ts'));
  assert.equal(map.sources.length, map.sourcesContent.length);
  assert.ok(map.mappings.includes('A'), 'Expected non-empty VLQ line mappings');
  assert.ok(!bundle.bundleHtml.includes('href="./styles.css"'));
  assert.ok(!bundle.bundleHtml.includes('src="./app.js"'));
  assert.ok(bundle.bundleHtml.includes('https://cdn.example/ui.css'));
  assert.ok(bundle.bundleHtml.includes('https://cdn.example/analytics.js'));
});

test('web bundler maps VLQ source lines accurately, preserves export strings and local aliases, and avoids JSON collisions', () => {
  const decodeFirstVlq = (seg: string): number[] => {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    const out: number[] = [];
    let i = 0;
    while (i < seg.length) {
      let result = 0;
      let shift = 0;
      let cont = true;
      while (cont) {
        const digit = chars.indexOf(seg[i++]);
        cont = (digit & 32) !== 0;
        result |= (digit & 31) << shift;
        shift += 5;
      }
      const neg = (result & 1) === 1;
      out.push(neg ? -(result >> 1) : result >> 1);
    }
    return out;
  };

  const bundle = bundleWebProject([
    {
      id: 'app',
      fileName: 'src/app.ts',
      languageId: 'typescript',
      content: [
        'export interface Unused {',
        '  id: number;',
        '}',
        'const base = 10;',
        'export { base as total };',
        'export const msg = "do not strip export default here";',
      ].join('\n'),
    },
    {
      id: 'j1',
      fileName: 'src/a/config.json',
      languageId: 'json',
      content: '{"a":1}',
    },
    {
      id: 'j2',
      fileName: 'src/b/config.json',
      languageId: 'json',
      content: '{"b":2}',
    },
  ]);
  assert.equal(bundle.ok, true);
  assert.ok(bundle.bundledJs.includes('const total = base;'));
  assert.ok(bundle.bundledJs.includes('"do not strip export default here"'));
  assert.ok(bundle.assets.some((a) => a.emittedPath === 'dist/src/a/config.json'));
  assert.ok(bundle.assets.some((a) => a.emittedPath === 'dist/src/b/config.json'));

  const map = JSON.parse(bundle.sourceMapJson) as { mappings: string };
  const lines = map.mappings.split(';');
  // Emitted line 0 is banner, line 1 is `const total = base;`, line 2 is `const base = 10;` (source line index 3)
  let origLine = 0;
  let foundBaseLine = -1;
  const emittedLines = bundle.bundledJs.split('\n');
  for (let i = 0; i < lines.length; i++) {
    if (!lines[i]) continue;
    const fields = decodeFirstVlq(lines[i]);
    origLine += fields[2];
    if (emittedLines[i]?.trim() === 'const base = 10;') {
      foundBaseLine = origLine;
    }
  }
  assert.equal(foundBaseLine, 3, `Expected const base = 10 to map to source line index 3, got ${foundBaseLine}`);
});

test('web bundler exposes resolved dynamic import() targets in dynamicChunks', () => {
  const bundle = bundleWebProject([
    {
      id: 'app',
      fileName: 'src/app.ts',
      languageId: 'typescript',
      content: [
        "import { boot } from './boot';",
        "export const run = () => boot() && import('./lazy');",
      ].join('\n'),
    },
    {
      id: 'boot',
      fileName: 'src/boot.ts',
      languageId: 'typescript',
      content: 'export const boot = () => true;\n',
    },
    {
      id: 'lazy',
      fileName: 'src/lazy.ts',
      languageId: 'typescript',
      content: 'export const loaded = 42;\n',
    },
  ]);
  assert.equal(bundle.ok, true);
  assert.deepEqual(bundle.dynamicChunks, ['src/lazy.ts']);
});

test('web bundler ignores fake imports/wildcards in comments, strings, and type imports and preserves CSS @import strings', () => {
  const bundle = bundleWebProject([
    {
      id: 'app',
      fileName: 'src/app.ts',
      languageId: 'typescript',
      content: [
        "import { used } from './helpers';",
        "import type { unused } from './helpers';",
        '// import * as all from "./helpers";',
        '/* import { unused } from "./helpers"; */',
        'export const doc = "import * as star from \'./helpers\'";',
        'export const tpl = `import { unused } from "./helpers";`;',
        'export const out = used();',
        'export type U = unused;',
      ].join('\n'),
    },
    {
      id: 'helpers',
      fileName: 'src/helpers.ts',
      languageId: 'typescript',
      content: [
        'export const used = () => 1;',
        'export const unused = () => 2;',
      ].join('\n'),
    },
    {
      id: 'tokens',
      fileName: 'public/tokens.css',
      languageId: 'css',
      content: ':root { --brand: #1d4ed8; }\n',
    },
    {
      id: 'styles',
      fileName: 'public/styles.css',
      languageId: 'css',
      content: [
        "@import './tokens.css';",
        ".doc::after { content: \"@import './tokens.css';\"; }",
      ].join('\n'),
    },
  ]);

  assert.equal(bundle.ok, true);
  assert.deepEqual(bundle.treeShaking.usedExports, ['used']);
  assert.deepEqual(bundle.treeShaking.unusedExports, ['unused']);
  assert.ok(bundle.diagnostics.some((d) => d.code === 'OPT-TREE'));
  assert.ok(bundle.bundledCss.includes('content:"@import \'./tokens.css\';"'), bundle.bundledCss);
  assert.ok(!bundle.bundledCss.startsWith('@import'));
});

