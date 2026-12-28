import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PROGRAMMING_LANGUAGES,
  TARGETS,
  WEB_FRONTENDS,
  getCompatibility,
} from './registry';
import {
  buildModuleGraph,
  compileSource,
  createExportPlan,
  deterministicDigest,
  runCliCommand,
} from './pipeline';
import { deserializeVuir, optimizeVuir, serializeVuir } from './vuir';
import * as CoreApi from './index';

test('registry exposes exactly 20 required programming languages and separate web frontends', () => {
  assert.equal(PROGRAMMING_LANGUAGES.length, 20);
  assert.equal(WEB_FRONTENDS.length, 3);
  const osSet = new Set(TARGETS.map((t) => t.os));
  for (const requiredOs of ['web', 'windows', 'linux', 'macos', 'android', 'ios', 'wasm']) {
    assert.ok(osSet.has(requiredOs as never), `Missing target OS: ${requiredOs}`);
  }
  const ktJava = CoreApi.INTEROP_CONTRACTS.find((c) => c.id === 'kotlin-java');
  assert.equal(ktJava?.mechanism, 'JVM Interop');
});

test('compatibility matrix rejects unsupported language/platform combinations honestly', () => {
  const phpIos = getCompatibility('php', 'ios');
  assert.equal(phpIos.status, 'Unsupported');
  assert.ok(phpIos.alternative && phpIos.alternative.length > 0);

  const tsWeb = getCompatibility('typescript', 'web');
  assert.equal(tsWeb.status, 'Production Ready');

  const rustLinux = getCompatibility('rust', 'linux');
  assert.equal(rustLinux.status, 'Experimental');

  const cLinux = getCompatibility('c', 'linux');
  assert.equal(cLinux.status, 'Supported');
});

test('TypeScript frontend strips types, folds constants, and produces valid VUIR + manifest', () => {
  const source = `
import { util } from './util.js';
export interface Config {
  name: string;
}
export function calc(x: number): number {
  const offset = 10 + 15;
  return x + offset;
}
`;
  const result = compileSource({
    source,
    fileName: 'src/calc.ts',
    languageId: 'typescript',
    targetId: 'web',
    optimize: true,
  });
  assert.equal(result.ok, true);
  assert.ok(!result.outputCode.includes('interface Config'));
  assert.ok(result.outputCode.includes('= 25'));
  assert.equal(result.vuir.vuirVersion, '1.0.0');
  assert.ok(result.manifest.sha256.length === 64);

  const roundTrip = deserializeVuir(serializeVuir(result.vuir));
  assert.equal(roundTrip.diagnostics.filter((d) => d.severity === 'error').length, 0);
  assert.equal(roundTrip.module?.language, 'typescript');
});

test('VUIR optimizer removes unreachable nodes after Return and folds constants', () => {
  const { vuir, constantsFolded, deadCodeRemoved } = optimizeVuir({
    vuirVersion: '1.0.0',
    sourceFile: 'test.ts',
    language: 'typescript',
    languageVersion: '5.x',
    target: 'web',
    strategy: 'managed',
    backend: 'test',
    dependencies: [],
    exports: [],
    nodes: [
      { id: '1', kind: 'Variable', name: 'sum', value: '6 * 7', location: { file: 'test.ts', line: 1, column: 1 } },
      { id: '2', kind: 'Return', name: 'sum', location: { file: 'test.ts', line: 2, column: 1 } },
      { id: '3', kind: 'Statement', name: 'unreachable', location: { file: 'test.ts', line: 3, column: 1 } },
    ],
    metadata: { preserveSemantics: true, loweringNote: '', nodeCount: 3, optimizedPasses: [] },
  });
  assert.equal(constantsFolded, 1);
  assert.equal(deadCodeRemoved, 1);
  assert.equal(vuir.nodes[0].value, '42');
  assert.equal(vuir.nodes.length, 2);
});

test('HTML, CSS, JSON, and PHP frontends emit accurate diagnostics', () => {
  const html = compileSource({
    source: '<html><body><img src="a.png"></body></html>',
    fileName: 'index.html',
    languageId: 'html',
    targetId: 'web',
    optimize: false,
  });
  assert.ok(html.diagnostics.some((d) => d.code === 'A11Y-002'));
  assert.ok(html.diagnostics.some((d) => d.code === 'SEO-001'));

  const badJson = compileSource({
    source: '{ "name": "valdevra", }',
    fileName: 'bad.json',
    languageId: 'json',
    targetId: 'web',
    optimize: false,
  });
  assert.equal(badJson.ok, false);
  assert.ok(badJson.diagnostics.some((d) => d.code === 'JSON-001'));

  const dupJson = compileSource({
    source: '{\n  "note": "{a,b}",\n  "nested": { "name": "ok" },\n  "name": "a",\n  "name": "b"\n}',
    fileName: 'dup.json',
    languageId: 'json',
    targetId: 'web',
    optimize: false,
  });
  assert.equal(dupJson.ok, true);
  const dupWarns = dupJson.diagnostics.filter((d) => d.code === 'JSON-002');
  assert.equal(dupWarns.length, 1);
  assert.equal(dupWarns[0]?.location?.line, 5);

  const css = compileSource({
    source: 'body { color: #000; color: #111; }',
    fileName: 'styles.css',
    languageId: 'css',
    targetId: 'web',
    optimize: true,
  });
  assert.ok(css.diagnostics.some((d) => d.code === 'CSS-002'));
  assert.equal(css.outputCode, 'body{color:#000;color:#111}');

  const php = compileSource({
    source: '<?php\nnamespace App;\nclass Health {}\n',
    fileName: 'Health.php',
    languageId: 'php',
    targetId: 'linux-x64',
    optimize: false,
  });
  assert.equal(php.ok, true);
  assert.ok(php.outputCode.includes('<?php'));
  assert.ok(php.vuir.nodes.some((n) => n.kind === 'Class' && n.name === 'Health'));
});

test('module graph detects circular dependencies and resolves parent-dir imports', () => {
  const graph = buildModuleGraph([
    { fileName: 'src/a.ts', content: `import { b } from './b.js';` },
    { fileName: 'src/b.ts', content: `import { a } from './a.js';` },
  ]);
  assert.equal(graph.cycles.length, 1);
  assert.equal(graph.unresolved.length, 0);

  const nested = buildModuleGraph([
    { fileName: 'src/pages/home.ts', content: `import { fmt } from '../utils/format.js';` },
    { fileName: 'src/utils/format.ts', content: `export const fmt = (x: string) => x;` },
  ]);
  assert.equal(nested.unresolved.length, 0);
  assert.equal(nested.edges[0]?.to, 'src/utils/format.ts');
  assert.equal(nested.edges[0]?.resolved, true);
});

test('export planner blocks incompatible targets and hashes deterministically', () => {
  const blocked = createExportPlan({
    projectName: 'demo',
    languageId: 'php',
    targetId: 'ios-arm64',
    profile: 'mobile-app',
  });
  assert.equal(blocked.valid, false);
  assert.ok(blocked.warnings.some((w) => w.code === 'EXP-001'));

  const allowed = createExportPlan({
    projectName: 'demo',
    languageId: 'typescript',
    targetId: 'web',
    profile: 'web-app',
  });
  assert.equal(allowed.valid, true);
  assert.equal(deterministicDigest('abc'), deterministicDigest('abc'));
});

test('cpc CLI executes core commands cleanly', () => {
  const langs = runCliCommand('cpc languages');
  assert.equal(langs.exitCode, 0);
  assert.ok(langs.lines.some((l) => l.includes('Rust')));
  assert.equal((langs.json as { programmingLanguagesCount?: number })?.programmingLanguagesCount, 20);

  const plugins = runCliCommand('cpc plugins');
  assert.equal(plugins.exitCode, 0);
  assert.ok(((plugins.json as { count?: number })?.count ?? 0) >= 1);

  const ver = runCliCommand('cpc --version');
  assert.equal(ver.exitCode, 0);
  assert.equal((ver.json as { vuirVersion?: string })?.vuirVersion, '1.0.0');

  const eqFlag = runCliCommand('cpc inspect --language=rust');
  assert.equal(eqFlag.exitCode, 0);
  assert.equal((eqFlag.json as { id?: string })?.id, 'rust');

  const inferredCheck = runCliCommand('cpc check --target linux-x64', {
    activeFileName: 'native/main.c',
    activeSource: '#include <stdio.h>\nint main(void) { return 0; }\n',
  });
  assert.equal(inferredCheck.exitCode, 0);
  assert.equal((inferredCheck.json as { language?: string })?.language, 'c');

  const bad = runCliCommand('cpc compile --language php --target ios-arm64');
  assert.equal(bad.exitCode, 1);
  assert.ok(bad.lines.some((l) => l.includes('FAILED')));

  const doc = runCliCommand('cpc doctor');
  assert.equal(doc.exitCode, 0);
  assert.equal((doc.json as { zeroMandatoryDeps?: boolean })?.zeroMandatoryDeps, true);

  const sbomCmd = runCliCommand('cpc sbom --language typescript --target web');
  assert.equal(sbomCmd.exitCode, 0);
  assert.equal((sbomCmd.json as { bomFormat?: string; specVersion?: string })?.bomFormat, 'CycloneDX');
  assert.equal((sbomCmd.json as { specVersion?: string })?.specVersion, '1.5');

  const auditFail = runCliCommand('cpc audit --language php --target ios-arm64');
  assert.equal(auditFail.exitCode, 1);
  assert.ok(((auditFail.json as { failed?: number })?.failed ?? 0) >= 1);

  const diffCmd = runCliCommand('cpc diff --language typescript', {
    activeFileName: 'src/sample.ts',
    activeSource: 'export interface Info { id: number; }\nexport const total = 10 + 5;\n',
  });
  assert.equal(diffCmd.exitCode, 0);
  assert.ok(diffCmd.lines.some((l) => l.startsWith('--- a/src/sample.ts')));
  assert.ok(diffCmd.lines.some((l) => l.startsWith('+++ b/dist/sample.js')));
  assert.ok(diffCmd.lines.some((l) => l.includes('const total = 15')));
  assert.ok(((diffCmd.json as { added?: number; removed?: number })?.removed ?? 0) >= 1);

  const inferredDiff = runCliCommand('cpc diff', {
    activeFileName: 'src/styles.css',
    activeSource: 'body {\n  color: #000;\n}\n',
  });
  assert.equal(inferredDiff.exitCode, 0);
  assert.equal((inferredDiff.json as { languageId?: string })?.languageId, 'css');

  const analyzeCmd = runCliCommand('cpc analyze', {
    activeFileName: 'src/math.ts',
    activeSource: '// helper\nexport function add(a: number, b: number): number {\n  return a + b;\n}\n',
  });
  assert.equal(analyzeCmd.exitCode, 0);
  const analyzeJson = analyzeCmd.json as {
    languageId?: string;
    lines?: { total?: number; code?: number; comments?: number; blank?: number };
    zeroMandatoryCoreDeps?: boolean;
  };
  assert.equal(analyzeJson.languageId, 'typescript');
  assert.equal(analyzeJson.lines?.comments, 1);
  assert.equal(analyzeJson.lines?.code, 3);
  assert.equal(analyzeJson.zeroMandatoryCoreDeps, true);

  const cleanCmd = runCliCommand('cpc clean');
  assert.equal(cleanCmd.exitCode, 0);
  assert.equal((cleanCmd.json as { cleared?: boolean })?.cleared, true);
});

test('deserializeVuir handles malformed objects safely and frontends ignore comments', () => {
  const nullRes = deserializeVuir('null');
  assert.equal(nullRes.module, undefined);
  assert.ok(nullRes.diagnostics.some((d) => d.code === 'VUIR-002'));

  const missingNodes = deserializeVuir('{"vuirVersion":"1.0.0","sourceFile":"a.ts","language":"typescript"}');
  assert.equal(missingNodes.module, undefined);
  assert.ok(missingNodes.diagnostics.some((d) => d.code === 'VUIR-002'));

  const badVersion = deserializeVuir('{"vuirVersion":"9.9.9","sourceFile":"a.ts","language":"typescript","nodes":[]}');
  assert.equal(badVersion.module, undefined);
  assert.ok(badVersion.diagnostics.some((d) => d.code === 'VUIR-001'));

  const cssWithComment = compileSource({
    source: '/* Header styles */\n.btn { /* color: red; */ color: #1d4ed8; }',
    fileName: 'src/btn.css',
    languageId: 'css',
    targetId: 'web',
    optimize: true,
  });
  assert.equal(cssWithComment.ok, true);
  assert.equal(cssWithComment.vuir.nodes[0]?.name, '.btn');
  assert.equal(cssWithComment.diagnostics.filter((d) => d.code === 'CSS-001').length, 0);

  const perlWithHashComment = compileSource({
    source: '# unmatched paren ( inside comment\nsub greet { return "ok"; }\n',
    fileName: 'script.pl',
    languageId: 'perl',
    targetId: 'linux-x64',
    optimize: false,
  });
  assert.equal(perlWithHashComment.ok, true);
  assert.equal(perlWithHashComment.diagnostics.filter((d) => d.severity === 'error').length, 0);

  const htmlCommentedImg = compileSource({
    source: '<!doctype html><html lang="en"><head><title>T</title><meta name="description" content="d"></head><body><!-- <img src="old.png"> --></body></html>',
    fileName: 'index.html',
    languageId: 'html',
    targetId: 'web',
    optimize: true,
  });
  assert.equal(htmlCommentedImg.ok, true);
  assert.equal(htmlCommentedImg.diagnostics.filter((d) => d.code === 'A11Y-002').length, 0);

  const cssWithString = compileSource({
    source: '.badge::after { content: "a: b;   c"; }',
    fileName: 'src/badge.css',
    languageId: 'css',
    targetId: 'web',
    optimize: true,
  });
  assert.equal(cssWithString.ok, true);
  assert.equal(cssWithString.diagnostics.filter((d) => d.code === 'CSS-001').length, 0);
  assert.equal(cssWithString.outputCode, '.badge::after{content:"a: b;   c"}');

  const jsonMultiLineErr = compileSource({
    source: '{\n  "ok": true,\n  bad\n}',
    fileName: 'bad.json',
    languageId: 'json',
    targetId: 'web',
    optimize: false,
  });
  assert.equal(jsonMultiLineErr.ok, false);
  const jsonErr = jsonMultiLineErr.diagnostics.find((d) => d.code === 'JSON-001');
  assert.equal(jsonErr?.location?.line, 3);

  const tsClean = compileSource({
    source: 'export const note = "avoid eval() and : any"; // eval() : any\nexport const row = { id: null, meta: undefined };\n',
    fileName: 'src/clean.ts',
    languageId: 'typescript',
    targetId: 'web',
    optimize: false,
  });
  assert.equal(tsClean.diagnostics.filter((d) => d.code === 'SEC-001' || d.code === 'TS-002').length, 0);
  assert.ok(tsClean.outputCode.includes('{ id: null, meta: undefined }'));
  assert.equal(tsClean.sourceMap?.lineMappings[0]?.generatedLine, 2);
});

test('public core API barrel exports working zero-dependency compiler primitives', () => {
  assert.equal(CoreApi.PROGRAMMING_LANGUAGES.length, 20);
  assert.equal(typeof CoreApi.compileSource, 'function');
  assert.equal(typeof CoreApi.bundleWebProject, 'function');
  assert.equal(typeof CoreApi.generateSbom, 'function');
  assert.equal(typeof CoreApi.computeLineDiff, 'function');
  const compiled = CoreApi.compileSource({
    source: 'export const answer = 20 + 22;\n',
    fileName: 'src/answer.ts',
    languageId: 'typescript',
    targetId: 'web',
    optimize: true,
  });
  assert.equal(compiled.ok, true);
  assert.ok(compiled.outputCode.includes('= 42'));
});

test('frontends avoid mutating strings/comments and preserve control-flow boundaries after return', () => {
  const tsStrFold = compileSource({
    source: [
      'export const expr = "x = 2 + 3"; // y = 4 + 5',
      'export function route(kind: string): number {',
      '  switch (kind) {',
      '    case "a":',
      '      return 1;',
      '    case "b":',
      '      return 2;',
      '    default:',
      '      return 0;',
      '  }',
      '}',
    ].join('\n'),
    fileName: 'src/edge.ts',
    languageId: 'typescript',
    targetId: 'web',
    optimize: true,
  });
  assert.equal(tsStrFold.ok, true);
  assert.ok(tsStrFold.outputCode.includes('"x = 2 + 3"'));
  assert.ok(tsStrFold.outputCode.includes('case "b":'));
  assert.ok(tsStrFold.outputCode.includes('default:'));
  assert.equal(tsStrFold.diagnostics.filter((d) => d.code === 'OPT-001').length, 0);

  const phpHashComment = compileSource({
    source: '<?php\n# unmatched paren ( in PHP comment\n#[AllowDynamicProperties]\nclass Ok {}\n',
    fileName: 'src/Ok.php',
    languageId: 'php',
    targetId: 'linux-x64',
    optimize: false,
  });
  assert.equal(phpHashComment.ok, true);
  assert.equal(phpHashComment.diagnostics.filter((d) => d.severity === 'error').length, 0);
});

test('module graph ignores commented imports, derives mobile native extensions, and exposes 24 shared toolchain specs', () => {
  const graph = buildModuleGraph([
    {
      fileName: 'src/a.ts',
      content: '// import { ghost } from "./missing.js";\n/* import { other } from "./nope.js"; */\nexport const ok = 1;\n',
    },
    {
      fileName: 'public/index.html',
      content: '<!doctype html><!-- <script src="./deleted.js"></script> --><html><body></body></html>',
    },
  ]);
  assert.equal(graph.unresolved.length, 0);
  assert.equal(graph.edges.length, 0);

  const cAndroid = createExportPlan({
    projectName: 'valcore',
    languageId: 'c',
    targetId: 'android-arm64',
    profile: 'shared-library',
  });
  assert.equal(cAndroid.manifest.outputFile, 'dist/libvalcore.so');
  assert.equal(cAndroid.manifest.digestAlgorithm, 'fnv1a-256');

  const rustIos = createExportPlan({
    projectName: 'valcore',
    languageId: 'rust',
    targetId: 'ios-arm64',
    profile: 'shared-library',
  });
  assert.equal(rustIos.manifest.outputFile, 'dist/libvalcore.a');

  assert.equal(CoreApi.TOOLCHAIN_SPECS.length, 24);
  assert.ok(CoreApi.TOOLCHAIN_SPECS.some((t) => t.binary === 'gcc'));
  assert.ok(CoreApi.TOOLCHAIN_SPECS.some((t) => t.binary === 'wasm-ld'));
});

test('cpc CLI supports smart default target inference plus create, dev, test, and deploy commands', () => {
  const rustCompile = runCliCommand('cpc compile --language rust');
  assert.equal(rustCompile.exitCode, 0);
  assert.equal((rustCompile.json as { targetId?: string })?.targetId, 'linux-x64');

  const created = runCliCommand('cpc create demo-app --language c');
  assert.equal(created.exitCode, 0);
  assert.equal((created.json as { target?: string; dryRun?: boolean })?.target, 'linux-x64');
  assert.equal((created.json as { dryRun?: boolean })?.dryRun, true);

  const dev = runCliCommand('cpc dev');
  assert.equal(dev.exitCode, 0);
  assert.equal((dev.json as { port?: number })?.port, 3000);

  const tests = runCliCommand('cpc test');
  assert.equal(tests.exitCode, 0);
  assert.ok(((tests.json as { suites?: string[] })?.suites ?? []).length >= 5);

  const deployBlocked = runCliCommand('cpc deploy --language php --target ios-arm64');
  assert.equal(deployBlocked.exitCode, 1);
  assert.equal((deployBlocked.json as { blocked?: boolean })?.blocked, true);
});

test('frontends handle Rust lifetimes, Erlang comments, CSS @import, and PHP require_once/comments accurately', () => {
  const rustLifetimes = compileSource({
    source: "pub fn longest<'a>(x: &'a str, y: &'a str) -> &'a str { if x.len() > y.len() { x } else { y } }\n",
    fileName: 'src/lib.rs',
    languageId: 'rust',
    targetId: 'linux-x64',
    optimize: false,
  });
  assert.equal(rustLifetimes.ok, true);
  assert.equal(rustLifetimes.diagnostics.filter((d) => d.severity === 'error').length, 0);

  const erlangComment = compileSource({
    source: '-module(demo).\n% comment with unmatched paren (\nstatus() -> ok.\n',
    fileName: 'src/demo.erl',
    languageId: 'erlang',
    targetId: 'linux-x64',
    optimize: false,
  });
  assert.equal(erlangComment.ok, true);
  assert.equal(erlangComment.diagnostics.filter((d) => d.severity === 'error').length, 0);

  const cssImport = compileSource({
    source: '@import "./tokens.css";\nbody { color: #0f172a; }\n',
    fileName: 'public/app.css',
    languageId: 'css',
    targetId: 'web',
    optimize: false,
  });
  assert.equal(cssImport.ok, true);
  assert.deepEqual(cssImport.vuir.dependencies, ['./tokens.css']);

  const phpCommentedStrict = compileSource({
    source: "<?php\n// declare(strict_types=1);\nrequire_once 'vendor/autoload.php';\nclass Api {}\n",
    fileName: 'api/Api.php',
    languageId: 'php',
    targetId: 'linux-x64',
    optimize: false,
  });
  assert.equal(phpCommentedStrict.ok, true);
  assert.ok(phpCommentedStrict.diagnostics.some((d) => d.code === 'PHP-002'));
  assert.ok(phpCommentedStrict.vuir.dependencies.includes('vendor/autoload.php'));
});

test('cpc sbom extracts real file dependencies and cpc build reports live bundleSummary', () => {
  const sbomRes = runCliCommand('cpc sbom', {
    activeFileName: 'src/app.ts',
    activeSource: `import { fmt } from './fmt.js';\nexport const out = fmt(1);\n`,
  });
  assert.equal(sbomRes.exitCode, 0);
  const comps = (sbomRes.json as { components?: Array<{ name: string }> })?.components ?? [];
  assert.ok(comps.some((c) => c.name === './fmt.js'));

  const buildRes = runCliCommand('cpc build --optimize', {
    bundleSummary: {
      ok: true,
      entryFile: 'src/app.ts',
      files: 5,
      hashedJsFile: 'dist/assets/app.12345678.js',
      hashedCssFile: 'dist/assets/styles.87654321.css',
      jsBytes: 420,
      cssBytes: 180,
      bundleBytes: 2100,
      durationMs: 3.2,
      usedExports: ['formatBytes'],
      unusedExports: ['computeChecksumLabel'],
      cycles: [],
    },
  });
  assert.equal(buildRes.exitCode, 0);
  assert.ok(buildRes.lines.some((l) => l.includes('dist/assets/app.12345678.js')));
  assert.ok(buildRes.lines.some((l) => l.includes('5 modules bundled')));
});

test('TypeScript enum emits TS-003 warning and interop registry covers .NET and Swift contracts', () => {
  const enumRes = compileSource({
    source: 'export enum Mode {\n  Dev = "dev",\n  Prod = "prod",\n}\nexport const note = "enum Fake {}";\n',
    fileName: 'src/mode.ts',
    languageId: 'typescript',
    targetId: 'web',
    optimize: false,
  });
  const ts003 = enumRes.diagnostics.filter((d) => d.code === 'TS-003');
  assert.equal(ts003.length, 1);
  assert.equal(ts003[0]?.severity, 'warning');
  assert.ok(ts003[0]?.message.includes('Mode'));

  assert.ok(CoreApi.INTEROP_CONTRACTS.some((c) => c.mechanism === '.NET Interop' && c.id === 'csharp-native-pinvoke'));
  assert.ok(CoreApi.INTEROP_CONTRACTS.some((c) => c.mechanism === 'C ABI / FFI' && c.id === 'swift-c-abi'));
});

test('CSS @import stays out of selectors, PHP strips # comments cleanly, and adapter inspector ignores comments', () => {
  const cssRes = compileSource({
    source: '@import "./tokens.css";\nbody { color: #0f172a; }\n',
    fileName: 'public/app.css',
    languageId: 'css',
    targetId: 'web',
    optimize: false,
  });
  const ruleNode = cssRes.vuir.nodes.find((n) => n.kind === 'Rule');
  assert.equal(ruleNode?.name, 'body');

  const phpOpt = compileSource({
    source: '<?php\n# legacy comment\n#[AllowDynamicProperties]\nclass Service {}\n',
    fileName: 'api/Service.php',
    languageId: 'php',
    targetId: 'linux-x64',
    optimize: true,
  });
  assert.ok(!phpOpt.outputCode.includes('# legacy comment'));
  assert.ok(phpOpt.outputCode.includes('#[AllowDynamicProperties]'));

  const rustRes = compileSource({
    source: '// pub fn old_fn() {}\n// use std::fs;\npub async fn fetch_data() -> i32 { 1 }\n',
    fileName: 'src/net.rs',
    languageId: 'rust',
    targetId: 'linux-x64',
    optimize: false,
  });
  assert.deepEqual(rustRes.vuir.exports, ['fetch_data']);
  assert.deepEqual(rustRes.vuir.dependencies, []);
});

test('module graph skips import type cycles, tracks CSS @import and re-exports, and cpc analyze/diff infer target', () => {
  const graph = buildModuleGraph([
    { fileName: 'src/a.ts', content: "import type { B } from './b.js';\nexport { helper } from './c.js';\nexport type A = B;\n" },
    { fileName: 'src/b.ts', content: "import type { A } from './a.js';\nexport type B = { ref?: A };\n" },
    { fileName: 'src/c.ts', content: 'export const helper = 1;\n' },
    { fileName: 'public/app.css', content: '@import "./tokens.css";\nbody { margin: 0; }\n' },
    { fileName: 'public/tokens.css', content: ':root { --fg: #0f172a; }\n' },
  ]);
  assert.equal(graph.cycles.length, 0);
  assert.ok(graph.edges.some((e) => e.from === 'src/a.ts' && e.to === 'src/c.ts' && e.resolved));
  assert.ok(graph.edges.some((e) => e.from === 'public/app.css' && e.to === 'public/tokens.css' && e.resolved));

  const analyzeLua = runCliCommand('cpc analyze --language lua', {
    activeFileName: 'src/demo.lua',
    activeSource: '-- lua comment\nlocal function run()\n  return 1\nend\n',
  });
  assert.equal(analyzeLua.exitCode, 0);
  const analyzeJson = analyzeLua.json as { targetId?: string; lines?: { comments?: number } };
  assert.equal(analyzeJson.targetId, 'linux-x64');
  assert.equal(analyzeJson.lines?.comments, 1);

  const diffRust = runCliCommand('cpc diff --language rust', {
    activeFileName: 'src/lib.rs',
    activeSource: 'pub fn ok() -> i32 { 1 }\n',
  });
  assert.equal(diffRust.exitCode, 0);
  assert.equal((diffRust.json as { targetId?: string })?.targetId, 'linux-x64');
});

test('module graph resolves directory index barrels and .tsx/.mjs extensions', () => {
  const graph = buildModuleGraph([
    {
      fileName: 'src/app.ts',
      content: "import { util } from './utils';\nimport { view } from './card';\nimport { mod } from './helper.mjs';\n",
    },
    { fileName: 'src/utils/index.ts', content: 'export const util = 1;\n' },
    { fileName: 'src/card.tsx', content: 'export const view = 2;\n' },
    { fileName: 'src/helper.mjs', content: 'export const mod = 3;\n' },
  ]);
  assert.equal(graph.unresolved.length, 0);
  assert.ok(graph.edges.some((e) => e.from === 'src/app.ts' && e.to === 'src/utils/index.ts' && e.resolved));
  assert.ok(graph.edges.some((e) => e.from === 'src/app.ts' && e.to === 'src/card.tsx' && e.resolved));
  assert.ok(graph.edges.some((e) => e.from === 'src/app.ts' && e.to === 'src/helper.mjs' && e.resolved));
});

test('CSS minifier preserves descendant pseudo-class combinators and adapter inspector detects async def and multi-modifier signatures', () => {
  const css = compileSource({
    source: '.card :first-child { margin: 0; color: #0f172a; }\n',
    fileName: 'public/cards.css',
    languageId: 'css',
    targetId: 'web',
    optimize: true,
  });
  assert.equal(css.ok, true);
  assert.ok(css.outputCode.includes('.card :first-child{margin:0;color:#0f172a}'), css.outputCode);

  const py = compileSource({
    source: 'async def fetch_item(item_id: int) -> dict:\n    return {"id": item_id}\n',
    fileName: 'src/api.py',
    languageId: 'python',
    targetId: 'linux-x64',
    optimize: false,
  });
  assert.deepEqual(py.vuir.exports, ['fetch_item']);

  const java = compileSource({
    source: 'public final class App {\n    public static void main(String[] args) {}\n}\n',
    fileName: 'src/App.java',
    languageId: 'java',
    targetId: 'linux-x64',
    optimize: false,
  });
  assert.deepEqual(java.vuir.exports, ['main']);
  assert.ok(java.vuir.nodes.some((n) => n.kind === 'Class' && n.name === 'App'));

  const cs = compileSource({
    source: 'public static class Runner {\n    public static void Main() {}\n}\n',
    fileName: 'src/Runner.cs',
    languageId: 'csharp',
    targetId: 'windows-x64',
    optimize: false,
  });
  assert.deepEqual(cs.vuir.exports, ['Main']);
  assert.ok(cs.vuir.nodes.some((n) => n.kind === 'Class' && n.name === 'Runner'));

  const kt = compileSource({
    source: 'data class User(val id: Int)\n',
    fileName: 'src/User.kt',
    languageId: 'kotlin',
    targetId: 'android-arm64',
    optimize: false,
  });
  assert.ok(kt.vuir.nodes.some((n) => n.kind === 'Class' && n.name === 'User'));
});

test('TypeScript stripping preserves string literals and comments, and cpc compile/diff use accurate labels and fallback names', () => {
  const ts = compileSource({
    source: [
      'export const note: string = "status: string, treat as const, ok"; // label: number, x as string;',
      'const a = 2 + 3; const b = 4 * 5;',
    ].join('\n'),
    fileName: 'src/strings.ts',
    languageId: 'typescript',
    targetId: 'web',
    optimize: true,
  });
  assert.equal(ts.ok, true);
  assert.ok(ts.outputCode.includes('"status: string, treat as const, ok"'), ts.outputCode);
  assert.ok(ts.outputCode.includes('// label: number, x as string;'), ts.outputCode);
  assert.ok(ts.outputCode.includes('const a = 5; const b = 20;'), ts.outputCode);

  const cliCompile = runCliCommand('cpc compile --language typescript --target web');
  assert.equal(cliCompile.exitCode, 0);
  assert.ok(cliCompile.lines.some((l) => l.includes('fnv1a-256 ')));

  const cliDiff = runCliCommand('cpc diff --language rust');
  assert.equal(cliDiff.exitCode, 0);
  assert.equal((cliDiff.json as { fromFile?: string })?.fromFile, 'sample.rs');
});

test('compileSource and createExportPlan reject unknown languages/targets without silent fallback', () => {
  const badLang = compileSource({
    source: 'x',
    fileName: 'a.unknown',
    languageId: 'brainf',
    targetId: 'web',
    optimize: false,
  });
  assert.equal(badLang.ok, false);
  assert.ok(badLang.diagnostics.some((d) => d.code === 'LANG-001'));
  assert.equal(badLang.manifest.status, 'Unsupported');
  assert.equal(badLang.manifest.language, 'brainf');

  const badTarget = compileSource({
    source: 'export const x = 1;\n',
    fileName: 'src/a.ts',
    languageId: 'typescript',
    targetId: 'mars-riscv',
    optimize: false,
  });
  assert.equal(badTarget.ok, false);
  assert.ok(badTarget.diagnostics.some((d) => d.code === 'TGT-003'));
  assert.equal(badTarget.manifest.targetId, 'mars-riscv');

  const badPlan = createExportPlan({
    projectName: 'bad-target-test',
    languageId: 'rust',
    targetId: 'mars-riscv',
    profile: 'native-cli',
  });
  assert.equal(badPlan.valid, false);
  assert.ok(badPlan.warnings.some((w) => w.code === 'TGT-003'));
  assert.equal(badPlan.steps[0]?.status, 'blocked');

  const cliBad = runCliCommand('cpc compile --language typescript --target mars-riscv');
  assert.equal(cliBad.exitCode, 1);
  assert.ok(cliBad.lines.some((l) => l.includes('TGT-003')));
  assert.ok(cliBad.lines.some((l) => l.includes('Backend:  None')));
});

test('capability-based BACKENDS registry, selectBackend, cpc backends, and incremental compilation cache work', () => {
  assert.ok(CoreApi.BACKENDS.length >= 23);
  const tsWeb = CoreApi.selectBackend('typescript', 'web');
  assert.equal(tsWeb.ok, true);
  assert.equal(tsWeb.backend?.id, 'backend-typescript');

  const phpIos = CoreApi.selectBackend('php', 'ios-arm64');
  assert.equal(phpIos.ok, false);
  assert.equal(phpIos.compatibility?.status, 'Unsupported');

  const unknownSel = CoreApi.selectBackend('rust', 'unknown-os');
  assert.equal(unknownSel.ok, false);
  assert.match(unknownSel.reason ?? '', /Unknown target/);

  const cliBackends = runCliCommand('cpc backends --language rust');
  assert.equal(cliBackends.exitCode, 0);
  const payload = cliBackends.json as { count?: number; backends?: Array<{ id: string }> };
  assert.equal(payload.count, 1);
  assert.equal(payload.backends?.[0]?.id, 'backend-rust');

  const webBackends = runCliCommand('cpc backends --target web');
  assert.equal(webBackends.exitCode, 0);
  const webPayload = webBackends.json as { count?: number; backends?: Array<{ targetOs: string[] }> };
  assert.ok((webPayload.count ?? 0) >= 5);
  assert.ok((webPayload.backends ?? []).every((b) => b.targetOs.includes('web')));

  const cache = CoreApi.createCompilationCache();
  const req = {
    source: 'export const n: number = 2 + 3;\n',
    fileName: 'src/cache.ts',
    languageId: 'typescript',
    targetId: 'web',
    optimize: true,
  };
  const first = cache.compile(req);
  const second = cache.compile(req);
  assert.equal(first.cacheHit, false);
  assert.equal(second.cacheHit, true);
  assert.deepEqual(cache.stats(), { hits: 1, misses: 1, entries: 1 });
  assert.equal(cache.invalidate('src/cache.ts'), 1);
  const third = cache.compile(req);
  assert.equal(third.cacheHit, false);
  cache.clear();
  assert.deepEqual(cache.stats(), { hits: 0, misses: 0, entries: 0 });

  const bounded = CoreApi.createCompilationCache(2);
  const makeReq = (n: number) => ({ ...req, source: `export const v = ${n};\n` });
  bounded.compile(makeReq(1));
  bounded.compile(makeReq(2));
  assert.equal(bounded.compile(makeReq(1)).cacheHit, true); // refresh 1 so 2 is oldest
  bounded.compile(makeReq(3)); // evicts 2
  assert.equal(bounded.stats().entries, 2);
  assert.equal(bounded.compile(makeReq(1)).cacheHit, true);
  assert.equal(bounded.compile(makeReq(2)).cacheHit, false);
});

test('VUIR validation rejects malformed nodes safely and cpc diff fails on unknown targets', () => {
  const nullNode = CoreApi.deserializeVuir(
    JSON.stringify({ vuirVersion: '1.0.0', sourceFile: 'a.ts', language: 'typescript', nodes: [null] })
  );
  assert.equal(nullNode.module, undefined);
  assert.ok(nullNode.diagnostics.some((d) => d.code === 'VUIR-004' && d.severity === 'error'));

  const badChildren = CoreApi.deserializeVuir(
    JSON.stringify({
      vuirVersion: '1.0.0',
      sourceFile: 'a.ts',
      language: 'typescript',
      nodes: [{ id: 'n1', kind: 'Module', name: 'root', children: 'not-an-array' }],
    })
  );
  assert.equal(badChildren.module, undefined);
  assert.ok(badChildren.diagnostics.some((d) => d.code === 'VUIR-004' && d.severity === 'error'));

  const badDiff = runCliCommand('cpc diff --language typescript --target mars-riscv');
  assert.equal(badDiff.exitCode, 1);
  assert.ok(badDiff.lines.some((l) => l.includes('TGT-003')));
});

test('TypeScript frontend strips multi-line type aliases and ignores braces in interface comments/strings', () => {
  const tsSource = [
    'export interface Config {',
    '  label: string; // example: }',
    '  brace: "{";',
    '}',
    'export type User = {',
    '  id: string;',
    '  role: "admin" | "dev";',
    '};',
    'export type Mode =',
    "  | 'fast'",
    "  | 'safe'",
    'export const ready = true;',
  ].join('\n');
  const res = compileSource({
    source: tsSource,
    fileName: 'src/types.ts',
    languageId: 'typescript',
    targetId: 'web',
    optimize: true,
  });
  assert.equal(res.ok, true);
  assert.ok(!res.outputCode.includes('label: string'));
  assert.ok(!res.outputCode.includes('role:'));
  assert.ok(!res.outputCode.includes("'fast'"));
  assert.ok(res.outputCode.includes('export const ready = true;'));
});

test('adapter inspector requires whitespace after class-like keywords and detects Elixir defp and Erlang modules', () => {
  const py = compileSource({
    source: [
      'className = "btn"',
      'object_id = 42',
      'structure = {}',
      'class RealService:',
      '    def run(self):',
      '        return 1',
    ].join('\n'),
    fileName: 'src/svc.py',
    languageId: 'python',
    targetId: 'linux-x64',
    optimize: false,
  });
  assert.deepEqual(
    py.vuir.nodes.filter((n) => n.kind === 'Class').map((n) => n.name),
    ['RealService'],
  );

  const ex = compileSource({
    source: ['defmodule Worker do', '  def public_fn, do: :ok', '  defp helper, do: 1', 'end'].join('\n'),
    fileName: 'lib/worker.ex',
    languageId: 'elixir',
    targetId: 'linux-x64',
    optimize: false,
  });
  assert.deepEqual(
    ex.vuir.nodes.filter((n) => n.kind === 'Class').map((n) => n.name),
    ['Worker'],
  );
  assert.deepEqual(
    ex.vuir.nodes.filter((n) => n.kind === 'Function').map((n) => n.name),
    ['public_fn', 'helper'],
  );

  const erl = compileSource({
    source: '-module(srv).\n-export([ping/0]).\n',
    fileName: 'src/srv.erl',
    languageId: 'erlang',
    targetId: 'linux-x64',
    optimize: false,
  });
  assert.deepEqual(
    erl.vuir.nodes.filter((n) => n.kind === 'Class').map((n) => n.name),
    ['srv'],
  );
});

test('HTML5 frontend reports empty title, viewport, heading, button, and tabnabbing diagnostics while preserving <pre>', () => {
  const html = [
    '<!doctype html>',
    '<html lang="en">',
    '<head><title>   </title></head>',
    '<body>',
    '  <!-- remove me -->',
    '  <h1>One</h1><h1>Two</h1>',
    '  <a href="https://example.com" target="_blank">Visit</a>',
    '  <button></button>',
    '  <button aria-label="Close"></button>',
    '  <pre><b>a</b> <b>b</b></pre>',
    '</body>',
    '</html>',
  ].join('\n');
  const res = compileSource({
    source: html,
    fileName: 'public/index.html',
    languageId: 'html',
    targetId: 'web',
    optimize: true,
  });
  const codes = new Set(res.diagnostics.map((d) => d.code));
  assert.ok(codes.has('SEO-001'), 'expected empty title SEO-001');
  assert.ok(codes.has('A11Y-003'), 'expected missing viewport A11Y-003');
  assert.ok(codes.has('SEO-004'), 'expected multiple h1 SEO-004');
  assert.ok(codes.has('SEC-002'), 'expected target=_blank SEC-002');
  assert.equal(res.diagnostics.filter((d) => d.code === 'A11Y-004').length, 1, 'expected exactly one unlabeled button');
  assert.ok(res.outputCode.includes('<pre><b>a</b> <b>b</b></pre>'), res.outputCode);
  assert.ok(!res.outputCode.includes('remove me'));

  const js = compileSource({
    source: 'const fn = new Function("return 1");\n',
    fileName: 'src/dyn.js',
    languageId: 'javascript',
    targetId: 'web',
    optimize: false,
  });
  assert.ok(js.diagnostics.some((d) => d.code === 'SEC-001'));
});

test('CSS frontend preserves comment-like sequences inside quoted strings and flags empty rulesets (CSS-003)', () => {
  const css = [
    '/* strip this comment */',
    '.badge::before { content: "/* keep literal */"; color: #0f172a; }',
    '.empty {   }',
  ].join('\n');
  const res = compileSource({
    source: css,
    fileName: 'public/styles.css',
    languageId: 'css',
    targetId: 'web',
    optimize: true,
  });
  assert.equal(res.ok, true);
  assert.ok(!res.outputCode.includes('strip this comment'));
  assert.ok(res.outputCode.includes('content:"/* keep literal */"'), res.outputCode);
  assert.ok(res.diagnostics.some((d) => d.code === 'CSS-003' && d.severity === 'info'));
});

test('PHP frontend ignores declarations inside block comments and strings while preserving attributes and URLs', () => {
  const php = [
    '<?php',
    '/*',
    ' * class FakeCommentClass {}',
    ' * use Fake\\Ignored;',
    ' * function fakeHelper() {}',
    ' */',
    '#[Route("/health")]',
    'class HealthController {',
    '  public string $url = "https://example.com // keep";',
    '  public string $note = "declare(strict_types=1);";',
    '  public function check(): string { return $this->url; }',
    '}',
  ].join('\n');
  const res = compileSource({
    source: php,
    fileName: 'api/HealthController.php',
    languageId: 'php',
    targetId: 'linux-x64',
    optimize: true,
  });
  assert.equal(res.ok, true);
  assert.deepEqual(res.vuir.exports, ['HealthController']);
  assert.deepEqual(res.vuir.dependencies, []);
  assert.ok(res.diagnostics.some((d) => d.code === 'PHP-002'), 'string literal must not satisfy strict_types check');
  assert.ok(!res.outputCode.includes('FakeCommentClass'));
  assert.ok(res.outputCode.includes('#[Route("/health")]'));
  assert.ok(res.outputCode.includes('"https://example.com // keep"'));
});

test('adapter inspector skips unprefixed block comments without breaking on /* inside strings, and graph resolves .jsx/.cts/.cjs', () => {
  const rust = [
    '/*',
    'pub fn fake_comment_fn() {}',
    'use std::env;',
    '*/',
    'pub fn marker() -> &\'static str { "/* not comment" }',
    'pub fn real_after() -> i32 { 7 }',
  ].join('\n');
  const res = compileSource({
    source: rust,
    fileName: 'src/lib.rs',
    languageId: 'rust',
    targetId: 'linux-x64',
    optimize: false,
  });
  assert.equal(res.ok, true);
  assert.deepEqual(res.vuir.exports, ['marker', 'real_after']);
  assert.deepEqual(res.vuir.dependencies, []);

  const graph = buildModuleGraph([
    {
      fileName: 'src/entry.ts',
      content: "import './view';\nimport './cfg';\nimport './legacy';\n",
    },
    { fileName: 'src/view.jsx', content: 'export const View = () => null;\n' },
    { fileName: 'src/cfg.cts', content: 'export const cfg = 1;\n' },
    { fileName: 'src/legacy.cjs', content: 'module.exports = {};\n' },
  ]);
  assert.equal(graph.unresolved.length, 0);
  assert.ok(graph.edges.some((e) => e.to === 'src/view.jsx' && e.resolved));
  assert.ok(graph.edges.some((e) => e.to === 'src/cfg.cts' && e.resolved));
  assert.ok(graph.edges.some((e) => e.to === 'src/legacy.cjs' && e.resolved));
});

test('module graph ignores import syntax inside strings/templates/comments and createExportPlan aligns signing copy', () => {
  const graph = buildModuleGraph([
    {
      fileName: 'src/entry.ts',
      content: [
        'const url = "https://example.com"; // import "./ghost-comment.ts"',
        'const str = "import { a } from \'./ghost-str.ts\'";',
        'const tpl = `export { b } from "./ghost-tpl.ts"; import("./ghost-dyn.ts");`;',
        '/* import("./ghost-block.ts") */',
        'import type {',
        '  OnlyType,',
        '} from "./types-only";',
        'import { real } from "./real";',
        'export const load = () => import("./lazy");',
        'export { url, str, tpl, real };',
        'export type T = OnlyType;',
      ].join('\n'),
    },
    { fileName: 'src/real.ts', content: 'export const real = 1;\n' },
    { fileName: 'src/lazy.ts', content: 'export const lazy = 2;\n' },
    { fileName: 'src/types-only.ts', content: 'export type OnlyType = string;\n' },
    {
      fileName: 'src/styles.css',
      content: [
        '/* @import "./ghost-css-comment.css"; */',
        '.note::after { content: "@import \'./ghost-css-str.css\';"; }',
        '.lit::before { content: "/* @import \'./ghost-css-mixed.css\'; */"; }',
        '@import "./tokens.css";',
      ].join('\n'),
    },
    { fileName: 'src/tokens.css', content: ':root { --fg: #0f172a; }\n' },
  ]);

  assert.equal(graph.unresolved.length, 0);
  const edgeTargets = graph.edges.map((e) => `${e.from}->${e.to}${e.isDynamic ? ':dyn' : ''}`).sort();
  assert.deepEqual(edgeTargets, [
    'src/entry.ts->src/lazy.ts:dyn',
    'src/entry.ts->src/real.ts',
    'src/styles.css->src/tokens.css',
  ]);

  const webPlan = createExportPlan({
    projectName: 'demo',
    languageId: 'typescript',
    targetId: 'web',
    profile: 'web-app',
  });
  assert.equal(webPlan.manifest.signingStatus, 'unsigned');
  assert.match(webPlan.steps[3]?.description ?? '', /unsigned development provenance manifest/);

  const linuxPlan = createExportPlan({
    projectName: 'demo',
    languageId: 'c',
    targetId: 'linux-x64',
    profile: 'native-cli',
  });
  assert.equal(linuxPlan.manifest.signingStatus, 'unsigned');
  assert.match(linuxPlan.steps[3]?.description ?? '', /unsigned development provenance manifest/);

  const iosPlan = createExportPlan({
    projectName: 'demo',
    languageId: 'swift',
    targetId: 'ios-arm64',
    profile: 'mobile-app',
  });
  assert.equal(iosPlan.manifest.signingStatus, 'required-for-distribution');
  assert.match(iosPlan.steps[3]?.description ?? '', /signed provenance manifest/);
});

test('TypeScript frontend skips multi-line block comments and preserves PascalCase object values', () => {
  const ts = [
    '/*',
    ' * import { ghost } from "./ghost";',
    ' * export const fakeExport = 1;',
    ' * const bad: any = eval("x");',
    ' */',
    'export const marker = "/* not a block comment";',
    'export const cfg = { mode: Mode, fallback: DefaultMode };',
    'export const pick = (ok: boolean, user?: User): Record<string, unknown> => (ok ? { user } : { user: DefaultUser });',
    'export const ternary = ok ? active : Fallback;',
  ].join('\n');

  const res = compileSource({
    source: ts,
    fileName: 'src/cfg.ts',
    languageId: 'typescript',
    targetId: 'web',
    optimize: true,
  });

  assert.equal(res.ok, true);
  assert.deepEqual(res.vuir.dependencies, []);
  assert.deepEqual(res.vuir.exports, ['marker', 'cfg', 'pick', 'ternary']);
  assert.equal(res.diagnostics.filter((d) => d.code === 'SEC-001' || d.code === 'TS-002').length, 0);
  assert.ok(!res.outputCode.includes('fakeExport'));
  assert.ok(res.outputCode.includes('{ mode: Mode, fallback: DefaultMode }'), res.outputCode);
  assert.ok(res.outputCode.includes('ok ? active : Fallback'), res.outputCode);
  assert.ok(res.outputCode.includes('(ok, user) =>'), res.outputCode);
  assert.ok(!res.outputCode.includes('Record<string, unknown>'), res.outputCode);
});


