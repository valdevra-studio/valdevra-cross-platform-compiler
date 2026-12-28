import assert from 'node:assert/strict';
import test from 'node:test';
import { createCompiler } from './compiler';
import { inspectProjectEcosystems, isEcosystemManifestFile } from './packages';
import { benchmarkCompiler, buildModuleGraph, runCliCommand } from './pipeline';

test('isEcosystemManifestFile recognizes supported manifests, lockfiles, and .csproj', () => {
  assert.equal(isEcosystemManifestFile('package.json'), true);
  assert.equal(isEcosystemManifestFile('nested/pnpm-lock.yaml'), true);
  assert.equal(isEcosystemManifestFile('Cargo.toml'), true);
  assert.equal(isEcosystemManifestFile('app/Service.csproj'), true);
  assert.equal(isEcosystemManifestFile('src/app.ts'), false);
});

test('inspectProjectEcosystems handles npm lockfile present, missing (PKG-001), and malformed JSON (PKG-002)', () => {
  const locked = inspectProjectEcosystems([
    {
      fileName: 'package.json',
      content: JSON.stringify({
        dependencies: { react: '^19.0.0', express: '^4.21.0' },
        devDependencies: { typescript: '^7.0.0' },
      }),
    },
    { fileName: 'pnpm-lock.yaml', content: '' },
  ]);
  assert.equal(locked.ecosystems.length, 1);
  assert.equal(locked.ecosystems[0].packageManager, 'pnpm');
  assert.equal(locked.ecosystems[0].lockfileStatus, 'present');
  assert.equal(locked.reproducible, true);
  assert.equal(locked.warnings.length, 0);
  assert.deepEqual(locked.allDependencies, ['express', 'react', 'typescript']);

  const unlocked = inspectProjectEcosystems([
    { fileName: 'package.json', content: JSON.stringify({ dependencies: { vite: '^8.0.0' } }) },
  ]);
  assert.equal(unlocked.reproducible, false);
  assert.equal(unlocked.ecosystems[0].lockfileStatus, 'missing');
  assert.ok(unlocked.warnings.some((w) => w.code === 'PKG-001' && w.severity === 'warning'));

  const malformed = inspectProjectEcosystems([{ fileName: 'package.json', content: '{ not json' }]);
  assert.equal(malformed.ecosystems.length, 0);
  assert.ok(malformed.warnings.some((w) => w.code === 'PKG-002' && w.severity === 'error'));
});

test('inspectProjectEcosystems detects Composer, Cargo, Go, Python, Maven, NuGet, Ruby, Hex, Pub, and empty workspace', () => {
  const empty = inspectProjectEcosystems([]);
  assert.equal(empty.ecosystems.length, 0);
  assert.equal(empty.reproducible, true);
  assert.equal(empty.warnings.length, 0);

  const report = inspectProjectEcosystems([
    {
      fileName: 'composer.json',
      content: JSON.stringify({ require: { 'symfony/console': '^7.0' }, 'require-dev': { 'phpunit/phpunit': '^11.0' } }),
    },
    { fileName: 'composer.lock', content: '' },
    {
      fileName: 'Cargo.toml',
      content: '[dependencies]\nserde = "1.0"\n[dev-dependencies]\ninsta = "1.0"\n',
    },
    { fileName: 'Cargo.lock', content: '' },
    {
      fileName: 'go.mod',
      content: 'module example.com/app\nrequire (\n  github.com/pkg/errors v0.9.1\n)\n',
    },
    { fileName: 'go.sum', content: '' },
    { fileName: 'requirements.txt', content: '# comment\nrequests>=2.31\nflask==3.0\n' },
    { fileName: 'uv.lock', content: '' },
    {
      fileName: 'pom.xml',
      content: '<project><dependencies><dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId></dependency></dependencies></project>',
    },
    {
      fileName: 'App.csproj',
      content: '<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>',
    },
    { fileName: 'packages.lock.json', content: '' },
    { fileName: 'Gemfile', content: "gem 'rack'\n" },
    { fileName: 'Gemfile.lock', content: '' },
    { fileName: 'mix.exs', content: 'defp deps, do: [{:jason, "~> 1.4"}]\n' },
    { fileName: 'mix.lock', content: '' },
    {
      fileName: 'pubspec.yaml',
      content: 'name: app\ndependencies:\n  http: ^1.2.0\ndev_dependencies:\n  test: ^1.25.0\n',
    },
    { fileName: 'pubspec.lock', content: '' },
  ]);

  const byId = new Map(report.ecosystems.map((e) => [e.id, e]));
  assert.deepEqual(byId.get('composer')?.dependencies, ['symfony/console']);
  assert.deepEqual(byId.get('composer')?.devDependencies, ['phpunit/phpunit']);
  assert.deepEqual(byId.get('cargo')?.dependencies, ['serde']);
  assert.deepEqual(byId.get('go-modules')?.dependencies, ['github.com/pkg/errors']);
  assert.deepEqual(byId.get('python')?.dependencies, ['flask', 'requests']);
  assert.equal(byId.get('maven')?.lockfileStatus, 'missing');
  assert.deepEqual(byId.get('maven')?.dependencies, ['org.slf4j:slf4j-api']);
  assert.deepEqual(byId.get('nuget')?.dependencies, ['Newtonsoft.Json']);
  assert.deepEqual(byId.get('rubygems')?.dependencies, ['rack']);
  assert.deepEqual(byId.get('hex')?.dependencies, ['jason']);
  assert.deepEqual(byId.get('pub')?.dependencies, ['http']);
  assert.deepEqual(byId.get('pub')?.devDependencies, ['test']);
  assert.equal(report.reproducible, false); // Maven has no lockfile
});

test('inspectProjectEcosystems prefers pyproject.toml over requirements.txt when both are present', () => {
  const report = inspectProjectEcosystems([
    {
      fileName: 'pyproject.toml',
      content: '[tool.poetry.dependencies]\nhttpx = "^0.27"\n',
    },
    { fileName: 'requirements.txt', content: 'requests==2.31\n' },
    { fileName: 'poetry.lock', content: '' },
  ]);
  const py = report.ecosystems.filter((e) => e.id === 'python');
  assert.equal(py.length, 1);
  assert.equal(py[0].manifestFile, 'pyproject.toml');
  assert.equal(py[0].packageManager, 'poetry');
  assert.deepEqual(py[0].dependencies, ['httpx']);
});

test('buildModuleGraph marks dynamic import() edges with isDynamic: true', () => {
  const graph = buildModuleGraph([
    {
      fileName: 'src/app.ts',
      content: "import { helper } from './helper';\nexport async function load() { return import('./lazy'); }\n",
    },
    {
      fileName: 'src/helper.ts',
      content: 'export const helper = 1;\n',
    },
    {
      fileName: 'src/lazy.ts',
      content: 'export const lazy = 2;\n',
    },
  ]);

  const staticEdge = graph.edges.find((e) => e.specifier === './helper');
  const dynamicEdge = graph.edges.find((e) => e.specifier === './lazy');
  assert.ok(staticEdge);
  assert.ok(dynamicEdge);
  assert.equal(staticEdge.isDynamic, undefined);
  assert.equal(dynamicEdge.isDynamic, true);
});

test('benchmarkCompiler returns ordered live timings and rejects unknown languages', () => {
  const report = benchmarkCompiler({ languageId: 'typescript', iterations: 5 });
  assert.equal(report.ok, true);
  assert.equal(report.entries.length, 1);
  const entry = report.entries[0];
  assert.ok(entry.minMs > 0);
  assert.ok(entry.minMs <= entry.medianMs);
  assert.ok(entry.medianMs <= entry.p95Ms);
  assert.ok(entry.p95Ms <= entry.maxMs);
  assert.ok(entry.bytesPerMs > 0);

  const bad = benchmarkCompiler({ languageId: 'nonexistent-lang' });
  assert.equal(bad.ok, false);
  assert.match(bad.error ?? '', /Unknown language/i);
});

test('cpc deps, cpc bench, and createCompiler ecosystem/benchmark methods work end-to-end', () => {
  const fallbackDeps = runCliCommand('cpc deps');
  assert.equal(fallbackDeps.exitCode, 0);
  assert.ok(fallbackDeps.lines.some((l) => l.includes('deps --dir .')));

  const compiler = createCompiler({ projectName: 'pkg-test' });
  const eco = compiler.inspectEcosystems([
    { fileName: 'package.json', content: JSON.stringify({ dependencies: { zod: '^3.0.0' } }) },
  ]);
  const depsRes = runCliCommand('cpc deps', { ecosystemReport: eco });
  assert.equal(depsRes.exitCode, 0);
  assert.ok(depsRes.lines.some((l) => l.includes('PKG-001')));

  const benchRes = runCliCommand('cpc bench --language typescript --iterations 4 --json');
  assert.equal(benchRes.exitCode, 0);
  const benchJson = benchRes.json as { ok: boolean; iterations: number; entries: Array<{ languageId: string }> };
  assert.equal(benchJson.ok, true);
  assert.equal(benchJson.iterations, 4);
  assert.equal(benchJson.entries[0].languageId, 'typescript');

  const directBench = compiler.benchmark({ languageId: 'javascript', iterations: 3 });
  assert.equal(directBench.ok, true);
  assert.equal(directBench.entries[0].languageId, 'javascript');

  const testCmd = runCliCommand('cpc test');
  assert.ok((testCmd.json as { suites: string[] }).suites.includes('packages.test.ts'));
  compiler.dispose();
});
