import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createCompiler, runCliCommand, type PluginDescriptor } from './index';

function makePlugin(overrides?: Partial<PluginDescriptor>): PluginDescriptor {
  return {
    id: 'custom.demo-pass',
    name: 'Demo Optimizer Pass',
    version: '1.2.3',
    kind: 'optimizer',
    permissions: ['ir:read', 'ir:transform'],
    sandboxed: true,
    status: 'active',
    description: 'Sample sandboxed optimizer pass for unit tests.',
    ...overrides,
  };
}

describe('createCompiler programmatic session API', () => {
  it('exposes catalog listings and capability-based backend selection', () => {
    const compiler = createCompiler({ projectName: 'session-test' });
    assert.equal(compiler.projectName, 'session-test');
    assert.equal(compiler.vuirVersion, '1.0.0');
    assert.equal(compiler.listLanguages().length, 23);
    assert.equal(compiler.listTargets().length, 10);
    assert.equal(compiler.listBackends().length, 23);
    assert.equal(compiler.listInteropContracts().length, 8);

    const interopAll = runCliCommand('cpc interop --json');
    assert.equal(interopAll.exitCode, 0);
    assert.equal((interopAll.json as { count: number }).count, 8);

    const interopRust = runCliCommand('cpc interop --language rust --json');
    assert.equal(interopRust.exitCode, 0);
    assert.ok((interopRust.json as { count: number }).count >= 2);

    const tsWeb = compiler.selectBackend('typescript', 'web');
    assert.ok(tsWeb.backend);
    assert.equal(tsWeb.ok, true);

    const unknown = compiler.selectBackend('brainfuck', 'web');
    assert.equal(unknown.backend, undefined);
    assert.equal(unknown.ok, false);

    const phpIos = compiler.selectBackend('php', 'ios-arm64');
    assert.equal(phpIos.ok, false);
  });

  it('caches repeated compilations and invalidates by filename', () => {
    const compiler = createCompiler({ maxCacheEntries: 8 });
    const req = {
      source: 'export function add(a: number, b: number): number { return a + b; }',
      fileName: 'src/math.ts',
      languageId: 'typescript',
      targetId: 'web',
      optimize: true,
    };

    const r1 = compiler.compile(req);
    assert.equal(r1.ok, true);
    assert.equal(r1.manifest.projectName, 'valdevra-workspace');
    assert.equal(compiler.stats().misses, 1);
    assert.equal(compiler.stats().hits, 0);
    assert.equal(compiler.stats().entries, 1);

    const r2 = compiler.compile(req);
    assert.equal(r2.outputCode, r1.outputCode);
    assert.equal(compiler.stats().hits, 1);

    const removed = compiler.invalidate('src/math.ts');
    assert.equal(removed, 1);
    assert.equal(compiler.stats().entries, 0);
  });

  it('supports compileAsync and rejects pre-aborted AbortSignal', async () => {
    const compiler = createCompiler();
    const req = {
      source: 'export const x: number = 42;',
      fileName: 'src/answer.ts',
      languageId: 'typescript',
      targetId: 'web',
      optimize: false,
    };

    const okRes = await compiler.compileAsync(req);
    assert.equal(okRes.ok, true);

    const aborted = new AbortController();
    aborted.abort();

    assert.throws(
      () => compiler.compile(req, { signal: aborted.signal }),
      (err: unknown) => err instanceof Error && err.name === 'AbortError'
    );

    await assert.rejects(
      () => compiler.compileAsync(req, { signal: aborted.signal }),
      (err: unknown) => err instanceof Error && err.name === 'AbortError'
    );
  });

  it('bundles web projects through the shared session cache and honors AbortSignal', () => {
    const compiler = createCompiler();
    const files = [
      {
        id: 'index',
        fileName: 'index.html',
        languageId: 'html',
        content: '<!doctype html><html><body><script type="module" src="./main.ts"></script></body></html>',
      },
      {
        id: 'main',
        fileName: 'main.ts',
        languageId: 'typescript',
        content: 'export const greeting: string = "hello"; console.log(greeting);',
      },
    ];

    const b1 = compiler.bundle(files, { entryFile: 'main.ts', optimize: true });
    assert.equal(b1.ok, true);
    const missesAfterFirst = compiler.stats().misses;
    assert.ok(missesAfterFirst >= 1);

    const b2 = compiler.bundle(files, { entryFile: 'main.ts', optimize: true });
    assert.equal(b2.ok, true);
    assert.ok(compiler.stats().hits >= 1);

    const aborted = new AbortController();
    aborted.abort();
    assert.throws(
      () => compiler.bundle(files, { signal: aborted.signal }),
      (err: unknown) => err instanceof Error && err.name === 'AbortError'
    );
  });

  it('inherits default projectName in exportPlan', () => {
    const compiler = createCompiler({ projectName: 'my-cpc-app' });
    const plan = compiler.exportPlan({
      languageId: 'typescript',
      targetId: 'web',
      profile: 'web-app',
    });
    assert.equal(plan.valid, true);
    assert.equal(plan.projectName, 'my-cpc-app');
  });

  it('enforces sandboxed plugin manifest validation, registration, and removal', () => {
    const compiler = createCompiler();
    const baseCount = compiler.listPlugins().length;

    const valid = compiler.registerPlugin(makePlugin());
    assert.equal(valid.ok, true);
    assert.equal(compiler.listPlugins().length, baseCount + 1);
    assert.equal(compiler.stats().pluginCount, baseCount + 1);

    // Reject duplicate ID
    const dup = compiler.registerPlugin(makePlugin());
    assert.equal(dup.ok, false);
    assert.match(dup.error ?? '', /already registered/);

    // Reject invalid semver
    const badSemver = compiler.registerPlugin(makePlugin({ id: 'custom.bad-ver', version: 'v1.0' }));
    assert.equal(badSemver.ok, false);
    assert.match(badSemver.error ?? '', /semver/);

    // Reject unsandboxed plugin
    const unsandboxed = compiler.registerPlugin(makePlugin({ id: 'custom.unsafe', sandboxed: false }));
    assert.equal(unsandboxed.ok, false);
    assert.match(unsandboxed.error ?? '', /sandboxed: true/);

    // Reject forbidden unrestricted permissions
    const wildcard = compiler.registerPlugin(makePlugin({ id: 'custom.wild', permissions: ['*'] }));
    assert.equal(wildcard.ok, false);
    assert.match(wildcard.error ?? '', /forbidden/);

    const rootWrite = compiler.registerPlugin(makePlugin({ id: 'custom.root', permissions: ['fs:write:root'] }));
    assert.equal(rootWrite.ok, false);
    assert.match(rootWrite.error ?? '', /forbidden/);

    // Unregister
    assert.equal(compiler.unregisterPlugin('custom.demo-pass'), true);
    assert.equal(compiler.unregisterPlugin('custom.demo-pass'), false);
    assert.equal(compiler.listPlugins().length, baseCount);
  });

  it('clears cache and plugins on dispose and rejects further calls', () => {
    const compiler = createCompiler({ plugins: [makePlugin()] });
    compiler.compile({
      source: 'export const n: number = 1;',
      fileName: 'src/n.ts',
      languageId: 'typescript',
      targetId: 'web',
      optimize: false,
    });
    assert.ok(compiler.stats().entries > 0);

    compiler.dispose();
    assert.equal(compiler.stats().disposed, true);
    assert.equal(compiler.stats().entries, 0);

    assert.throws(() =>
      compiler.compile({
        source: 'export const n: number = 2;',
        fileName: 'src/n.ts',
        languageId: 'typescript',
        targetId: 'web',
        optimize: false,
      })
    );
  });
});
