import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { runProjectAudit, scanCoreSources } from './auditor';
import { runCliCommand } from './pipeline';

test('scanCoreSources detects external imports, cycles, host WASM delegation, and placeholders', () => {
  const result = scanCoreSources([
    {
      path: 'src/core/a.ts',
      content: `import { b } from './b';\nimport express from 'express';\n// TODO: clean up\nexport const x = b + 1;\n`,
    },
    {
      path: 'src/core/b.ts',
      content: `import { a } from './a';\nexport const y = WebAssembly.instantiate(new Uint8Array());\nexport const b = a;\n`,
    },
    {
      path: 'src/core/a.test.ts',
      content: `// companion test for a.ts\n`,
    },
  ]);

  assert.equal(result.filesScanned, 2);
  assert.equal(result.testFilesFound, 1);
  assert.equal(result.externalRuntimeImports.length, 1);
  assert.equal(result.externalRuntimeImports[0].specifier, 'express');
  assert.equal(result.circularDependencies.length, 1);
  assert.equal(result.hostWasmDelegations.length, 1);
  assert.equal(result.placeholderMarkers.length, 1);
  assert.deepEqual(result.modulesWithoutTests, ['src/core/b.ts']);
  assert.ok(result.findings.some((f) => f.severity === 'error' && f.category === 'external-dependency'));
  assert.ok(result.findings.some((f) => f.severity === 'error' && f.category === 'circular-dependency'));
  assert.ok(result.findings.some((f) => f.severity === 'error' && f.category === 'host-delegation'));
});

test('real repository src/core passes zero-dependency, acyclic, and zero-delegation audit', () => {
  const coreDir = path.resolve(process.cwd(), 'src/core');
  const files = fs
    .readdirSync(coreDir)
    .filter((f) => f.endsWith('.ts'))
    .map((f) => ({
      path: `src/core/${f}`,
      content: fs.readFileSync(path.join(coreDir, f), 'utf8'),
    }));

  const report = runProjectAudit({ coreFiles: files });
  assert.equal(report.methodology, 'evidence-based');
  assert.equal(report.coreThirdPartyRuntimeDeps, 0);
  assert.equal(report.policyCompliantCore, true);
  assert.ok(report.sourceScan !== null);
  assert.equal(report.sourceScan!.externalRuntimeImports.length, 0);
  assert.equal(report.sourceScan!.circularDependencies.length, 0);
  assert.equal(report.sourceScan!.hostWasmDelegations.length, 0);
  assert.equal(report.sourceScan!.valdevraJsCouplings.length, 0);
  assert.equal(report.languageSummary.total, 20);
  assert.equal(report.languageSummary.withNativeFrontendParser, 20);
  assert.ok(report.overallCompletionPercent > 0 && report.overallCompletionPercent <= 100);
  assert.notEqual(report.releaseReadiness, 'blocked');
});

test('cpc audit --repo emits evidence-based report and cpc test lists auditor.test.ts', () => {
  const auditCmd = runCliCommand('cpc audit --repo');
  assert.equal(auditCmd.exitCode, 0);
  assert.ok(auditCmd.lines.some((l) => l.includes('evidence-based completion')));
  assert.equal((auditCmd.json as { methodology?: string })?.methodology, 'evidence-based');

  const testCmd = runCliCommand('cpc test');
  assert.equal(testCmd.exitCode, 0);
  assert.ok(testCmd.lines.join('\n').includes('auditor'));
});
