import test from 'node:test';
import assert from 'node:assert/strict';
import { createExportPlan } from './pipeline';
import { evaluateReleaseGates, generateSbom } from './sbom';

test('generateSbom emits valid CycloneDX 1.5 metadata and zero-dep core component', () => {
  const sbom = generateSbom({
    projectName: 'valdevra-web-starter',
    languageId: 'typescript',
    targetId: 'web',
    dependencies: ['./utils.js'],
  });

  assert.equal(sbom.bomFormat, 'CycloneDX');
  assert.equal(sbom.specVersion, '1.5');
  assert.ok(sbom.components.some((c) => c.name === '@valdevra/cpc-core' && c.scope === 'required'));
  assert.ok(sbom.components.some((c) => c.name === './utils.js'));
  assert.match(sbom.serialNumber, /^urn:uuid:[0-9a-f-]+$/);
});

test('evaluateReleaseGates fails incompatible exports and flags signing requirements', () => {
  const blockedPlan = createExportPlan({
    projectName: 'mobile-check',
    languageId: 'php',
    targetId: 'ios-arm64',
    profile: 'mobile-app',
  });
  const blockedGates = evaluateReleaseGates(blockedPlan, []);
  assert.equal(blockedGates.find((g) => g.id === 'compat-matrix')?.status, 'fail');
  assert.equal(blockedGates.find((g) => g.id === 'signing')?.status, 'warn');

  const webPlan = createExportPlan({
    projectName: 'web-check',
    languageId: 'typescript',
    targetId: 'web',
    profile: 'web-app',
  });
  const webGates = evaluateReleaseGates(webPlan, []);
  assert.equal(webGates.every((g) => g.status === 'pass'), true);

  const failedAuditGates = evaluateReleaseGates(webPlan, [], {
    coreAuditPassed: false,
    coreAuditDetail: 'Audit failed: 1 external runtime import(s) detected in core.',
  });
  const coreGate = failedAuditGates.find((g) => g.id === 'core-deps');
  assert.equal(coreGate?.status, 'fail');
  assert.match(coreGate?.detail ?? '', /external runtime import/);
});

test('generateSbom deduplicates and ignores blank dependencies', () => {
  const sbom = generateSbom({
    projectName: 'dedupe-check',
    languageId: 'typescript',
    targetId: 'web',
    dependencies: ['./utils.js', '  ./utils.js  ', '', '   ', './math.js'],
  });
  const libs = sbom.components.filter((c) => c.type === 'library').map((c) => c.name);
  assert.deepEqual(libs, ['./utils.js', './math.js']);
});

