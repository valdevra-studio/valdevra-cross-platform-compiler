import test from 'node:test';
import assert from 'node:assert/strict';
import { SIGNING_PROVIDERS, evaluateSigningPlan } from './signing';
import { runCliCommand } from './pipeline';

test('SIGNING_PROVIDERS covers Apple, Android, Windows, Linux/WASM, and Web', () => {
  assert.equal(SIGNING_PROVIDERS.length, 5);
  assert.ok(SIGNING_PROVIDERS.some((p) => p.id === 'apple-codesign' && p.requiredForDistribution));
  assert.ok(SIGNING_PROVIDERS.some((p) => p.id === 'android-apksigner' && p.requiredForDistribution));
});

test('evaluateSigningPlan distinguishes unsigned dev, missing tool, missing credentials, and ready-to-sign', () => {
  const web = evaluateSigningPlan({ targetId: 'web' });
  assert.equal(web.status, 'unsigned-dev-allowed');
  assert.equal(web.signingStatus, 'unsigned');

  const linux = evaluateSigningPlan({ targetId: 'linux-x64' });
  assert.equal(linux.status, 'unsigned-dev-allowed');
  assert.equal(linux.provider, 'sigstore-cosign');

  const iosNoTool = evaluateSigningPlan({ targetId: 'ios-arm64', availableToolchains: [] });
  assert.equal(iosNoTool.status, 'requires-signing-tool');
  assert.equal(iosNoTool.signingStatus, 'required-for-distribution');

  const iosWithToolNoCreds = evaluateSigningPlan({
    targetId: 'ios-arm64',
    availableToolchains: [
      { id: 'codesign', name: 'codesign', binary: 'codesign', available: true, version: '15', path: '/usr/bin/codesign', languages: [], classification: 'external-toolchain', note: '' },
    ],
    presentEnvVars: [],
  });
  assert.equal(iosWithToolNoCreds.status, 'requires-credentials');
  assert.deepEqual(iosWithToolNoCreds.missingEnvVars, ['APPLE_SIGNING_IDENTITY', 'APPLE_TEAM_ID']);

  const iosReady = evaluateSigningPlan({
    targetId: 'ios-arm64',
    availableToolchains: [
      { id: 'codesign', name: 'codesign', binary: 'codesign', available: true, version: '15', path: '/usr/bin/codesign', languages: [], classification: 'external-toolchain', note: '' },
    ],
    presentEnvVars: ['APPLE_SIGNING_IDENTITY', 'APPLE_TEAM_ID'],
  });
  assert.equal(iosReady.status, 'ready-to-sign');

  const unknown = evaluateSigningPlan({ targetId: 'mars-os' });
  assert.equal(unknown.status, 'unknown-target');
});

test('cpc signing CLI reports honest signing requirements and cpc test lists signing.test.ts', () => {
  const iosCmd = runCliCommand('cpc signing --target ios-arm64', { toolchains: [] });
  assert.equal(iosCmd.exitCode, 0);
  assert.equal((iosCmd.json as { status?: string })?.status, 'requires-signing-tool');

  const badCmd = runCliCommand('cpc signing --target mars-os');
  assert.equal(badCmd.exitCode, 1);

  const testCmd = runCliCommand('cpc test');
  assert.equal(testCmd.exitCode, 0);
  const suites = (testCmd.json as { suites?: string[] })?.suites ?? [];
  assert.ok(suites.length >= 11);
  assert.ok(suites.includes('signing.test.ts'));
});
