import test from 'node:test';
import assert from 'node:assert/strict';
import { auditProvenancePolicy, BOOTSTRAP_DEPENDENCIES, COMPONENT_PROVENANCE_REGISTER } from './provenance';
import { runCliCommand } from './pipeline';

test('provenance register tracks all 14 mandatory internal engines with zero core 3P deps', () => {
  assert.equal(COMPONENT_PROVENANCE_REGISTER.length, 14);
  assert.ok(BOOTSTRAP_DEPENDENCIES.length >= 3);
  for (const engine of COMPONENT_PROVENANCE_REGISTER) {
    assert.equal(engine.author, 'Valdevra Studio');
    assert.equal(engine.ownership, 'valdevra-owned');
    assert.ok(engine.sourceFiles.length > 0);
    assert.ok(engine.verificationSuites.length > 0);
    assert.ok(engine.limitations.length > 0);
  }

  const report = auditProvenancePolicy();
  assert.equal(report.coreThirdPartyRuntimeDependencies, 0);
  assert.equal(report.policyCompliantCore, true);
  assert.ok(report.honestGaps.length >= 4);
  assert.ok(report.statusBreakdown.implemented >= 3);
  assert.ok(report.statusBreakdown.partial >= 4);
});

test('cpc provenance, cpc ir, cpc native, and cpc wasm-run execute through internal engines', () => {
  const prov = runCliCommand('cpc provenance');
  assert.equal(prov.exitCode, 0);
  assert.equal((prov.json as { coreThirdPartyRuntimeDependencies?: number })?.coreThirdPartyRuntimeDependencies, 0);

  const irVmir = runCliCommand('cpc ir --layer vmir --arch arm64');
  assert.equal(irVmir.exitCode, 0);
  assert.equal((irVmir.json as { abi?: string })?.abi, 'aapcs64');

  const nat = runCliCommand('cpc native --arch x86-64 --format elf64');
  assert.equal(nat.exitCode, 0);
  assert.equal((nat.json as { format?: string })?.format, 'elf64');

  const wrun = runCliCommand('cpc wasm-run add 19 23');
  assert.equal(wrun.exitCode, 0);
  assert.equal((wrun.json as { value?: number; engine?: string })?.value, 42);
  assert.equal((wrun.json as { engine?: string })?.engine, 'valdevra-internal-wasm-interpreter');
});
