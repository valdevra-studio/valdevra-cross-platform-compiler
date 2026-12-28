/**
 * Valdevra Supply-Chain Security Module
 * Generates CycloneDX 1.5-compatible SBOM JSON and evaluates deterministic
 * release gate checks without any third-party runtime dependencies.
 */

import { COMPILER_VERSION, getLanguageById } from './registry';
import { deterministicDigest } from './digest';
import type { ExportPlan, ToolchainStatus } from './types';

export interface SbomComponent {
  type: 'application' | 'library' | 'framework' | 'platform';
  name: string;
  version: string;
  scope: 'required' | 'optional';
  description: string;
  properties: Array<{ name: string; value: string }>;
}

export interface CycloneDxSbom {
  bomFormat: 'CycloneDX';
  specVersion: '1.5';
  serialNumber: string;
  version: 1;
  metadata: {
    timestamp: string;
    tools: Array<{ vendor: string; name: string; version: string }>;
    component: {
      type: 'application';
      name: string;
      version: string;
    };
  };
  components: SbomComponent[];
}

export interface ReleaseGateCheck {
  id: string;
  name: string;
  status: 'pass' | 'warn' | 'fail';
  detail: string;
}

export interface BuildHistoryEntry {
  id: string;
  timestamp: string;
  fileName: string;
  languageId: string;
  targetId: string;
  ok: boolean;
  durationMs: number;
  inputBytes: number;
  outputBytes: number;
  digest: string;
  digestAlgorithm?: 'fnv1a-256' | 'sha256';
  tool: string;
}

export function generateSbom(params: {
  projectName: string;
  languageId: string;
  targetId: string;
  dependencies: string[];
  toolchains?: ToolchainStatus[];
}): CycloneDxSbom {
  const language = getLanguageById(params.languageId);
  const uniqueDeps = Array.from(new Set(params.dependencies.map((d) => d.trim()).filter(Boolean)));
  const digest = deterministicDigest(
    `${params.projectName}|${params.languageId}|${params.targetId}|${uniqueDeps.join(',')}`
  );

  const components: SbomComponent[] = [
    {
      type: 'framework',
      name: '@valdevra/cpc-core',
      version: COMPILER_VERSION,
      scope: 'required',
      description: 'Zero-mandatory-third-party-dependency compiler core and VUIR engine.',
      properties: [
        { name: 'valdevra:classification', value: 'essential-internal' },
        { name: 'valdevra:thirdPartyRuntimeDeps', value: '0' },
        { name: 'valdevra:offlineDigestAlgorithm', value: 'fnv1a-256' },
      ],
    },
  ];

  if (language?.toolchainBinary) {
    const hostTool = params.toolchains?.find((t) => t.binary === language.toolchainBinary);
    components.push({
      type: 'platform',
      name: language.toolchainBinary,
      version: hostTool?.version ?? 'not-detected',
      scope: 'optional',
      description: `External target toolchain adapter for ${language.name}.`,
      properties: [
        { name: 'valdevra:classification', value: 'external-target-toolchain' },
        { name: 'valdevra:availableOnHost', value: String(Boolean(hostTool?.available)) },
      ],
    });
  }

  for (const dep of uniqueDeps) {
    components.push({
      type: 'library',
      name: dep,
      version: 'workspace-resolved',
      scope: 'required',
      description: 'Module dependency discovered during source graph analysis.',
      properties: [{ name: 'valdevra:classification', value: 'application-dependency' }],
    });
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${digest.slice(0, 8)}-${digest.slice(8, 12)}-4${digest.slice(13, 16)}-a${digest.slice(17, 20)}-${digest.slice(20, 32)}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: [
        {
          vendor: 'Valdevra Studio',
          name: 'Valdevra Cross-Platform Compiler (cpc)',
          version: COMPILER_VERSION,
        },
      ],
      component: {
        type: 'application',
        name: params.projectName,
        version: '1.0.0',
      },
    },
    components,
  };
}

export function evaluateReleaseGates(
  plan: ExportPlan,
  toolchains: ToolchainStatus[],
  options?: { coreAuditPassed?: boolean; coreAuditDetail?: string }
): ReleaseGateCheck[] {
  const language = getLanguageById(plan.languageId);
  const hostTool = language?.toolchainBinary
    ? toolchains.find((t) => t.binary === language.toolchainBinary)
    : undefined;
  const requiresExternal = Boolean(language && language.strategy !== 'managed');
  const needsSigning = plan.manifest.signingStatus === 'required-for-distribution';
  const coreAuditPassed = options?.coreAuditPassed ?? true;
  const coreAuditDetail =
    options?.coreAuditDetail ??
    (coreAuditPassed
      ? 'Valdevra Core declares zero mandatory third-party runtime dependencies.'
      : 'Static core dependency audit reported policy violations.');

  return [
    {
      id: 'core-deps',
      name: 'Core Dependency Audit',
      status: coreAuditPassed ? 'pass' : 'fail',
      detail: coreAuditDetail,
    },
    {
      id: 'compat-matrix',
      name: 'Target Compatibility Gate',
      status: plan.valid
        ? plan.compatibility.status === 'Production Ready' || plan.compatibility.status === 'Supported'
          ? 'pass'
          : 'warn'
        : 'fail',
      detail: plan.valid
        ? `${language?.name ?? plan.languageId} → ${plan.target.label} marked ${plan.compatibility.status}.`
        : plan.compatibility.reason,
    },
    {
      id: 'toolchain',
      name: 'Toolchain Verification',
      status: !requiresExternal || hostTool?.available ? 'pass' : 'warn',
      detail: !requiresExternal
        ? 'Handled directly by Valdevra Core managed frontend.'
        : hostTool?.available
        ? `Detected ${hostTool.binary} (${hostTool.version ?? 'installed'}) on host.`
        : `Missing ${language?.toolchain ?? 'required external toolchain'} on this host.`,
    },
    {
      id: 'signing',
      name: 'Distribution Signing',
      status: needsSigning ? 'warn' : 'pass',
      detail: needsSigning
        ? `${plan.target.label} requires platform signing certificates before distribution.`
        : 'Unsigned development artifact allowed for this target.',
    },
    {
      id: 'repro',
      name: 'Reproducible Manifest',
      status: plan.manifest.reproducible && plan.manifest.sha256.length === 64 ? 'pass' : 'fail',
      detail: `Deterministic ${plan.manifest.digestAlgorithm ?? 'fnv1a-256'} digest ${plan.manifest.sha256.slice(0, 12)} recorded (host verification emits SHA-256).`,
    },
  ];
}
