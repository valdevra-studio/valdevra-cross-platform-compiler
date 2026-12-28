/**
 * Valdevra Distribution Signing & Provenance Provider Plan (Phase 5).
 *
 * Declares explicit platform signing tools, required credential environment
 * names (never secrets), and argv-only command templates without fabricating
 * certificates or claiming unsigned development builds are signed.
 *
 * Zero third-party dependencies. Strictly acyclic.
 */

import { getTargetById } from './registry';
import type { TargetOS, ToolchainStatus } from './types';

export type SigningProviderId =
  | 'apple-codesign'
  | 'android-apksigner'
  | 'windows-signtool'
  | 'sigstore-cosign'
  | 'unsigned-web';

export interface SigningProviderSpec {
  id: SigningProviderId;
  name: string;
  osTargets: TargetOS[];
  binary: string | null;
  requiredForDistribution: boolean;
  credentialEnvVars: string[];
  installHint: string;
  argvTemplate: (artifactPath: string) => string[];
}

export interface SigningPlanResult {
  targetId: string;
  targetOs: TargetOS | 'unknown';
  signingStatus: 'unsigned' | 'required-for-distribution';
  provider: SigningProviderId | null;
  status: 'unsigned-dev-allowed' | 'requires-signing-tool' | 'requires-credentials' | 'ready-to-sign' | 'unknown-target';
  binary: string | null;
  toolAvailable: boolean;
  requiredEnvVars: string[];
  missingEnvVars: string[];
  argvPreview: string[];
  installHint?: string;
  note: string;
}

export const SIGNING_PROVIDERS: SigningProviderSpec[] = [
  {
    id: 'apple-codesign',
    name: 'Apple codesign + notarytool',
    osTargets: ['macos', 'ios'],
    binary: 'codesign',
    requiredForDistribution: true,
    credentialEnvVars: ['APPLE_SIGNING_IDENTITY', 'APPLE_TEAM_ID'],
    installHint: 'Requires macOS with Xcode Command Line Tools and an Apple Developer certificate.',
    argvTemplate: (artifact) => ['--force', '--options', 'runtime', '--sign', '<APPLE_SIGNING_IDENTITY>', artifact],
  },
  {
    id: 'android-apksigner',
    name: 'Android apksigner',
    osTargets: ['android'],
    binary: 'apksigner',
    requiredForDistribution: true,
    credentialEnvVars: ['ANDROID_KEYSTORE_PATH', 'ANDROID_KEYSTORE_ALIAS'],
    installHint: 'Install Android SDK Build-Tools (apksigner) and provide a release keystore.',
    argvTemplate: (artifact) => [
      'sign',
      '--ks',
      '<ANDROID_KEYSTORE_PATH>',
      '--ks-key-alias',
      '<ANDROID_KEYSTORE_ALIAS>',
      artifact,
    ],
  },
  {
    id: 'windows-signtool',
    name: 'Windows Authenticode signtool',
    osTargets: ['windows'],
    binary: 'signtool',
    requiredForDistribution: false,
    credentialEnvVars: ['WINDOWS_CERT_PATH'],
    installHint: 'Install Windows SDK Signing Tools (signtool.exe) or osslsigncode on Linux.',
    argvTemplate: (artifact) => ['sign', '/fd', 'SHA256', '/f', '<WINDOWS_CERT_PATH>', artifact],
  },
  {
    id: 'sigstore-cosign',
    name: 'Sigstore cosign (optional detached signature)',
    osTargets: ['linux', 'wasm'],
    binary: 'cosign',
    requiredForDistribution: false,
    credentialEnvVars: [],
    installHint: 'Optional: install cosign (https://docs.sigstore.dev) for keyless release provenance.',
    argvTemplate: (artifact) => ['sign-blob', '--bundle', `${artifact}.sigstore.json`, artifact],
  },
  {
    id: 'unsigned-web',
    name: 'Web Subresource Integrity (unsigned bundle)',
    osTargets: ['web'],
    binary: null,
    requiredForDistribution: false,
    credentialEnvVars: [],
    installHint: 'Web bundles rely on HTTPS delivery and SHA-256 manifest checksums.',
    argvTemplate: () => [],
  },
];

export function evaluateSigningPlan(params: {
  targetId: string;
  artifactPath?: string;
  availableToolchains?: ToolchainStatus[];
  presentEnvVars?: string[];
  requireReleaseSigning?: boolean;
}): SigningPlanResult {
  const target = getTargetById(params.targetId);
  if (!target) {
    return {
      targetId: params.targetId,
      targetOs: 'unknown',
      signingStatus: 'unsigned',
      provider: null,
      status: 'unknown-target',
      binary: null,
      toolAvailable: false,
      requiredEnvVars: [],
      missingEnvVars: [],
      argvPreview: [],
      note: `Unknown target "${params.targetId}".`,
    };
  }

  const provider = SIGNING_PROVIDERS.find((p) => p.osTargets.includes(target.os)) ?? SIGNING_PROVIDERS[3];
  const artifact = params.artifactPath ?? `dist/${target.id}-artifact`;
  const signingStatus: 'unsigned' | 'required-for-distribution' = provider.requiredForDistribution
    ? 'required-for-distribution'
    : 'unsigned';

  const presentEnv = new Set(params.presentEnvVars ?? []);
  const missingEnvVars = provider.credentialEnvVars.filter((k) => !presentEnv.has(k));
  const toolAvailable =
    provider.binary === null ||
    Boolean(params.availableToolchains?.some((t) => t.binary === provider.binary && t.available));

  const requireSigning = provider.requiredForDistribution || Boolean(params.requireReleaseSigning);

  if (!requireSigning || provider.binary === null) {
    return {
      targetId: target.id,
      targetOs: target.os,
      signingStatus,
      provider: provider.id,
      status: 'unsigned-dev-allowed',
      binary: provider.binary,
      toolAvailable,
      requiredEnvVars: [...provider.credentialEnvVars],
      missingEnvVars,
      argvPreview: provider.argvTemplate(artifact),
      installHint: provider.installHint,
      note:
        provider.binary === null
          ? 'Unsigned web bundle allowed; verify integrity using host SHA-256 manifest checksums.'
          : `Unsigned development build allowed for ${target.label}. Optional release signing uses ${provider.name}.`,
    };
  }

  if (!toolAvailable) {
    return {
      targetId: target.id,
      targetOs: target.os,
      signingStatus,
      provider: provider.id,
      status: 'requires-signing-tool',
      binary: provider.binary,
      toolAvailable: false,
      requiredEnvVars: [...provider.credentialEnvVars],
      missingEnvVars,
      argvPreview: provider.argvTemplate(artifact),
      installHint: provider.installHint,
      note: `${target.label} distribution signing requires "${provider.binary}", which is not detected on this host.`,
    };
  }

  if (missingEnvVars.length > 0) {
    return {
      targetId: target.id,
      targetOs: target.os,
      signingStatus,
      provider: provider.id,
      status: 'requires-credentials',
      binary: provider.binary,
      toolAvailable: true,
      requiredEnvVars: [...provider.credentialEnvVars],
      missingEnvVars,
      argvPreview: provider.argvTemplate(artifact),
      installHint: provider.installHint,
      note: `Signing tool "${provider.binary}" is available, but missing credential env var(s): ${missingEnvVars.join(', ')}.`,
    };
  }

  return {
    targetId: target.id,
    targetOs: target.os,
    signingStatus,
    provider: provider.id,
    status: 'ready-to-sign',
    binary: provider.binary,
    toolAvailable: true,
    requiredEnvVars: [...provider.credentialEnvVars],
    missingEnvVars: [],
    argvPreview: provider.argvTemplate(artifact),
    installHint: provider.installHint,
    note: `Ready to sign ${target.label} artifact using ${provider.name}.`,
  };
}
