/**
 * Valdevra Cross-Platform Compiler (cpc)
 * Zero-mandatory-dependency core contracts and type definitions.
 */

export type SupportStatus =
  | 'Production Ready'
  | 'Supported'
  | 'Experimental'
  | 'Planned'
  | 'Unsupported';

export type ImplementationStrategy = 'managed' | 'adapter' | 'hybrid';

export type ExecutionModel =
  | 'JavaScript Runtime'
  | 'Browser / Node.js'
  | 'PHP CLI / PHP-FPM'
  | 'CPython'
  | 'JVM'
  | '.NET CLR / AOT'
  | 'Native Executable'
  | 'Native / WebAssembly'
  | 'Ruby Runtime'
  | 'JVM / Kotlin Native'
  | 'Native Platform Toolchains'
  | 'Dart Runtime / AOT / Flutter'
  | 'Native Machine Code'
  | 'BEAM VM'
  | 'Lua VM'
  | 'Perl Runtime'
  | 'R Runtime'
  | 'Web Document / Data'
  | 'Unsupported';

export type TargetOS =
  | 'web'
  | 'windows'
  | 'linux'
  | 'macos'
  | 'android'
  | 'ios'
  | 'wasm';

export type TargetArch = 'js' | 'x64' | 'arm64' | 'wasm32' | 'jvm' | 'clr' | 'beam' | 'script' | 'unknown';

export type AppProfile =
  | 'web-app'
  | 'backend-service'
  | 'desktop-app'
  | 'mobile-app'
  | 'native-cli'
  | 'shared-library'
  | 'wasm-module'
  | 'container-app';

export type DiagnosticSeverity = 'error' | 'warning' | 'info' | 'hint';

export type DiagnosticCategory =
  | 'syntax'
  | 'semantic'
  | 'type'
  | 'import'
  | 'accessibility'
  | 'seo'
  | 'compatibility'
  | 'toolchain'
  | 'optimization'
  | 'security';

export interface SourceLocation {
  file: string;
  line: number;
  column: number;
  endLine?: number;
  endColumn?: number;
}

export interface Diagnostic {
  code: string;
  severity: DiagnosticSeverity;
  category: DiagnosticCategory;
  message: string;
  explanation?: string;
  suggestion?: string;
  location?: SourceLocation;
}

export interface LanguageDefinition {
  id: string;
  name: string;
  isWebFrontendOnly?: boolean;
  index: number; // 1..20 for required languages; 0 for HTML/CSS/JSON
  versions: string[];
  extensions: string[];
  executionModel: ExecutionModel;
  strategy: ImplementationStrategy;
  backend: string;
  runtime: string;
  toolchain: string;
  toolchainBinary?: string;
  outputArtifacts: string[];
  primaryStatus: SupportStatus;
  debugSupport: string;
  packageManager: string;
  limitations: string[];
  semanticGuarantees: string[];
}

export interface PlatformCompatibility {
  languageId: string;
  os: TargetOS;
  status: SupportStatus;
  arch: TargetArch[];
  abi: string;
  backend: string;
  runtime: string;
  requiredSdk: string;
  requiredToolchain: string;
  artifactFormat: string;
  reason: string;
  alternative?: string;
}

export interface TargetDefinition {
  id: string;
  os: TargetOS;
  arch: TargetArch;
  label: string;
  abi: string;
  artifacts: string[];
  requiredSdks: string[];
  description: string;
}

export interface VuirNode {
  id: string;
  kind:
    | 'Module'
    | 'Import'
    | 'Export'
    | 'Function'
    | 'Class'
    | 'Interface'
    | 'Trait'
    | 'Namespace'
    | 'Variable'
    | 'Rule'
    | 'Element'
    | 'DataEntry'
    | 'Statement'
    | 'Expression'
    | 'Literal'
    | 'Return'
    | 'DeadCode';
  name: string;
  typeAnnotation?: string;
  value?: string;
  location: SourceLocation;
  meta?: Record<string, string | number | boolean>;
  children?: VuirNode[];
}

export interface VuirModule {
  vuirVersion: '1.0.0';
  sourceFile: string;
  language: string;
  languageVersion: string;
  target: string;
  strategy: ImplementationStrategy;
  backend: string;
  dependencies: string[];
  exports: string[];
  nodes: VuirNode[];
  metadata: {
    preserveSemantics: boolean;
    loweringNote: string;
    nodeCount: number;
    optimizedPasses: string[];
  };
}

export interface ModuleGraphEdge {
  from: string;
  to: string;
  specifier: string;
  resolved: boolean;
  isDynamic?: boolean;
}

export interface ModuleGraph {
  files: string[];
  edges: ModuleGraphEdge[];
  cycles: string[][];
  unresolved: ModuleGraphEdge[];
}

export interface SourceMapSummary {
  version: 3;
  file: string;
  sources: string[];
  mappingsCount: number;
  lineMappings: Array<{ generatedLine: number; sourceLine: number; symbol?: string }>;
}

export interface ArtifactManifest {
  manifestVersion: '1.0.0';
  projectName: string;
  buildId: string;
  compilerVersion: string;
  timestamp: string;
  language: string;
  languageVersion: string;
  backend: string;
  toolchain: string;
  targetId: string;
  targetOs: TargetOS;
  targetArch: TargetArch;
  abi: string;
  profile: AppProfile;
  runtimeRequirement: string;
  sdkRequirement: string;
  artifactFormat: string;
  outputFile: string;
  optimized: boolean;
  inputBytes: number;
  outputBytes: number;
  sha256: string;
  digestAlgorithm?: 'fnv1a-256' | 'sha256';
  signingStatus: 'unsigned' | 'required-for-distribution';
  status: SupportStatus;
  reproducible: boolean;
  dependencies: string[];
}

export interface CompilationRequest {
  source: string;
  fileName: string;
  languageId: string;
  targetId: string;
  optimize: boolean;
  profile?: AppProfile;
  projectName?: string;
}

export interface CompilationResult {
  ok: boolean;
  durationMs: number;
  language: LanguageDefinition;
  target: TargetDefinition;
  compatibility: PlatformCompatibility;
  outputCode: string;
  outputFile: string;
  vuir: VuirModule;
  diagnostics: Diagnostic[];
  sourceMap?: SourceMapSummary;
  manifest: ArtifactManifest;
  optimizationReport: {
    applied: boolean;
    passes: string[];
    inputBytes: number;
    outputBytes: number;
    nodesBefore: number;
    nodesAfter: number;
    deadCodeRemoved: number;
    constantsFolded: number;
  };
  nativeExecutionNote?: string;
}

export interface ExportPlanStep {
  order: number;
  phase: string;
  command: string;
  tool: string;
  description: string;
  status: 'ready' | 'requires-toolchain' | 'blocked';
}

export interface ExportPlan {
  valid: boolean;
  projectName: string;
  languageId: string;
  target: TargetDefinition;
  profile: AppProfile;
  compatibility: PlatformCompatibility;
  steps: ExportPlanStep[];
  warnings: Diagnostic[];
  manifest: ArtifactManifest;
  summary: string;
}

export interface ToolchainProbeSpec {
  id: string;
  name: string;
  binary: string;
  args: string[];
  languages: string[];
  classification: 'core-bundled' | 'external-toolchain' | 'optional-sdk';
  note: string;
}

export interface ToolchainStatus {
  id: string;
  name: string;
  binary: string;
  available: boolean;
  version: string | null;
  path: string | null;
  languages: string[];
  classification: 'core-bundled' | 'external-toolchain' | 'optional-sdk';
  note: string;
}

export interface InteropContract {
  id: string;
  from: string;
  to: string;
  mechanism: 'C ABI / FFI' | 'JNI' | 'JVM Interop' | 'WebAssembly' | 'JS Interop' | '.NET Interop' | 'BEAM Port / NIF' | 'HTTP / RPC';
  callingConvention: string;
  memoryOwnership: string;
  errorPropagation: string;
  status: SupportStatus;
  notes: string;
}

export interface PluginDescriptor {
  id: string;
  name: string;
  version: string;
  kind: 'frontend' | 'backend' | 'optimizer' | 'adapter' | 'target';
  permissions: string[];
  sandboxed: boolean;
  status: 'active' | 'optional' | 'not-installed';
  description: string;
}

export interface CliCommandOutput {
  command: string;
  exitCode: number;
  lines: string[];
  json?: unknown;
}

export interface BackendDescriptor {
  id: string;
  name: string;
  strategy: ImplementationStrategy;
  sourceLanguages: string[];
  languageVersions: string[];
  targetOs: TargetOS[];
  outputFormats: string[];
  runtimeRequirement: string;
  sdkRequirements: string[];
  toolchain: string;
  toolchainBinary?: string;
  architectures: TargetArch[];
  abis: string[];
  optimizationFeatures: string[];
  debugSupport: string;
  crossCompilation: boolean;
  limitations: string[];
}
