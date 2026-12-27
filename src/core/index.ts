/**
 * Valdevra Cross-Platform Compiler — Public Programmatic API
 * Zero-mandatory-third-party-runtime-dependency core entrypoint.
 * Independent from Valdevra.js and browser UI frameworks.
 */

export {
  BACKENDS,
  COMPILER_VERSION,
  INTEROP_CONTRACTS,
  LANGUAGES,
  PLUGINS,
  PROGRAMMING_LANGUAGES,
  TARGET_OS_LIST,
  TARGETS,
  TOOLCHAIN_SPECS,
  WEB_FRONTENDS,
  getCompatibility,
  getLanguageById,
  getTargetById,
  selectBackend,
} from './registry';

export {
  createCompiler,
  type CompilerInstance,
  type CompilerOptions,
  type PluginRegistrationResult,
} from './compiler';

export {
  buildModuleGraph,
  compileSource,
  createCompilationCache,
  createExportPlan,
  deterministicDigest,
  runCliCommand,
  type CompilationCache,
} from './pipeline';

export {
  countVuirNodes,
  deserializeVuir,
  optimizeVuir,
  serializeVuir,
  validateVuir,
  type VuirOptimizeResult,
} from './vuir';

export {
  bundleWebProject,
  type BundleAsset,
  type WebBundleResult,
  type WorkspaceFile as BundleWorkspaceFile,
} from './bundler';

export {
  computeLineDiff,
  formatUnifiedPatch,
  type DiffLine,
  type DiffLineKind,
  type DiffResult,
} from './diff';

export {
  evaluateReleaseGates,
  generateSbom,
  type BuildHistoryEntry,
  type CycloneDxSbom,
  type ReleaseGateCheck,
  type SbomComponent,
} from './sbom';

export {
  buildProjectConfigJson,
  createStarterContent,
  defaultTargetForLanguage,
  exportWorkspaceSnapshot,
  groupForLanguage,
  inferLanguageFromFileName,
  normalizeWorkspacePath,
  parseWorkspaceSnapshot,
  validateWorkspaceFileName,
  type ParsedSnapshotResult,
  type WorkspaceFile,
  type WorkspaceSnapshot,
} from './workspace';

export type {
  AppProfile,
  ArtifactManifest,
  BackendDescriptor,
  CliCommandOutput,
  CompilationRequest,
  CompilationResult,
  Diagnostic,
  DiagnosticCategory,
  DiagnosticSeverity,
  ExecutionModel,
  ExportPlan,
  ExportPlanStep,
  ImplementationStrategy,
  InteropContract,
  LanguageDefinition,
  ModuleGraph,
  ModuleGraphEdge,
  PlatformCompatibility,
  PluginDescriptor,
  SourceLocation,
  SourceMapSummary,
  SupportStatus,
  TargetArch,
  TargetDefinition,
  TargetOS,
  ToolchainProbeSpec,
  ToolchainStatus,
  VuirModule,
  VuirNode,
} from './types';
