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
  benchmarkCompiler,
  buildModuleGraph,
  compileSource,
  createCompilationCache,
  createExportPlan,
  deterministicDigest,
  runCliCommand,
  type BenchmarkEntry,
  type BenchmarkReport,
  type CompilationCache,
} from './pipeline';

export {
  ECOSYSTEM_FILE_NAMES,
  inspectProjectEcosystems,
  isEcosystemManifestFile,
  type DetectedEcosystem,
  type EcosystemFileInput,
  type EcosystemReport,
} from './packages';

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

export {
  compileVuirToWasm,
  createWasiMemoryHost,
  encodeSignedLeb128,
  encodeUnsignedLeb128,
  executeWasmInternal,
  inspectWasmBinary,
  parseWatSubset,
  validateWasmInternal,
  type WasmCompileResult,
  type WasmExecResult,
  type WasmExportInfo,
  type WasmInspection,
  type WasmLoweredFunction,
  type WasmSectionInfo,
  type WasmValidationReport,
} from './wasm';

export {
  inspectElf64Executable,
  inspectMachO64Executable,
  inspectPe32PlusExecutable,
  linkElf64Executable,
  linkElf64Objects,
  linkExecutable,
  linkMachO64Executable,
  linkPe32PlusExecutable,
  type Elf64ExecutableInspection,
  type Elf64LinkResult,
  type ExecutableFormat,
  type ExecutableLinkResult,
  type MachO64ExecutableInspection,
  type Pe32PlusExecutableInspection,
} from './linker';

export {
  parseLanguageToVlir,
  type MultiLangLowerResult,
  type SupportedFrontendLang,
} from './frontend_parsers';

export {
  VLIR_VERSION,
  countVlirInstructions,
  deserializeVlir,
  lowerVuirToVlir,
  optimizeVlir,
  serializeVlir,
  validateVlir,
  type VlirBasicBlock,
  type VlirBinaryOp,
  type VlirFunction,
  type VlirInstruction,
  type VlirModule,
  type VlirOptimizeResult,
  type VlirParam,
  type VlirType,
} from './vlir';

export {
  ARM64_ALLOCATABLE_REGS_32,
  ARM64_PARAM_REGS_32,
  VMIR_VERSION,
  X86_64_ALLOCATABLE_REGS_32,
  X86_64_PARAM_REGS_32,
  deserializeVmir,
  lowerVlirToVmir,
  serializeVmir,
  validateVmir,
  type VmirAbi,
  type VmirArch,
  type VmirFunction,
  type VmirInstruction,
  type VmirModule,
  type VmirOperand,
} from './vmir';

export {
  emitNativeObject,
  encodeArm64Function,
  encodeArm64FunctionWithRelocs,
  encodeX86_64Function,
  encodeX86_64FunctionWithRelocs,
  inspectNativeObject,
  type Elf64RelocationInfo,
  type EncodedFunction,
  type EncodedFunctionWithRelocs,
  type NativeArch,
  type NativeEmitResult,
  type NativeObjectFormat,
  type NativeObjectInspection,
  type NativeRelocation,
} from './native';

export {
  BOOTSTRAP_DEPENDENCIES,
  COMPONENT_PROVENANCE_REGISTER,
  auditProvenancePolicy,
  type BootstrapDependency,
  type ComponentProvenance,
  type ProvenanceAuditReport,
  type ProvenanceStatus,
} from './provenance';

export {
  runProjectAudit,
  scanCoreSources,
  type AuditFinding,
  type AuditSourceFile,
  type CoreSourceScanResult,
  type EvidenceBreakdownItem,
  type ProjectAuditReport,
} from './auditor';

export {
  TOOLCHAIN_ADAPTERS,
  evaluateAdapterPlan,
  getAdapterById,
  parseCompilerDiagnostics,
  type AdapterArgvParams,
  type AdapterCapability,
  type AdapterExecutionPlan,
  type ToolchainAdapterSpec,
} from './adapters';

export {
  abiExtensionForFormat,
  generateAbiStub,
  sanitizeIdent,
  type AbiFormat,
  type AbiStubResult,
} from './abi';

export {
  SIGNING_PROVIDERS,
  evaluateSigningPlan,
  type SigningPlanResult,
  type SigningProviderId,
  type SigningProviderSpec,
} from './signing';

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
