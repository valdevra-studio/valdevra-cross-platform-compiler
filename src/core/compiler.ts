/**
 * Valdevra Unified Programmatic Compiler Session API (Part IX §24 & Part X §25)
 * Zero-dependency facade coordinating compilation, bounded incremental caching,
 * AbortSignal cancellation, capability-based backend selection, web bundling,
 * export planning, and sandboxed plugin registration.
 */

import { generateAbiStub, type AbiFormat, type AbiStubResult } from './abi';
import {
  TOOLCHAIN_ADAPTERS,
  evaluateAdapterPlan,
  type AdapterExecutionPlan,
  type ToolchainAdapterSpec,
} from './adapters';
import { bundleWebProject, type WebBundleResult, type WorkspaceFile as BundleWorkspaceFile } from './bundler';
import {
  inspectProjectEcosystems,
  type EcosystemFileInput,
  type EcosystemReport,
} from './packages';
import { parseLanguageToVlir, type MultiLangLowerResult } from './frontend_parsers';
import { linkElf64Executable, type Elf64LinkResult } from './linker';
import {
  emitNativeObject,
  inspectNativeObject,
  type NativeArch,
  type NativeEmitResult,
  type NativeObjectFormat,
  type NativeObjectInspection,
} from './native';
import { auditProvenancePolicy, type ProvenanceAuditReport } from './provenance';
import { evaluateSigningPlan, type SigningPlanResult } from './signing';
import { lowerVuirToVlir, optimizeVlir, type VlirModule } from './vlir';
import { lowerVlirToVmir, type VmirArch, type VmirModule } from './vmir';
import {
  compileVuirToWasm,
  executeWasmInternal,
  parseWatSubset,
  validateWasmInternal,
  type WasmCompileResult,
  type WasmExecResult,
  type WasmLoweredFunction,
  type WasmValidationReport,
} from './wasm';
import {
  benchmarkCompiler,
  compileSource,
  createCompilationCache,
  createExportPlan,
  type BenchmarkReport,
  type CompilationCache,
} from './pipeline';
import {
  BACKENDS,
  COMPILER_VERSION,
  INTEROP_CONTRACTS,
  LANGUAGES,
  PLUGINS,
  TARGETS,
  selectBackend,
} from './registry';
import type {
  AppProfile,
  BackendDescriptor,
  CompilationRequest,
  CompilationResult,
  ExportPlan,
  InteropContract,
  LanguageDefinition,
  PluginDescriptor,
  TargetDefinition,
  ToolchainStatus,
} from './types';

export interface CompilerOptions {
  projectName?: string;
  maxCacheEntries?: number;
  plugins?: PluginDescriptor[];
}

export interface PluginRegistrationResult {
  ok: boolean;
  plugin?: PluginDescriptor;
  error?: string;
}

export interface CompilerInstance {
  readonly version: string;
  readonly vuirVersion: '1.0.0';
  readonly projectName: string;
  listLanguages(): readonly LanguageDefinition[];
  listTargets(): readonly TargetDefinition[];
  listBackends(): readonly BackendDescriptor[];
  listInteropContracts(): readonly InteropContract[];
  selectBackend(languageId: string, targetId: string): ReturnType<typeof selectBackend>;
  compile(req: CompilationRequest, options?: { signal?: AbortSignal }): CompilationResult;
  compileAsync(req: CompilationRequest, options?: { signal?: AbortSignal }): Promise<CompilationResult>;
  bundle(
    files: BundleWorkspaceFile[],
    options?: { entryFile?: string; optimize?: boolean; signal?: AbortSignal }
  ): WebBundleResult;
  exportPlan(params: {
    languageId: string;
    targetId: string;
    profile: AppProfile;
    projectName?: string;
    availableToolchains?: ToolchainStatus[];
  }): ExportPlan;
  inspectEcosystems(files: EcosystemFileInput[]): EcosystemReport;
  benchmark(options?: { languageId?: string; iterations?: number; optimize?: boolean }): BenchmarkReport;
  listAdapters(): readonly ToolchainAdapterSpec[];
  adapterPlan(params: Parameters<typeof evaluateAdapterPlan>[0]): AdapterExecutionPlan;
  emitWasm(req: CompilationRequest): WasmCompileResult;
  validateWasmInternal(bytes: Uint8Array): WasmValidationReport;
  runWasmInternal(bytes: Uint8Array, exportName: string, args?: number[], options?: { maxSteps?: number; maxCallDepth?: number }): WasmExecResult;
  compileWat(wat: string): { ok: boolean; bytes: Uint8Array; exports: string[]; error?: string };
  lowerToVlir(req: CompilationRequest, options?: { optimize?: boolean }): VlirModule;
  lowerToVmir(req: CompilationRequest, arch: VmirArch, options?: { optimize?: boolean }): VmirModule;
  emitNativeObject(req: CompilationRequest, options: { arch: NativeArch; format: NativeObjectFormat }): NativeEmitResult;
  linkExecutable(req: CompilationRequest, options?: { entryName?: string }): Elf64LinkResult;
  parseToVlir(params: { languageId: string; fileName: string; source: string }): MultiLangLowerResult;
  inspectNativeObject(bytes: Uint8Array): NativeObjectInspection;
  provenanceReport(): ProvenanceAuditReport;
  generateAbi(params: { moduleName: string; functions: WasmLoweredFunction[]; format: AbiFormat; libraryName?: string }): AbiStubResult;
  signingPlan(params: Parameters<typeof evaluateSigningPlan>[0]): SigningPlanResult;
  listPlugins(): PluginDescriptor[];
  registerPlugin(plugin: PluginDescriptor): PluginRegistrationResult;
  unregisterPlugin(pluginId: string): boolean;
  invalidate(fileName: string): number;
  stats(): { hits: number; misses: number; entries: number; pluginCount: number; disposed: boolean };
  dispose(): void;
}

const VALID_PLUGIN_KINDS = new Set<PluginDescriptor['kind']>([
  'frontend',
  'backend',
  'optimizer',
  'adapter',
  'target',
]);

const FORBIDDEN_PLUGIN_PERMISSIONS = new Set([
  '*',
  'fs:write:root',
  'exec:unrestricted',
  'env:modify',
  'net:unrestricted',
]);

function createAbortError(message = 'Compilation cancelled via AbortSignal.'): Error {
  const err = new Error(message);
  err.name = 'AbortError';
  return err;
}

function validatePluginDescriptor(
  plugin: PluginDescriptor,
  existingIds: Set<string>
): PluginRegistrationResult {
  if (!plugin || typeof plugin !== 'object') {
    return { ok: false, error: 'Plugin descriptor must be an object.' };
  }
  if (!/^[a-z0-9][a-z0-9._-]{1,63}$/.test(plugin.id)) {
    return { ok: false, error: `Invalid plugin id "${plugin.id}". Use 2-64 lowercase alphanumeric/dot/dash/underscore chars.` };
  }
  if (existingIds.has(plugin.id)) {
    return { ok: false, error: `Plugin "${plugin.id}" is already registered.` };
  }
  if (typeof plugin.name !== 'string' || !plugin.name.trim()) {
    return { ok: false, error: `Plugin "${plugin.id}" is missing a valid name.` };
  }
  if (!/^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$/.test(plugin.version)) {
    return { ok: false, error: `Plugin "${plugin.id}" version "${plugin.version}" must follow semver (e.g. 1.0.0).` };
  }
  if (!VALID_PLUGIN_KINDS.has(plugin.kind)) {
    return { ok: false, error: `Plugin "${plugin.id}" has unsupported kind "${plugin.kind}".` };
  }
  if (plugin.sandboxed !== true) {
    return { ok: false, error: `Plugin "${plugin.id}" must declare sandboxed: true by default.` };
  }
  if (!Array.isArray(plugin.permissions)) {
    return { ok: false, error: `Plugin "${plugin.id}" must declare a permissions array.` };
  }
  for (const perm of plugin.permissions) {
    if (typeof perm !== 'string' || !perm.trim()) {
      return { ok: false, error: `Plugin "${plugin.id}" contains an empty or invalid permission entry.` };
    }
    const normalized = perm.trim().toLowerCase();
    if (FORBIDDEN_PLUGIN_PERMISSIONS.has(normalized) || normalized.includes('*')) {
      return { ok: false, error: `Plugin "${plugin.id}" requested forbidden unrestricted permission "${perm}".` };
    }
  }
  return {
    ok: true,
    plugin: {
      ...plugin,
      permissions: [...plugin.permissions],
    },
  };
}

export function createCompiler(options?: CompilerOptions): CompilerInstance {
  const projectName = options?.projectName ?? 'valdevra-workspace';
  const cache: CompilationCache = createCompilationCache(options?.maxCacheEntries ?? 128);
  const customPlugins = new Map<string, PluginDescriptor>();
  let disposed = false;

  const ensureActive = () => {
    if (disposed) {
      throw new Error('Compiler instance has been disposed.');
    }
  };

  const getAllPluginIds = () => {
    const ids = new Set<string>(PLUGINS.map((p) => p.id));
    for (const id of customPlugins.keys()) ids.add(id);
    return ids;
  };

  const registerPlugin = (plugin: PluginDescriptor): PluginRegistrationResult => {
    ensureActive();
    const validation = validatePluginDescriptor(plugin, getAllPluginIds());
    if (!validation.ok || !validation.plugin) return validation;
    customPlugins.set(validation.plugin.id, validation.plugin);
    return validation;
  };

  if (options?.plugins) {
    for (const p of options.plugins) {
      const res = registerPlugin(p);
      if (!res.ok) {
        throw new Error(res.error ?? 'Failed to register plugin.');
      }
    }
  }

  return {
    version: COMPILER_VERSION,
    vuirVersion: '1.0.0',
    projectName,
    listLanguages: () => LANGUAGES,
    listTargets: () => TARGETS,
    listBackends: () => BACKENDS,
    listInteropContracts: () => INTEROP_CONTRACTS,
    selectBackend: (languageId, targetId) => selectBackend(languageId, targetId),
    compile(req, callOptions) {
      ensureActive();
      if (callOptions?.signal?.aborted) {
        throw createAbortError();
      }
      const enriched: CompilationRequest = {
        ...req,
        projectName: req.projectName ?? projectName,
      };
      return cache.compile(enriched).result;
    },
    async compileAsync(req, callOptions) {
      ensureActive();
      if (callOptions?.signal?.aborted) {
        throw createAbortError();
      }
      await Promise.resolve();
      ensureActive();
      if (callOptions?.signal?.aborted) {
        throw createAbortError();
      }
      const enriched: CompilationRequest = {
        ...req,
        projectName: req.projectName ?? projectName,
      };
      return cache.compile(enriched).result;
    },
    bundle(files, callOptions) {
      ensureActive();
      if (callOptions?.signal?.aborted) {
        throw createAbortError('Web bundle cancelled via AbortSignal.');
      }
      return bundleWebProject(files, {
        entryFile: callOptions?.entryFile,
        optimize: callOptions?.optimize,
        cache,
      });
    },
    exportPlan(params) {
      ensureActive();
      return createExportPlan({
        projectName: params.projectName ?? projectName,
        languageId: params.languageId,
        targetId: params.targetId,
        profile: params.profile,
        availableToolchains: params.availableToolchains,
      });
    },
    inspectEcosystems(files) {
      ensureActive();
      return inspectProjectEcosystems(files);
    },
    benchmark(benchOptions) {
      ensureActive();
      return benchmarkCompiler(benchOptions);
    },
    listAdapters: () => TOOLCHAIN_ADAPTERS,
    adapterPlan(params) {
      ensureActive();
      return evaluateAdapterPlan(params);
    },
    emitWasm(req) {
      ensureActive();
      const compiled = cache.compile({
        ...req,
        projectName: req.projectName ?? projectName,
        targetId: 'wasm32-wasi',
      }).result;
      return compileVuirToWasm(compiled.vuir, req.source);
    },
    validateWasmInternal(bytes) {
      ensureActive();
      return validateWasmInternal(bytes);
    },
    runWasmInternal(bytes, exportName, args, options) {
      ensureActive();
      return executeWasmInternal(bytes, exportName, args, options);
    },
    compileWat(wat) {
      ensureActive();
      return parseWatSubset(wat);
    },
    lowerToVlir(req, opts) {
      ensureActive();
      const compiled = cache.compile({
        ...req,
        projectName: req.projectName ?? projectName,
      }).result;
      const vlir = lowerVuirToVlir(compiled.vuir, req.source);
      return opts?.optimize ? optimizeVlir(vlir).module : vlir;
    },
    lowerToVmir(req, arch, opts) {
      ensureActive();
      const compiled = cache.compile({
        ...req,
        projectName: req.projectName ?? projectName,
      }).result;
      const vlir = lowerVuirToVlir(compiled.vuir, req.source);
      return lowerVlirToVmir(opts?.optimize ? optimizeVlir(vlir).module : vlir, arch);
    },
    emitNativeObject(req, opts) {
      ensureActive();
      const compiled = cache.compile({
        ...req,
        projectName: req.projectName ?? projectName,
      }).result;
      const vlir = optimizeVlir(lowerVuirToVlir(compiled.vuir, req.source)).module;
      return emitNativeObject(vlir, opts);
    },
    linkExecutable(req, opts) {
      ensureActive();
      const parsed = parseLanguageToVlir({
        languageId: req.languageId,
        fileName: req.fileName,
        source: req.source,
      });
      const vlir = parsed.ok
        ? optimizeVlir(parsed.vlir).module
        : optimizeVlir(lowerVuirToVlir(cache.compile({ ...req, projectName: req.projectName ?? projectName }).result.vuir, req.source)).module;
      return linkElf64Executable(vlir, opts);
    },
    parseToVlir(params) {
      ensureActive();
      return parseLanguageToVlir(params);
    },
    inspectNativeObject(bytes) {
      ensureActive();
      return inspectNativeObject(bytes);
    },
    provenanceReport() {
      ensureActive();
      return auditProvenancePolicy();
    },
    generateAbi(params) {
      ensureActive();
      return generateAbiStub(params);
    },
    signingPlan(params) {
      ensureActive();
      return evaluateSigningPlan(params);
    },
    listPlugins() {
      return [...PLUGINS, ...Array.from(customPlugins.values())];
    },
    registerPlugin,
    unregisterPlugin(pluginId) {
      ensureActive();
      return customPlugins.delete(pluginId);
    },
    invalidate(fileName) {
      ensureActive();
      return cache.invalidate(fileName);
    },
    stats() {
      const s = cache.stats();
      return {
        ...s,
        pluginCount: PLUGINS.length + customPlugins.size,
        disposed,
      };
    },
    dispose() {
      disposed = true;
      cache.clear();
      customPlugins.clear();
    },
  };
}

export { compileSource };
