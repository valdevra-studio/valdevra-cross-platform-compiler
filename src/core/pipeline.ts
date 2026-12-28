/**
 * Valdevra Unified Compiler Driver, Module Graph Analyzer, Export Planner,
 * Deterministic Artifact Manifest Generator, and `cpc` CLI Engine.
 */

import {
  BACKENDS,
  COMPILER_VERSION,
  INTEROP_CONTRACTS,
  LANGUAGES,
  PLUGINS,
  PROGRAMMING_LANGUAGES,
  TARGETS,
  WEB_FRONTENDS,
  getCompatibility,
  getLanguageById,
  getTargetById,
} from './registry';
import {
  runAdapterInspectorFrontend,
  runCssFrontend,
  runHtmlFrontend,
  runJsTsFrontend,
  runJsonFrontend,
  runPhpFrontend,
} from './frontends';
import type { EcosystemReport } from './packages';
import { TOOLCHAIN_ADAPTERS, evaluateAdapterPlan } from './adapters';
import { generateAbiStub, type AbiFormat } from './abi';
import { evaluateSigningPlan } from './signing';
import { parseLanguageToVlir } from './frontend_parsers';
import { linkExecutable, type ExecutableFormat } from './linker';
import { emitNativeObject, type NativeArch, type NativeObjectFormat } from './native';
import { auditProvenancePolicy } from './provenance';
import { runProjectAudit, type ProjectAuditReport } from './auditor';
import { lowerVuirToVlir, optimizeVlir } from './vlir';
import { lowerVlirToVmir } from './vmir';
import { compileVuirToWasm, executeWasmInternal } from './wasm';
import { SAMPLE_FILES } from './samples';
import type {
  AppProfile,
  ArtifactManifest,
  CliCommandOutput,
  CompilationRequest,
  CompilationResult,
  Diagnostic,
  ExportPlan,
  ExportPlanStep,
  LanguageDefinition,
  ModuleGraph,
  ModuleGraphEdge,
  TargetDefinition,
  ToolchainStatus,
} from './types';
import { countVuirNodes, optimizeVuir, validateVuir } from './vuir';
import { computeLineDiff, formatUnifiedPatch } from './diff';
import { deterministicDigest } from './digest';
import { evaluateReleaseGates, generateSbom } from './sbom';
import { defaultTargetForLanguage, inferLanguageFromFileName } from './workspace';

export { deterministicDigest };

function byteLength(text: string): number {
  if (typeof TextEncoder !== 'undefined') {
    return new TextEncoder().encode(text).length;
  }
  return text.length;
}

function deriveOutputFile(fileName: string, languageId: string, targetId: string): string {
  const base = fileName.replace(/^.*\//, '').replace(/\.[^.]+$/, '');
  if (languageId === 'typescript' || languageId === 'javascript') return `dist/${base}.js`;
  if (languageId === 'html') return `dist/${base}.html`;
  if (languageId === 'css') return `dist/${base}.css`;
  if (languageId === 'json') return `dist/${base}.json`;
  if (languageId === 'php') return `dist/${base}.php`;
  if (targetId === 'wasm32-wasi') return `dist/${base}.wasm`;
  if (targetId.startsWith('windows')) return `dist/${base}.exe`;
  if (targetId.startsWith('android')) {
    if (['c', 'cpp', 'rust'].includes(languageId)) return `dist/lib${base}.so`;
    return `dist/${base}.apk`;
  }
  if (targetId.startsWith('ios')) {
    if (['c', 'cpp', 'rust'].includes(languageId)) return `dist/lib${base}.a`;
    return `dist/${base}.ipa`;
  }
  if (languageId === 'java' || languageId === 'scala') return `dist/${base}.jar`;
  if (languageId === 'python') return `dist/${base}.pyc`;
  return `dist/${base}`;
}

export interface CompilationCache {
  compile(req: CompilationRequest): { result: CompilationResult; cacheHit: boolean };
  invalidate(fileName: string): number;
  clear(): void;
  stats(): { hits: number; misses: number; entries: number };
}

/**
 * Dependency-aware in-memory compilation cache for incremental builds.
 * Keys on file path, language, target, profile, optimization flag, and source digest.
 */
export function createCompilationCache(maxEntries = 128): CompilationCache {
  const limit = Math.max(1, Math.floor(maxEntries));
  const entries = new Map<string, { fileName: string; result: CompilationResult }>();
  let hits = 0;
  let misses = 0;

  return {
    compile(req: CompilationRequest) {
      const digest = deterministicDigest(req.source);
      const key = `${req.fileName}|${req.languageId}|${req.targetId}|${req.optimize}|${req.profile ?? ''}|${req.projectName ?? ''}|${digest}`;
      const existing = entries.get(key);
      if (existing) {
        hits += 1;
        // Refresh recency for simple LRU eviction
        entries.delete(key);
        entries.set(key, existing);
        return { result: existing.result, cacheHit: true };
      }
      misses += 1;
      const result = compileSource(req);
      if (entries.size >= limit) {
        const oldestKey = entries.keys().next().value;
        if (oldestKey !== undefined) entries.delete(oldestKey);
      }
      entries.set(key, { fileName: req.fileName, result });
      return { result, cacheHit: false };
    },
    invalidate(fileName: string) {
      let removed = 0;
      for (const [key, entry] of entries) {
        if (entry.fileName === fileName) {
          entries.delete(key);
          removed += 1;
        }
      }
      return removed;
    },
    clear() {
      entries.clear();
      hits = 0;
      misses = 0;
    },
    stats() {
      return { hits, misses, entries: entries.size };
    },
  };
}

export function compileSource(req: CompilationRequest): CompilationResult {
  const start = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const knownLanguage = getLanguageById(req.languageId);
  const knownTarget = getTargetById(req.targetId);
  const inputBytes = byteLength(req.source);

  if (!knownLanguage || !knownTarget) {
    const diagnostics: Diagnostic[] = [];
    if (!knownLanguage) {
      diagnostics.push({
        code: 'LANG-001',
        severity: 'error',
        category: 'compatibility',
        message: `Unknown language "${req.languageId}". Refusing silent fallback.`,
        suggestion: `Valid language IDs include: ${LANGUAGES.map((l) => l.id).join(', ')}.`,
      });
    }
    if (!knownTarget) {
      diagnostics.push({
        code: 'TGT-003',
        severity: 'error',
        category: 'compatibility',
        message: `Unknown target "${req.targetId}". Refusing silent fallback.`,
        suggestion: `Valid target IDs are: ${TARGETS.map((t) => t.id).join(', ')}.`,
      });
    }
    const language: LanguageDefinition = knownLanguage ?? {
      id: req.languageId,
      name: req.languageId,
      index: -1,
      versions: ['unknown'],
      extensions: [],
      executionModel: 'Unsupported',
      strategy: 'adapter',
      backend: 'None',
      runtime: 'None',
      toolchain: 'None',
      outputArtifacts: [],
      primaryStatus: 'Unsupported',
      debugSupport: 'None',
      packageManager: 'None',
      limitations: [`Unknown language "${req.languageId}".`],
      semanticGuarantees: [],
      isWebFrontendOnly: false,
    };
    const target: TargetDefinition = knownTarget ?? {
      id: req.targetId,
      os: 'web',
      arch: 'unknown',
      label: req.targetId,
      abi: 'Unknown',
      artifacts: [],
      requiredSdks: [],
      description: `Unknown target "${req.targetId}".`,
    };
    const compatibility = {
      languageId: req.languageId,
      os: target.os,
      status: 'Unsupported' as const,
      arch: [],
      abi: 'Unknown',
      backend: 'None',
      runtime: 'None',
      requiredSdk: 'None',
      requiredToolchain: 'None',
      artifactFormat: 'None',
      reason: diagnostics.map((d) => d.message).join(' '),
    };
    const sha256 = deterministicDigest(`${req.languageId}|${req.targetId}|${req.optimize}|${req.source}`);
    const buildId = `bld-${sha256.slice(0, 10)}`;
    const manifest: ArtifactManifest = {
      manifestVersion: '1.0.0',
      projectName: req.projectName ?? 'valdevra-workspace',
      buildId,
      compilerVersion: COMPILER_VERSION,
      timestamp: new Date().toISOString(),
      language: req.languageId,
      languageVersion: language.versions[0] ?? 'unknown',
      backend: 'None',
      toolchain: 'None',
      targetId: req.targetId,
      targetOs: target.os,
      targetArch: target.arch,
      abi: 'Unknown',
      profile: req.profile ?? 'native-cli',
      runtimeRequirement: 'None',
      sdkRequirement: 'None',
      artifactFormat: 'None',
      outputFile: '',
      optimized: req.optimize,
      inputBytes,
      outputBytes: 0,
      sha256,
      digestAlgorithm: 'fnv1a-256',
      signingStatus: 'unsigned',
      status: 'Unsupported',
      reproducible: true,
      dependencies: [],
    };
    return {
      ok: false,
      durationMs: Math.max(0.1, Number(((typeof performance !== 'undefined' ? performance.now() : Date.now()) - start).toFixed(2))),
      language,
      target,
      compatibility,
      outputCode: '',
      outputFile: '',
      vuir: {
        vuirVersion: '1.0.0',
        sourceFile: req.fileName,
        language: req.languageId,
        languageVersion: language.versions[0] ?? 'unknown',
        target: req.targetId,
        strategy: 'adapter',
        backend: 'None',
        dependencies: [],
        exports: [],
        nodes: [],
        metadata: {
          preserveSemantics: true,
          loweringNote: 'Compilation rejected before lowering due to unknown language or target.',
          nodeCount: 0,
          optimizedPasses: [],
        },
      },
      diagnostics,
      manifest,
      optimizationReport: {
        applied: false,
        passes: [],
        inputBytes,
        outputBytes: 0,
        nodesBefore: 0,
        nodesAfter: 0,
        deadCodeRemoved: 0,
        constantsFolded: 0,
      },
    };
  }

  const language = knownLanguage;
  const target = knownTarget;
  const compatibility = getCompatibility(language.id, target.os);

  let frontend;
  switch (language.id) {
    case 'typescript':
    case 'javascript':
      frontend = runJsTsFrontend(req.source, req.fileName, language, target.id, req.optimize);
      break;
    case 'html':
      frontend = runHtmlFrontend(req.source, req.fileName, language, target.id, req.optimize);
      break;
    case 'css':
      frontend = runCssFrontend(req.source, req.fileName, language, target.id, req.optimize);
      break;
    case 'json':
      frontend = runJsonFrontend(req.source, req.fileName, language, target.id, req.optimize);
      break;
    case 'php':
      frontend = runPhpFrontend(req.source, req.fileName, language, target.id, req.optimize);
      break;
    default:
      frontend = runAdapterInspectorFrontend(req.source, req.fileName, language, target.id);
      break;
  }

  const diagnostics: Diagnostic[] = [...frontend.diagnostics];

  // Capability-based target validation
  if (compatibility.status === 'Unsupported') {
    diagnostics.push({
      code: 'TGT-001',
      severity: 'error',
      category: 'compatibility',
      message: `${language.name} cannot target ${target.label}.`,
      explanation: compatibility.reason,
      suggestion: compatibility.alternative,
    });
  } else if (compatibility.status === 'Planned') {
    diagnostics.push({
      code: 'TGT-002',
      severity: 'warning',
      category: 'compatibility',
      message: `${language.name} → ${target.label} is currently Planned.`,
      explanation: compatibility.reason,
    });
  }

  const nodesBefore = countVuirNodes(frontend.vuir.nodes);
  let vuir = frontend.vuir;
  let passes: string[] = [];
  let nodesAfter = nodesBefore;
  let deadCodeRemoved = frontend.deadCodeRemoved;
  let constantsFolded = frontend.constantsFolded;

  if (req.optimize) {
    const opt = optimizeVuir(vuir);
    vuir = opt.vuir;
    passes = opt.passes;
    nodesAfter = opt.nodesAfter;
    deadCodeRemoved = Math.max(deadCodeRemoved, opt.deadCodeRemoved);
    constantsFolded = Math.max(constantsFolded, opt.constantsFolded);
  }

  diagnostics.push(...validateVuir(vuir));

  const outputBytes = byteLength(frontend.outputCode);
  const outputFile = deriveOutputFile(req.fileName, language.id, target.id);
  const sha256 = deterministicDigest(`${language.id}|${target.id}|${req.optimize}|${frontend.outputCode}`);
  const buildId = `bld-${sha256.slice(0, 10)}`;

  const hasErrors = diagnostics.some((d) => d.severity === 'error');
  const durationMs = Math.max(
    0.1,
    Number(((typeof performance !== 'undefined' ? performance.now() : Date.now()) - start).toFixed(2))
  );

  const manifest: ArtifactManifest = {
    manifestVersion: '1.0.0',
    projectName: req.projectName ?? 'valdevra-workspace',
    buildId,
    compilerVersion: COMPILER_VERSION,
    timestamp: new Date().toISOString(),
    language: language.id,
    languageVersion: language.versions[0],
    backend: language.backend,
    toolchain: compatibility.requiredToolchain,
    targetId: target.id,
    targetOs: target.os,
    targetArch: target.arch,
    abi: compatibility.abi,
    profile: req.profile ?? (target.os === 'web' ? 'web-app' : target.os === 'wasm' ? 'wasm-module' : 'native-cli'),
    runtimeRequirement: compatibility.runtime,
    sdkRequirement: compatibility.requiredSdk,
    artifactFormat: compatibility.artifactFormat,
    outputFile,
    optimized: req.optimize,
    inputBytes,
    outputBytes,
    sha256,
    digestAlgorithm: 'fnv1a-256',
    signingStatus: target.os === 'ios' || target.os === 'macos' || target.os === 'android' ? 'required-for-distribution' : 'unsigned',
    status: compatibility.status,
    reproducible: true,
    dependencies: vuir.dependencies,
  };

  return {
    ok: !hasErrors,
    durationMs,
    language,
    target,
    compatibility,
    outputCode: frontend.outputCode,
    outputFile,
    vuir,
    diagnostics,
    sourceMap: frontend.sourceMap,
    manifest,
    optimizationReport: {
      applied: req.optimize,
      passes,
      inputBytes,
      outputBytes,
      nodesBefore,
      nodesAfter,
      deadCodeRemoved,
      constantsFolded,
    },
  };
}

/**
 * Module & Dependency Graph Analyzer with circular dependency detection.
 */
export function buildModuleGraph(
  files: Array<{ fileName: string; content: string }>
): ModuleGraph {
  const fileNames = files.map((f) => f.fileName);
  const edges: ModuleGraphEdge[] = [];
  const unresolved: ModuleGraphEdge[] = [];

  const normalize = (from: string, spec: string): string => {
    if (!spec.startsWith('.')) return spec;
    const baseParts = from.includes('/') ? from.slice(0, from.lastIndexOf('/')).split('/').filter(Boolean) : [];
    const relParts = spec.replace(/\.(?:[mc]?js|[mc]?ts|jsx|tsx)$/, '').split('/');
    for (const part of relParts) {
      if (!part || part === '.') continue;
      if (part === '..') {
        baseParts.pop();
      } else {
        baseParts.push(part);
      }
    }
    const candidate = baseParts.join('/');
    const candidates = [
      candidate,
      `${candidate}.ts`,
      `${candidate}.tsx`,
      `${candidate}.mts`,
      `${candidate}.cts`,
      `${candidate}.js`,
      `${candidate}.jsx`,
      `${candidate}.mjs`,
      `${candidate}.cjs`,
      `${candidate}.css`,
      `${candidate}/index.ts`,
      `${candidate}/index.tsx`,
      `${candidate}/index.mts`,
      `${candidate}/index.cts`,
      `${candidate}/index.js`,
      `${candidate}/index.jsx`,
      `${candidate}/index.mjs`,
      `${candidate}/index.cjs`,
    ];
    const found = candidates.find((c) => fileNames.includes(c));
    return found ?? candidate;
  };

  for (const file of files) {
    const specs: Array<{ specifier: string; isDynamic?: boolean }> = [];
    const htmlAssetRe = /(?:src|href)=["']([^"']+)["']/g;
    let m: RegExpExecArray | null;
    if (file.fileName.endsWith('.html') || file.fileName.endsWith('.htm')) {
      const htmlMasked = file.content.replace(/<!--[\s\S]*?-->/g, (seg) => seg.replace(/[^\n]/g, ' '));
      while ((m = htmlAssetRe.exec(htmlMasked)) !== null) specs.push({ specifier: m[1] });
    } else if (file.fileName.endsWith('.css')) {
      const cssTokenRe =
        /\/\*[\s\S]*?\*\/|@import\s+(?:url\(\s*)?['"]?([^'"\s;)]+)['"]?\s*\)?|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/gi;
      while ((m = cssTokenRe.exec(file.content)) !== null) {
        if (m[1]) specs.push({ specifier: m[1] });
      }
    } else {
      const jsTokenRe =
        /\/\*[\s\S]*?\*\/|\/\/[^\n]*|`(?:\\.|[^`\\])*`|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\bimport\s+type\s+(?:[A-Za-z0-9_$,\s*{}]+\s+from\s+)?['"][^'"]+['"]|\bexport\s+type\s+(?:\*|\{[^}]*\})\s+from\s+['"][^'"]+['"]|\bimport\s+(?:[A-Za-z0-9_$,\s*{}]+\s+from\s+)?['"]([^'"]+)['"]|\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)|\bexport\s+(?:\*|\{[^}]*\})\s+from\s+['"]([^'"]+)['"]/g;
      while ((m = jsTokenRe.exec(file.content)) !== null) {
        if (m[1]) specs.push({ specifier: m[1] });
        else if (m[2]) specs.push({ specifier: m[2], isDynamic: true });
        else if (m[3]) specs.push({ specifier: m[3] });
      }
    }

    for (const entry of specs) {
      const spec = entry.specifier;
      const target = normalize(file.fileName, spec);
      const resolved = fileNames.includes(target);
      const edge: ModuleGraphEdge = entry.isDynamic
        ? { from: file.fileName, to: target, specifier: spec, resolved, isDynamic: true }
        : { from: file.fileName, to: target, specifier: spec, resolved };
      edges.push(edge);
      if (!resolved && spec.startsWith('.')) unresolved.push(edge);
    }
  }

  // DFS cycle detection
  const cycles: string[][] = [];
  const adj = new Map<string, string[]>();
  for (const f of fileNames) adj.set(f, []);
  for (const e of edges) {
    if (e.resolved) adj.get(e.from)?.push(e.to);
  }

  const visited = new Set<string>();
  const stack: string[] = [];
  const inStack = new Set<string>();

  const dfs = (node: string) => {
    visited.add(node);
    stack.push(node);
    inStack.add(node);
    for (const next of adj.get(node) ?? []) {
      if (!visited.has(next)) {
        dfs(next);
      } else if (inStack.has(next)) {
        const start = stack.indexOf(next);
        cycles.push([...stack.slice(start), next]);
      }
    }
    stack.pop();
    inStack.delete(node);
  };

  for (const f of fileNames) {
    if (!visited.has(f)) dfs(f);
  }

  return { files: fileNames, edges, cycles, unresolved };
}

/**
 * Unified Native Cross-Platform Export Planner.
 * Produces an explicit build plan and deterministic artifact manifest before execution.
 */
export function createExportPlan(params: {
  projectName: string;
  languageId: string;
  targetId: string;
  profile: AppProfile;
  availableToolchains?: ToolchainStatus[];
}): ExportPlan {
  const knownLanguage = getLanguageById(params.languageId);
  const knownTarget = getTargetById(params.targetId);
  if (!knownLanguage || !knownTarget) {
    const warnings: Diagnostic[] = [];
    if (!knownLanguage) {
      warnings.push({
        code: 'LANG-001',
        severity: 'error',
        category: 'compatibility',
        message: `Unknown language "${params.languageId}". Export rejected without silent fallback.`,
        suggestion: `Valid language IDs include: ${LANGUAGES.map((l) => l.id).join(', ')}.`,
      });
    }
    if (!knownTarget) {
      warnings.push({
        code: 'TGT-003',
        severity: 'error',
        category: 'compatibility',
        message: `Unknown target "${params.targetId}". Export rejected without silent fallback.`,
        suggestion: `Valid target IDs are: ${TARGETS.map((t) => t.id).join(', ')}.`,
      });
    }
    const target: TargetDefinition = knownTarget ?? {
      id: params.targetId,
      os: 'web',
      arch: 'unknown',
      label: params.targetId,
      abi: 'Unknown',
      artifacts: [],
      requiredSdks: [],
      description: `Unknown target "${params.targetId}".`,
    };
    const reason = warnings.map((w) => w.message).join(' ');
    const digest = deterministicDigest(`${params.projectName}|${params.languageId}|${params.targetId}|${params.profile}`);
    return {
      valid: false,
      projectName: params.projectName,
      languageId: params.languageId,
      target,
      profile: params.profile,
      compatibility: {
        languageId: params.languageId,
        os: target.os,
        status: 'Unsupported',
        arch: [],
        abi: 'Unknown',
        backend: 'None',
        runtime: 'None',
        requiredSdk: 'None',
        requiredToolchain: 'None',
        artifactFormat: 'None',
        reason,
      },
      steps: [
        {
          order: 1,
          phase: 'Validate Compatibility',
          command: `cpc check --language ${params.languageId} --target ${params.targetId}`,
          tool: 'Valdevra Core',
          description: reason,
          status: 'blocked',
        },
      ],
      warnings,
      manifest: {
        manifestVersion: '1.0.0',
        projectName: params.projectName,
        buildId: `exp-${digest.slice(0, 10)}`,
        compilerVersion: COMPILER_VERSION,
        timestamp: new Date().toISOString(),
        language: params.languageId,
        languageVersion: knownLanguage?.versions[0] ?? 'unknown',
        backend: 'None',
        toolchain: 'None',
        targetId: params.targetId,
        targetOs: target.os,
        targetArch: target.arch,
        abi: 'Unknown',
        profile: params.profile,
        runtimeRequirement: 'None',
        sdkRequirement: 'None',
        artifactFormat: 'None',
        outputFile: '',
        optimized: true,
        inputBytes: 0,
        outputBytes: 0,
        sha256: digest,
        digestAlgorithm: 'fnv1a-256',
        signingStatus: 'unsigned',
        status: 'Unsupported',
        reproducible: true,
        dependencies: [],
      },
      summary: `Export blocked: ${reason}`,
    };
  }

  const language = knownLanguage;
  const target = knownTarget;
  const compatibility = getCompatibility(language.id, target.os);
  const warnings: Diagnostic[] = [];

  const toolchainPresent = (binary?: string) => {
    if (!binary) return true;
    if (!params.availableToolchains) return false;
    return params.availableToolchains.some((t) => t.binary === binary && t.available);
  };

  const hasTool = language.strategy === 'managed' || toolchainPresent(language.toolchainBinary);
  const blocked = compatibility.status === 'Unsupported';

  if (blocked) {
    warnings.push({
      code: 'EXP-001',
      severity: 'error',
      category: 'compatibility',
      message: `Export rejected: ${language.name} does not support ${target.label}.`,
      explanation: compatibility.reason,
      suggestion: compatibility.alternative,
    });
  } else if (!hasTool && language.toolchainBinary) {
    warnings.push({
      code: 'EXP-002',
      severity: 'warning',
      category: 'toolchain',
      message: `Required external toolchain "${language.toolchainBinary}" is not detected on this host.`,
      explanation: `Install ${language.toolchain} before running native export for ${target.label}.`,
    });
  }

  const requiresSigning = target.os === 'ios' || target.os === 'macos' || target.os === 'android';

  const steps: ExportPlanStep[] = [
    {
      order: 1,
      phase: 'Validate Compatibility',
      command: `cpc check --language ${language.id} --target ${target.id}`,
      tool: 'Valdevra Core',
      description: `Verify ${language.name} × ${target.label} (${compatibility.abi}) compatibility matrix.`,
      status: blocked ? 'blocked' : 'ready',
    },
    {
      order: 2,
      phase: 'Frontend & VUIR Lowering',
      command: `cpc inspect --language ${language.id} --format vuir`,
      tool: language.backend,
      description: `Parse source, emit versioned VUIR v1.0.0, and run semantic diagnostics.`,
      status: blocked ? 'blocked' : 'ready',
    },
    {
      order: 3,
      phase: 'Backend Compilation',
      command: `cpc compile --language ${language.id} --target ${target.id} --optimize`,
      tool: compatibility.requiredToolchain,
      description: `Emit ${compatibility.artifactFormat} using ${language.strategy === 'managed' ? 'Valdevra Core' : 'official external adapter'}.`,
      status: blocked ? 'blocked' : hasTool ? 'ready' : 'requires-toolchain',
    },
    {
      order: 4,
      phase: 'Package & Manifest',
      command: `cpc export --target ${target.id} --profile ${params.profile}`,
      tool: 'Valdevra Artifact Manager',
      description: `Bundle artifact for ${params.profile} and write ${requiresSigning ? 'signed provenance manifest' : 'unsigned development provenance manifest'}.`,
      status: blocked
        ? 'blocked'
        : requiresSigning
        ? 'requires-toolchain'
        : hasTool
        ? 'ready'
        : 'requires-toolchain',
    },
  ];

  const outputFile = deriveOutputFile(`${params.projectName}.src`, language.id, target.id);
  const digest = deterministicDigest(`${params.projectName}|${language.id}|${target.id}|${params.profile}`);

  const manifest: ArtifactManifest = {
    manifestVersion: '1.0.0',
    projectName: params.projectName,
    buildId: `exp-${digest.slice(0, 10)}`,
    compilerVersion: COMPILER_VERSION,
    timestamp: new Date().toISOString(),
    language: language.id,
    languageVersion: language.versions[0],
    backend: language.backend,
    toolchain: compatibility.requiredToolchain,
    targetId: target.id,
    targetOs: target.os,
    targetArch: target.arch,
    abi: compatibility.abi,
    profile: params.profile,
    runtimeRequirement: compatibility.runtime,
    sdkRequirement: compatibility.requiredSdk,
    artifactFormat: compatibility.artifactFormat,
    outputFile,
    optimized: true,
    inputBytes: 0,
    outputBytes: 0,
    sha256: digest,
    digestAlgorithm: 'fnv1a-256',
    signingStatus: requiresSigning ? 'required-for-distribution' : 'unsigned',
    status: compatibility.status,
    reproducible: true,
    dependencies: [],
  };

  return {
    valid: !blocked,
    projectName: params.projectName,
    languageId: language.id,
    target,
    profile: params.profile,
    compatibility,
    steps,
    warnings,
    manifest,
    summary: blocked
      ? `Export blocked: ${compatibility.reason}`
      : hasTool
      ? `Build plan ready for ${language.name} → ${target.label} (${compatibility.artifactFormat}).`
      : `Plan valid (${compatibility.status}), but ${language.toolchain} is required to produce native artifacts.`,
  };
}

/**
 * Interactive `cpc` CLI Command Engine.
 * Works identically inside the Studio CLI terminal and in `bin/cpc.ts`.
 */
export function runCliCommand(
  rawInput: string,
  context?: {
    toolchains?: ToolchainStatus[];
    activeFileName?: string;
    activeSource?: string;
    dependencies?: string[];
    bundleSummary?: {
      ok: boolean;
      entryFile: string;
      files: number;
      hashedJsFile: string;
      hashedCssFile: string;
      sourceMapFile?: string;
      jsBytes: number;
      cssBytes: number;
      bundleBytes: number;
      durationMs: number;
      usedExports: string[];
      unusedExports: string[];
      cycles: string[][];
    };
    verifySummary?: {
      ok: boolean;
      outDir: string;
      manifestVersion: string;
      buildId: string;
      algorithm: string;
      checked: number;
      passed: number;
      failed: number;
      results: Array<{
        file: string;
        status: 'ok' | 'missing' | 'mismatch' | 'unsafe';
        expectedSha256: string;
        actualSha256?: string;
        expectedBytes?: number;
        actualBytes?: number;
        reason?: string;
      }>;
    };
    ecosystemReport?: EcosystemReport;
    projectAudit?: ProjectAuditReport;
  }
): CliCommandOutput {
  const input = rawInput.trim().replace(/^cpc\s+/, '');
  const tokens = input.split(/\s+/).filter((t) => Boolean(t) && t !== '--json');
  const cmd = tokens[0] ?? 'help';

  const getFlag = (name: string): string | undefined => {
    const prefix = `--${name}=`;
    const eqToken = tokens.find((t) => t.startsWith(prefix));
    if (eqToken) return eqToken.slice(prefix.length) || undefined;
    const idx = tokens.indexOf(`--${name}`);
    const next = idx >= 0 ? tokens[idx + 1] : undefined;
    return next && !next.startsWith('--') ? next : undefined;
  };

  if (cmd === 'version' || cmd === '--version' || cmd === '-v') {
    return {
      command: rawInput,
      exitCode: 0,
      lines: [`Valdevra Cross-Platform Compiler (cpc) v${COMPILER_VERSION} · VUIR v1.0.0`],
      json: { name: 'cpc', version: COMPILER_VERSION, vuirVersion: '1.0.0' },
    };
  }

  if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        `Valdevra Cross-Platform Compiler (cpc) v${COMPILER_VERSION}`,
        'Usage: cpc <command> [options]',
        '',
        'Commands:',
        '  languages                          List all 20 programming languages + Web frontends',
        '  targets                            List all supported OS & architecture targets',
        '  backends [--language <l>] [--target <os>] List capability-based compiler backends',
        '  interop  [--language <l>]          List documented cross-language boundary contracts',
        '  plugins                            List registered sandboxed plugins & adapters',
        '  compile --language <l> --target <t> Validate & compile source with VUIR output',
        '  build   [--dir <d>] [--optimize] [--write] [--out <d>] Bundle Web modules & write assets',
        '  export  --target <t> [--language <l>] Generate cross-platform build plan',
        '  inspect --language <l>             Emit language backend & artifact summary',
        '  analyze [--language <l>]           Analyze LOC, symbols, VUIR nodes & diagnostics',
        '  diff    [--language <l>]           Show unified diff of source vs. output',
        '  sbom    [--dir <d>] [--write] [--out <f>] Emit CycloneDX 1.5 SBOM summary or file',
        '  deps    [--dir <d>]                Inspect ecosystem manifests and lockfiles',
        '  bench   [--language <l>] [--iterations <n>] Run live frontend/VUIR latency benchmark',
        '  wasm    [--file <f>] [--write] [--out <f>] Emit verified i32 WebAssembly (.wasm) binary',
        '  wasm-run <export> [args...] [--file <f>] Execute export via internal Valdevra WASM interpreter',
        '  ir      [--layer vuir|vlir|vmir] [--arch x86-64|arm64] Inspect internal IR lowering pipeline',
        '  native  [--file <f>] [--language <l>] [--arch x86-64|arm64] [--format elf64|pe-coff|macho64] [--write] Emit native object (.o/.obj)',
        '  link    [--file <f>] [--language <l>] [--entry <fn>] [--arch x86-64|arm64] [--format elf64|pe32+|macho64] [--write] [--out <f>] Link standalone executable',
        '  link-obj --obj <a.o> [--obj <b.o>...] [--entry <fn>] [--arch x86-64|arm64] [--write] [--out <f>] Link raw ELF64 .o files',
        '  provenance                         Audit Self-Development Policy provenance register',
        '  abi     [--format c|dts|rust|csharp] [--write] Generate C ABI / FFI / .d.ts binding stub',
        '  adapters [--language <l>] [--target <t>] Inspect optional host verification/bootstrap toolchains',
        '  signing  [--target <t>] [--release] Inspect distribution signing requirements & command plan',
        '  audit [--repo]                     Audit core deps, cycles, delegation & evidence completion',
        '  doctor                             Audit core dependencies & host toolchains',
        '  toolchains                         Show probed external compiler availability',
        '  check                              Run compatibility check on active file',
        '  init   [--name <n>] [--write] [--out <f>] Print or write cpc.config.json starter template',
        '  create <name> [--language <l>] [--write] Generate or scaffold starter project',
        '  dev                                Show development server workflow',
        '  test                               Show test suite execution guidance',
        '  verify  [--out <d>]                Verify dist/manifest.json SHA-256 artifact checksums',
        '  deploy --target <t>                Validate deployment readiness checklist',
        '  clean   [--out <d>] [--write]      Clear build cache or verified cpc output directory',
        '  version                            Print compiler and VUIR version',
      ],
    };
  }

  if (cmd === 'languages') {
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        `Official Programming Languages (${PROGRAMMING_LANGUAGES.length}):`,
        ...PROGRAMMING_LANGUAGES.map(
          (l) => `  ${String(l.index).padStart(2, '0')}. ${l.name.padEnd(12)} ${l.executionModel.padEnd(28)} [${l.primaryStatus}]`
        ),
        '',
        `Web Document/Data Frontends (${WEB_FRONTENDS.length}, do not count toward 20):`,
        ...WEB_FRONTENDS.map((l) => `   -. ${l.name.padEnd(12)} ${l.executionModel.padEnd(28)} [${l.primaryStatus}]`),
      ],
      json: {
        programmingLanguagesCount: PROGRAMMING_LANGUAGES.length,
        webFrontendsCount: WEB_FRONTENDS.length,
        programmingLanguages: PROGRAMMING_LANGUAGES.map((l) => ({
          index: l.index,
          id: l.id,
          name: l.name,
          executionModel: l.executionModel,
          strategy: l.strategy,
          primaryStatus: l.primaryStatus,
        })),
        webFrontends: WEB_FRONTENDS.map((l) => ({
          id: l.id,
          name: l.name,
          executionModel: l.executionModel,
          primaryStatus: l.primaryStatus,
        })),
      },
    };
  }

  if (cmd === 'targets') {
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        `Target Platform Registry (${TARGETS.length}):`,
        ...TARGETS.map((t) => `  ${t.id.padEnd(15)} ${t.abi.padEnd(24)} ${t.artifacts.join(', ')}`),
      ],
      json: {
        count: TARGETS.length,
        targets: TARGETS.map((t) => ({
          id: t.id,
          label: t.label,
          os: t.os,
          arch: t.arch,
          abi: t.abi,
          artifacts: t.artifacts,
        })),
      },
    };
  }

  if (cmd === 'backends') {
    const langFilter = getFlag('language')?.toLowerCase();
    const targetFilter = getFlag('target')?.toLowerCase();
    const normalizedOs = targetFilter ? targetFilter.split('-')[0] : undefined;
    let list = BACKENDS;
    if (langFilter) {
      list = list.filter((b) => b.sourceLanguages.includes(langFilter));
      if (list.length === 0) {
        return { command: rawInput, exitCode: 1, lines: [`Unknown language "${langFilter}". Run "cpc languages".`] };
      }
    }
    if (normalizedOs) {
      list = list.filter((b) => b.targetOs.includes(normalizedOs as (typeof b.targetOs)[number]));
    }
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        `Capability-Based Backend Registry (${list.length}):`,
        ...list.map(
          (b) => `  ${b.id.padEnd(20)} [${b.strategy.padEnd(7)}] ${b.name} (${b.targetOs.join(', ') || 'none'})`,
        ),
      ],
      json: { count: list.length, backends: list },
    };
  }

  if (cmd === 'interop') {
    const langFilter = getFlag('language')?.toLowerCase();
    let list = INTEROP_CONTRACTS;
    if (langFilter) {
      const langObj = getLanguageById(langFilter);
      const token = langObj ? langObj.name.toLowerCase() : langFilter;
      list = INTEROP_CONTRACTS.filter(
        (c) =>
          c.id.toLowerCase().includes(langFilter) ||
          c.from.toLowerCase().includes(token) ||
          c.to.toLowerCase().includes(token) ||
          c.from.toLowerCase().includes(langFilter) ||
          c.to.toLowerCase().includes(langFilter)
      );
      if (list.length === 0) {
        return {
          command: rawInput,
          exitCode: 0,
          lines: [`No documented cross-language interop contracts match "${langFilter}". Run "cpc interop".`],
          json: { count: 0, contracts: [] },
        };
      }
    }
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        `Cross-Language Interoperability Contracts (${list.length}):`,
        ...list.map(
          (c) => `  ${c.id.padEnd(22)} ${c.from} ↔ ${c.to} [${c.mechanism} · ${c.status}]`
        ),
      ],
      json: { count: list.length, contracts: list },
    };
  }

  if (cmd === 'plugins') {
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        `Sandboxed Plugin & Adapter Registry (${PLUGINS.length}):`,
        ...PLUGINS.map(
          (p) => `  ${p.id.padEnd(26)} v${p.version.padEnd(7)} [${p.status}] ${p.name}`
        ),
      ],
      json: {
        count: PLUGINS.length,
        plugins: PLUGINS,
      },
    };
  }

  if (cmd === 'toolchains') {
    const tools = context?.toolchains ?? [];
    if (tools.length === 0) {
      return {
        command: rawInput,
        exitCode: 0,
        lines: ['No host probe data loaded. Open the Toolchains tab or run `npm run cpc -- toolchains` locally.'],
        json: { detectedCount: 0, totalCount: 0, toolchains: [] },
      };
    }
    const detectedCount = tools.filter((t) => t.available).length;
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        `Host Toolchain Discovery (${detectedCount}/${tools.length} detected):`,
        ...tools.map((t) => `  ${(t.available ? 'FOUND  ' : 'MISSING')} ${t.binary.padEnd(10)} ${t.version ?? t.note}`),
      ],
      json: { detectedCount, totalCount: tools.length, toolchains: tools },
    };
  }

  if (cmd === 'doctor') {
    const tools = context?.toolchains ?? [];
    const found = tools.filter((t) => t.available);
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        `cpc doctor — Valdevra Core v${COMPILER_VERSION}`,
        '  [OK]   Zero mandatory third-party runtime dependencies in core',
        '  [OK]   VUIR v1.0.0 validator and optimizer passes loaded',
        '  [OK]   Web frontends (TS, JS, HTML, CSS, JSON, PHP) operational',
        `  [OK]   Compatibility matrix loaded (${PROGRAMMING_LANGUAGES.length} languages x 5 OS targets + Web/WASM)`,
        `  [INFO] External toolchains detected on host: ${found.length > 0 ? found.map((f) => f.binary).join(', ') : 'none probed yet'}`,
      ],
      json: {
        coreStatus: 'healthy',
        compilerVersion: COMPILER_VERSION,
        vuirVersion: '1.0.0',
        zeroMandatoryDeps: true,
        languages: PROGRAMMING_LANGUAGES.length,
        webFrontends: WEB_FRONTENDS.length,
        targets: TARGETS.length,
        detectedToolchains: found.map((f) => ({ binary: f.binary, version: f.version })),
        missingToolchainsCount: tools.length - found.length,
      },
    };
  }

  if (cmd === 'sbom') {
    const langId = (getFlag('language') ?? (context?.activeFileName ? inferLanguageFromFileName(context.activeFileName).languageId : 'typescript')).toLowerCase();
    const targetId = (getFlag('target') ?? defaultTargetForLanguage(langId)).toLowerCase();
    const projectName = getFlag('name') ?? 'valdevra-workspace';
    const discoveredDeps = context?.dependencies ?? (
      context?.activeSource
        ? compileSource({
            source: context.activeSource,
            fileName: context.activeFileName ?? `sample.${getLanguageById(langId)?.extensions[0]?.replace('.', '') ?? 'txt'}`,
            languageId: langId,
            targetId,
            optimize: false,
          }).vuir.dependencies
        : []
    );
    const sbom = generateSbom({
      projectName,
      languageId: langId,
      targetId,
      dependencies: discoveredDeps,
      toolchains: context?.toolchains ?? [],
    });
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        `CycloneDX ${sbom.specVersion} SBOM summary (${projectName} → ${targetId}):`,
        `  Serial:     ${sbom.serialNumber}`,
        `  Components: ${sbom.components.length} recorded`,
        '  Core:       @valdevra/cpc-core (0 mandatory third-party runtime dependencies)',
        '  Export:     Run `cpc sbom --json` or Export Planner → Download CycloneDX SBOM.',
      ],
      json: sbom,
    };
  }

  if (cmd === 'audit') {
    if (tokens.includes('--repo') || tokens.includes('--project')) {
      const report = context?.projectAudit ?? runProjectAudit();
      const lines = [
        `Valdevra CPC Automated Project Auditor (v${report.auditVersion} · ${report.methodology})`,
        `  Overall:      ${report.overallCompletionPercent}% evidence-based completion (${report.releaseReadiness})`,
        `  Core 3P Deps: ${report.coreThirdPartyRuntimeDeps} (policy compliant: ${report.policyCompliantCore ? 'yes' : 'no'})`,
        `  Engines:      ${report.engineSummary.completionPercent}% (${report.engineSummary.implemented} implemented, ${report.engineSummary.partial} partial, ${report.engineSummary.planned} planned)`,
        `  Languages:    ${report.languageSummary.completionPercent}% (${report.languageSummary.withNativeFrontendParser}/${report.languageSummary.total} native VLIR/ELF64 subset parsers)`,
        `  Architectures:${report.architectureSummary.completionPercent}% (${report.architectureSummary.items.map((a) => `${a.id}=${a.completionPercent}%`).join(', ')})`,
        `  Platforms:    ${report.platformSummary.completionPercent}% (${report.platformSummary.items.map((p) => `${p.id}=${p.completionPercent}%`).join(', ')})`,
        `  Interop:      ${report.interopSummary.completionPercent}% (${report.interopSummary.total} contracts)`,
      ];
      if (report.sourceScan) {
        lines.push(
          `  Source Scan:  ${report.sourceScan.filesScanned} core modules · ${report.sourceScan.testFilesFound} test files · ${report.sourceScan.externalRuntimeImports.length} external imports · ${report.sourceScan.circularDependencies.length} cycles · ${report.sourceScan.hostWasmDelegations.length} WASM delegations · ${report.sourceScan.placeholderMarkers.length} markers`
        );
      }
      if (report.findings.length > 0) {
        lines.push(`  Findings (${report.findings.length}):`);
        for (const f of report.findings.slice(0, 12)) {
          lines.push(`    [${f.severity.toUpperCase()}] ${f.id}${f.file ? ` (${f.file}${f.line ? `:${f.line}` : ''})` : ''} — ${f.message}`);
        }
      }
      return {
        command: rawInput,
        exitCode: report.releaseReadiness === 'blocked' ? 1 : 0,
        lines,
        json: report,
      };
    }
    const langId = (getFlag('language') ?? 'typescript').toLowerCase();
    const targetId = (getFlag('target') ?? 'web').toLowerCase();
    const profile = (getFlag('profile') ?? (targetId === 'web' ? 'web-app' : 'native-cli')) as AppProfile;
    const plan = createExportPlan({
      projectName: getFlag('name') ?? 'valdevra-workspace',
      languageId: langId,
      targetId,
      profile,
      availableToolchains: context?.toolchains,
    });
    const coreAudit = context?.projectAudit;
    const gates = evaluateReleaseGates(
      plan,
      context?.toolchains ?? [],
      coreAudit
        ? {
            coreAuditPassed: coreAudit.policyCompliantCore,
            coreAuditDetail: coreAudit.policyCompliantCore
              ? `Verified ${coreAudit.sourceScan?.filesScanned ?? 0} core file(s): 0 external runtime deps, 0 cycles.`
              : `Audit failed: ${coreAudit.coreThirdPartyRuntimeDeps} external runtime import(s) detected in core.`,
          }
        : undefined
    );
    const failedCount = gates.filter((g) => g.status === 'fail').length;
    return {
      command: rawInput,
      exitCode: failedCount > 0 ? 1 : 0,
      lines: [
        `Supply-chain & release gate audit (${langId} → ${targetId}):`,
        ...gates.map((g) => `  [${g.status.toUpperCase()}] ${g.name} — ${g.detail}`),
      ],
      json: {
        languageId: langId,
        targetId,
        passed: gates.filter((g) => g.status === 'pass').length,
        total: gates.length,
        failed: failedCount,
        gates,
      },
    };
  }

  if (cmd === 'build') {
    const optimize = tokens.includes('--optimize');
    const bs = context?.bundleSummary;
    if (bs) {
      return {
        command: rawInput,
        exitCode: bs.ok ? 0 : 1,
        lines: [
          `cpc build${optimize ? ' --optimize' : ''} (${bs.durationMs} ms)`,
          `  Status:       ${bs.ok ? 'OK' : 'FAILED'}`,
          `  Entry:        ${bs.entryFile}`,
          `  Files:        ${bs.files} modules bundled`,
          `  JS Asset:     ${bs.hashedJsFile} (${bs.jsBytes} B)`,
          ...(bs.sourceMapFile ? [`  Source Map:   ${bs.sourceMapFile}`] : []),
          `  CSS Asset:    ${bs.hashedCssFile} (${bs.cssBytes} B)`,
          `  HTML Bundle:  dist/bundle.html (${bs.bundleBytes} B)`,
          `  Tree Shaking: ${bs.usedExports.length}/${bs.usedExports.length + bs.unusedExports.length} exports used (unused: ${bs.unusedExports.join(', ') || 'none'})`,
          `  Cycles:       ${bs.cycles.length}`,
        ],
        json: bs,
      };
    }
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        `cpc build${optimize ? ' --optimize' : ''}`,
        '  Target: Web (Browser ES2022) — zero mandatory runtime dependencies',
        '  Pipeline: TypeScript/JS → CSS → HTML5 → Content-hashed assets → dist/bundle.html',
        '  Run `npm run cpc -- build --optimize` or Workbench → Preview for live bundle metrics.',
      ],
    };
  }

  if (cmd === 'compile' || cmd === 'check') {
    const inferredLang = context?.activeFileName
      ? inferLanguageFromFileName(context.activeFileName)?.languageId ?? 'typescript'
      : 'typescript';
    const langId = (getFlag('language') ?? inferredLang).toLowerCase();
    const targetId = (getFlag('target') ?? defaultTargetForLanguage(langId)).toLowerCase();
    const optimize = tokens.includes('--optimize');
    const source = context?.activeSource ?? `export function hello(name: string): string { return "hi " + name; }`;
    const fileName = context?.activeFileName ?? `sample.${getLanguageById(langId)?.extensions[0]?.replace('.', '') ?? 'txt'}`;
    const result = compileSource({ source, fileName, languageId: langId, targetId, optimize });

    return {
      command: rawInput,
      exitCode: result.ok ? 0 : 1,
      lines: [
        `cpc ${cmd} --language ${langId} --target ${targetId}${optimize ? ' --optimize' : ''}`,
        `  Status:   ${result.ok ? 'OK' : 'FAILED'} (${result.compatibility.status}) in ${result.durationMs}ms`,
        `  Backend:  ${result.manifest.backend}`,
        `  Output:   ${result.outputFile} (${result.manifest.outputBytes} bytes, ${result.manifest.digestAlgorithm} ${result.manifest.sha256.slice(0, 12)})`,
        `  VUIR:     v${result.vuir.vuirVersion}, ${result.vuir.metadata.nodeCount} nodes`,
        ...result.diagnostics.slice(0, 6).map((d) => `  [${d.severity.toUpperCase()}] ${d.code}: ${d.message}`),
      ],
      json: result.manifest,
    };
  }

  if (cmd === 'diff') {
    const inferredLang = context?.activeFileName
      ? inferLanguageFromFileName(context.activeFileName)?.languageId ?? 'typescript'
      : 'typescript';
    const langId = (getFlag('language') ?? inferredLang).toLowerCase();
    const targetId = (getFlag('target') ?? defaultTargetForLanguage(langId)).toLowerCase();
    const optimize = !tokens.includes('--no-optimize');
    const source =
      context?.activeSource ??
      'export interface Demo { x: number; }\nexport const value = 128 + 256;\n';
    const fileName =
      context?.activeFileName ??
      `sample.${getLanguageById(langId)?.extensions[0]?.replace('.', '') ?? 'txt'}`;
    const result = compileSource({ source, fileName, languageId: langId, targetId, optimize });
    const diff = computeLineDiff(source, result.outputCode);
    const patch = formatUnifiedPatch(fileName, result.outputFile, diff);
    return {
      command: rawInput,
      exitCode: result.ok ? 0 : 1,
      lines: result.ok
        ? [
            `cpc diff --language ${langId} --target ${targetId}${optimize ? ' --optimize' : ' --no-optimize'} (+${diff.added} / -${diff.removed})`,
            ...patch.split('\n'),
          ]
        : [
            `cpc diff --language ${langId} --target ${targetId} — FAILED (${result.compatibility.status})`,
            ...result.diagnostics.slice(0, 6).map((d) => `  [${d.severity.toUpperCase()}] ${d.code}: ${d.message}`),
          ],
      json: {
        ok: result.ok,
        fromFile: fileName,
        toFile: result.outputFile,
        languageId: langId,
        targetId,
        optimize,
        added: diff.added,
        removed: diff.removed,
        unchanged: diff.unchanged,
        patch,
        diagnostics: result.diagnostics,
      },
    };
  }

  if (cmd === 'export') {
    const targetId = (getFlag('target') ?? 'linux-x64').toLowerCase();
    const langId = (getFlag('language') ?? (targetId === 'ios-arm64' ? 'swift' : targetId === 'android-arm64' ? 'kotlin' : 'c')).toLowerCase();
    const profile = (getFlag('profile') ?? (targetId === 'web' ? 'web-app' : targetId.includes('ios') || targetId.includes('android') ? 'mobile-app' : 'native-cli')) as AppProfile;
    const plan = createExportPlan({
      projectName: getFlag('name') ?? 'valdevra-app',
      languageId: langId,
      targetId,
      profile,
      availableToolchains: context?.toolchains,
    });
    return {
      command: rawInput,
      exitCode: plan.valid ? 0 : 1,
      lines: [
        `cpc export --language ${langId} --target ${targetId} --profile ${profile}`,
        `  ${plan.summary}`,
        ...plan.steps.map((s) => `  ${s.order}. [${s.status}] ${s.phase} — ${s.tool}`),
      ],
      json: plan,
    };
  }

  if (cmd === 'inspect') {
    const inferredLang = context?.activeFileName
      ? inferLanguageFromFileName(context.activeFileName)?.languageId ?? 'typescript'
      : 'typescript';
    const langId = (getFlag('language') ?? inferredLang).toLowerCase();
    const lang = getLanguageById(langId);
    if (!lang) {
      return { command: rawInput, exitCode: 1, lines: [`Unknown language: ${langId}. Run "cpc languages".`] };
    }
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        `${lang.name} (${lang.strategy} strategy)`,
        `  Versions:  ${lang.versions.join(', ')}`,
        `  Backend:   ${lang.backend}`,
        `  Runtime:   ${lang.runtime}`,
        `  Toolchain: ${lang.toolchain}`,
        `  Artifacts: ${lang.outputArtifacts.join(', ')}`,
        `  Status:    ${lang.primaryStatus}`,
      ],
      json: {
        id: lang.id,
        name: lang.name,
        strategy: lang.strategy,
        versions: lang.versions,
        backend: lang.backend,
        runtime: lang.runtime,
        toolchain: lang.toolchain,
        outputArtifacts: lang.outputArtifacts,
        primaryStatus: lang.primaryStatus,
      },
    };
  }

  if (cmd === 'init') {
    const template = {
      name: getFlag('name') ?? 'my-valdevra-app',
      version: '1.0.0',
      profile: 'web-app',
      entry: 'src/app.ts',
      targets: ['web', 'linux-x64'],
      optimize: true,
    };
    return {
      command: rawInput,
      exitCode: 0,
      lines: ['Generated starter cpc.config.json:', JSON.stringify(template, null, 2)],
      json: template,
    };
  }

  if (cmd === 'create') {
    const rawName = tokens[1] && !tokens[1].startsWith('--') ? tokens[1] : (getFlag('name') ?? 'valdevra-project');
    const safeName = rawName.replace(/[^A-Za-z0-9._-]/g, '-');
    const langId = (getFlag('language') ?? 'typescript').toLowerCase();
    const lang = getLanguageById(langId);
    if (!lang) {
      return { command: rawInput, exitCode: 1, lines: [`Unknown language "${langId}". Run "cpc languages".`] };
    }
    const targetId = (getFlag('target') ?? defaultTargetForLanguage(lang.id)).toLowerCase();
    const entryExt = lang.extensions[0]?.replace(/^\./, '') ?? 'txt';
    const blueprint = {
      name: safeName,
      language: lang.id,
      target: targetId,
      entry: `src/main.${entryExt}`,
      config: 'cpc.config.json',
      files: ['cpc.config.json', `src/main.${entryExt}`],
      dryRun: true,
    };
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        `cpc create ${safeName} (--language ${lang.id} --target ${targetId})`,
        '  Dry-run blueprint (no filesystem changes performed automatically):',
        `  - ${safeName}/cpc.config.json`,
        `  - ${safeName}/src/main.${entryExt}`,
        `  Next: run "cpc init --name ${safeName}" to print the project config.`,
      ],
      json: blueprint,
    };
  }

  if (cmd === 'dev') {
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        'cpc dev — Development workflow',
        '  Start the Studio & API server with: npm run dev (http://0.0.0.0:3000)',
        '  Endpoints: GET /api/toolchains · GET /api/doctor · POST /api/compile-native',
        '  Web changes compile live inside the Workbench preview sandbox.',
      ],
      json: { command: 'npm run dev', port: 3000, host: '0.0.0.0' },
    };
  }

  if (cmd === 'test') {
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        'cpc test — Core verification suites',
        '  Run automated unit tests with: npm test',
        '  Suites: compiler, bundler, sbom, workspace, diff, session, packages, wasm, adapters, abi, signing, vlir, vmir, native, linker, frontend_parsers, provenance, auditor, cli (node:test via tsx)',
      ],
      json: {
        command: 'npm test',
        suites: [
          'compiler.test.ts',
          'bundler.test.ts',
          'sbom.test.ts',
          'workspace.test.ts',
          'diff.test.ts',
          'session.test.ts',
          'packages.test.ts',
          'wasm.test.ts',
          'adapters.test.ts',
          'abi.test.ts',
          'signing.test.ts',
          'vlir.test.ts',
          'vmir.test.ts',
          'native.test.ts',
          'linker.test.ts',
          'frontend_parsers.test.ts',
          'provenance.test.ts',
          'cli.test.ts',
        ],
      },
    };
  }

  if (cmd === 'deploy') {
    const targetId = (getFlag('target') ?? 'web').toLowerCase();
    const langId = (getFlag('language') ?? (targetId === 'web' ? 'typescript' : targetId === 'ios-arm64' ? 'swift' : targetId === 'android-arm64' ? 'kotlin' : 'c')).toLowerCase();
    const profile = (getFlag('profile') ?? (targetId === 'web' ? 'web-app' : targetId.includes('ios') || targetId.includes('android') ? 'mobile-app' : 'native-cli')) as AppProfile;
    const plan = createExportPlan({
      projectName: getFlag('name') ?? 'valdevra-app',
      languageId: langId,
      targetId,
      profile,
      availableToolchains: context?.toolchains,
    });
    const coreAudit = context?.projectAudit;
    const gates = evaluateReleaseGates(
      plan,
      context?.toolchains ?? [],
      coreAudit
        ? {
            coreAuditPassed: coreAudit.policyCompliantCore,
            coreAuditDetail: coreAudit.policyCompliantCore
              ? `Verified ${coreAudit.sourceScan?.filesScanned ?? 0} core file(s): 0 external runtime deps, 0 cycles.`
              : `Audit failed: ${coreAudit.coreThirdPartyRuntimeDeps} external runtime import(s) detected in core.`,
          }
        : undefined
    );
    const failed = gates.filter((g) => g.status === 'fail');
    const warns = gates.filter((g) => g.status === 'warn');
    return {
      command: rawInput,
      exitCode: failed.length > 0 ? 1 : 0,
      lines: [
        `cpc deploy --language ${langId} --target ${targetId} --profile ${profile} (preflight)`,
        `  Readiness: ${failed.length > 0 ? 'BLOCKED' : warns.length > 0 ? 'REQUIRES PREREQUISITES' : 'READY'}`,
        ...gates.map((g) => `  [${g.status.toUpperCase()}] ${g.name} — ${g.detail}`),
        '  Note: Valdevra does not silently deploy or sign artifacts without explicit credentials.',
      ],
      json: {
        preflightOnly: true,
        ready: failed.length === 0 && warns.length === 0,
        blocked: failed.length > 0,
        plan,
        gates,
      },
    };
  }

  if (cmd === 'analyze') {
    const inferredLang = context?.activeFileName
      ? inferLanguageFromFileName(context.activeFileName)?.languageId ?? 'typescript'
      : 'typescript';
    const langId = (getFlag('language') ?? inferredLang).toLowerCase();
    const targetId = (getFlag('target') ?? defaultTargetForLanguage(langId)).toLowerCase();
    const fileName =
      context?.activeFileName ??
      `sample.${getLanguageById(langId)?.extensions[0]?.replace('.', '') ?? 'txt'}`;
    const source =
      context?.activeSource ??
      'export interface Metric { id: number; }\nexport function score(x: number): number {\n  return x + 1;\n}\n';
    const result = compileSource({ source, fileName, languageId: langId, targetId, optimize: true });
    const rawLines = source.replace(/\r\n/g, '\n').split('\n');
    const blankLines = rawLines.filter((l) => l.trim().length === 0).length;
    const commentLines = rawLines.filter((l) => {
      const t = l.trim();
      return (
        t.startsWith('//') ||
        t.startsWith('/*') ||
        t.startsWith('*') ||
        t.startsWith('#') ||
        t.startsWith('<!--') ||
        (langId === 'erlang' && t.startsWith('%')) ||
        (langId === 'lua' && t.startsWith('--'))
      );
    }).length;
    const codeLines = Math.max(0, rawLines.length - blankLines - commentLines);
    const kindCounts: Record<string, number> = {};
    for (const node of result.vuir.nodes) {
      kindCounts[node.kind] = (kindCounts[node.kind] ?? 0) + 1;
    }
    const diagCounts = {
      error: result.diagnostics.filter((d) => d.severity === 'error').length,
      warning: result.diagnostics.filter((d) => d.severity === 'warning').length,
      info: result.diagnostics.filter((d) => d.severity === 'info').length,
    };
    const payload = {
      fileName,
      languageId: result.language.id,
      targetId: result.target.id,
      lines: {
        total: rawLines.length,
        code: codeLines,
        comments: commentLines,
        blank: blankLines,
      },
      bytes: {
        input: result.manifest.inputBytes,
        output: result.manifest.outputBytes,
      },
      vuir: {
        version: result.vuir.vuirVersion,
        nodeCount: result.vuir.metadata.nodeCount,
        kinds: kindCounts,
      },
      dependencies: result.vuir.dependencies,
      exports: result.vuir.exports,
      diagnostics: diagCounts,
      compatibility: result.compatibility.status,
      zeroMandatoryCoreDeps: true,
    };
    return {
      command: rawInput,
      exitCode: result.ok ? 0 : 1,
      lines: [
        `cpc analyze — ${fileName} (${result.language.name} → ${result.target.label})`,
        `  Lines:        ${rawLines.length} total (${codeLines} code · ${commentLines} comments · ${blankLines} blank)`,
        `  Size:         ${result.manifest.inputBytes} B input → ${result.manifest.outputBytes} B output`,
        `  VUIR v${result.vuir.vuirVersion}:  ${result.vuir.metadata.nodeCount} nodes (${Object.entries(kindCounts).map(([k, v]) => `${k}:${v}`).join(', ') || 'none'})`,
        `  Imports/Deps: ${result.vuir.dependencies.length} · Exports: ${result.vuir.exports.length}`,
        `  Diagnostics:  ${diagCounts.error} errors · ${diagCounts.warning} warnings · ${diagCounts.info} info`,
        `  Status:       ${result.compatibility.status} · Zero mandatory core deps`,
      ],
      json: payload,
    };
  }

  if (cmd === 'verify') {
    const vs = context?.verifySummary;
    if (vs) {
      return {
        command: rawInput,
        exitCode: vs.ok ? 0 : 1,
        lines: [
          `cpc verify — ${vs.outDir} (${vs.buildId} · ${vs.algorithm.toUpperCase()})`,
          `  Result:   ${vs.ok ? 'VERIFIED' : 'FAILED'} (${vs.passed}/${vs.checked} artifacts valid)`,
          ...vs.results.map((r) => {
            const detail =
              r.status === 'ok'
                ? `${r.actualSha256?.slice(0, 12) ?? ''} (${r.actualBytes ?? 0} B)`
                : r.reason ?? r.status;
            return `  [${r.status.toUpperCase().padEnd(8)}] ${r.file} — ${detail}`;
          }),
        ],
        json: vs,
      };
    }
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        'cpc verify — Artifact integrity verification',
        '  Run `npm run cpc -- verify --out dist` locally after `cpc build --write` to verify SHA-256 checksums on disk.',
      ],
      json: { verified: false, reason: 'no-filesystem-in-browser-terminal' },
    };
  }

  if (cmd === 'deps') {
    const report = context?.ecosystemReport;
    if (report) {
      const lines = [
        `cpc deps — Package Ecosystems (${report.ecosystems.length} detected · ${report.allDependencies.length} unique deps)`,
        `  Reproducible: ${report.reproducible ? 'YES' : 'WARNINGS (missing lockfile)'}`,
        ...report.ecosystems.map(
          (e) =>
            `  [${e.lockfileStatus === 'present' ? 'LOCKED ' : 'NO LOCK'}] ${e.name.padEnd(14)} (${e.packageManager}) ${e.manifestFile} — ${e.dependencies.length} deps / ${e.devDependencies.length} dev`
        ),
        ...report.warnings.map((w) => `  [${w.severity.toUpperCase()}] ${w.code}: ${w.message}`),
      ];
      return {
        command: rawInput,
        exitCode: report.warnings.some((w) => w.severity === 'error') ? 1 : 0,
        lines,
        json: report,
      };
    }
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        'cpc deps — Package & Lockfile Inspector',
        '  Run `npm run cpc -- deps --dir .` locally to inspect manifests (npm/pnpm/yarn/bun, Composer, Cargo, Go, Python, Maven/Gradle, NuGet, RubyGems, Hex, Pub, CRAN).',
      ],
      json: { ecosystems: [], allDependencies: [], reproducible: true, warnings: [] },
    };
  }

  if (cmd === 'bench') {
    const langArg = getFlag('language')?.toLowerCase();
    const iterRaw = Number(getFlag('iterations') ?? '10');
    const iterations = Number.isFinite(iterRaw) ? Math.max(1, Math.min(50, Math.floor(iterRaw))) : 10;
    const optimize = !tokens.includes('--no-optimize');
    const report = benchmarkCompiler({ languageId: langArg, iterations, optimize });
    if (!report.ok) {
      return {
        command: rawInput,
        exitCode: 1,
        lines: [report.error ?? 'Benchmark failed.'],
        json: report,
      };
    }
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        `cpc bench — Live Valdevra Core Benchmark (${report.iterations} iterations · ${optimize ? 'optimize' : 'unoptimized'})`,
        `  Note: ${report.note}`,
        ...report.entries.map(
          (e) =>
            `  ${e.languageId.padEnd(12)} ${String(e.inputBytes).padStart(4)} B  min ${e.minMs.toFixed(2)}ms  med ${e.medianMs.toFixed(2)}ms  p95 ${e.p95Ms.toFixed(2)}ms  max ${e.maxMs.toFixed(2)}ms  (${e.bytesPerMs.toFixed(0)} B/ms)`
        ),
      ],
      json: report,
    };
  }

  if (cmd === 'wasm') {
    const fileName = getFlag('file') ?? context?.activeFileName ?? 'src/math.ts';
    const langId = getFlag('language')?.toLowerCase() ?? 'typescript';
    const source = context?.activeSource ?? 'export function add(a: number, b: number): number {\n  return a + b;\n}\nexport const answer = 42;\n';
    const compiled = compileSource({
      source,
      fileName,
      languageId: langId,
      targetId: 'wasm32-wasi',
      optimize: true,
    });
    const wasm = compileVuirToWasm(compiled.vuir, source);
    return {
      command: rawInput,
      exitCode: wasm.ok ? 0 : 1,
      lines: [
        `cpc wasm — Direct i32 WebAssembly Emitter (${fileName})`,
        `  Status:    ${wasm.ok ? 'valid WebAssembly v1 binary' : 'failed / no lowerable i32 exports'}`,
        `  Size:      ${wasm.byteLength} bytes`,
        `  Sections:  ${wasm.sections.map((s) => `${s.name}(${s.size}B)`).join(', ') || 'none'}`,
        `  Exported:  ${wasm.loweredFunctions.map((f) => `${f.name}${f.signature}`).join(', ') || 'none'}`,
        ...(wasm.skippedDeclarations.length > 0
          ? [`  Skipped:   ${wasm.skippedDeclarations.join(', ')} (outside i32 subset)`]
          : []),
        `  Note:      ${wasm.note}`,
      ],
      json: {
        ok: wasm.ok,
        valid: wasm.valid,
        fileName,
        byteLength: wasm.byteLength,
        loweredFunctions: wasm.loweredFunctions,
        skippedDeclarations: wasm.skippedDeclarations,
        sections: wasm.sections,
        diagnostics: wasm.diagnostics,
        note: wasm.note,
      },
    };
  }

  if (cmd === 'abi') {
    const rawFormat = (getFlag('format') ?? 'c').toLowerCase();
    const validFormats: AbiFormat[] = ['c', 'dts', 'rust', 'csharp'];
    if (!validFormats.includes(rawFormat as AbiFormat)) {
      return {
        command: rawInput,
        exitCode: 1,
        lines: [`Unsupported ABI format "${rawFormat}". Expected one of: ${validFormats.join(', ')}.`],
        json: { ok: false, error: `Unsupported ABI format "${rawFormat}".`, validFormats },
      };
    }
    const format = rawFormat as AbiFormat;
    const fileName = getFlag('file') ?? context?.activeFileName ?? 'src/math.ts';
    const langId = getFlag('language')?.toLowerCase() ?? 'typescript';
    const moduleName = getFlag('name') ?? fileName.replace(/^.*\//, '').replace(/\.[^.]+$/, '') ?? 'valdevra_module';
    const source =
      context?.activeSource ?? 'export function add(a: number, b: number): number {\n  return a + b;\n}\nexport const answer = 42;\n';
    const compiled = compileSource({
      source,
      fileName,
      languageId: langId,
      targetId: 'wasm32-wasi',
      optimize: true,
    });
    const wasm = compileVuirToWasm(compiled.vuir, source);
    if (!wasm.ok) {
      return {
        command: rawInput,
        exitCode: 1,
        lines: [`cpc abi — ${wasm.note}`],
        json: { ok: false, diagnostics: wasm.diagnostics, note: wasm.note },
      };
    }
    const stub = generateAbiStub({
      moduleName,
      functions: wasm.loweredFunctions,
      format,
      libraryName: getFlag('lib'),
    });
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        `cpc abi — ${stub.format} binding (${stub.moduleName}${stub.extension} · ${stub.functionCount} export(s))`,
        ...stub.content.trimEnd().split('\n'),
      ],
      json: { ok: true, ...stub },
    };
  }

  if (cmd === 'adapters') {
    const langArg = getFlag('language')?.toLowerCase();
    const targetArg = getFlag('target')?.toLowerCase();
    const toolchains = context?.toolchains ?? [];

    if (langArg || targetArg) {
      const plan = evaluateAdapterPlan({
        languageId: langArg ?? 'c',
        targetId: targetArg ?? 'linux-x64',
        inputFile: context?.activeFileName ?? 'src/main.c',
        outputFile: 'dist/app',
        optimize: true,
        toolchains,
      });
      return {
        command: rawInput,
        exitCode: plan.status === 'unsupported-target' ? 1 : 0,
        lines: [
          `cpc adapters — ${plan.languageId} → ${plan.targetId}`,
          `  Status:    ${plan.status}`,
          `  Adapter:   ${plan.adapterId ?? 'none'}${plan.binary ? ` (${plan.binary})` : ''}`,
          `  Triple:    ${plan.targetTriple ?? 'n/a'}`,
          `  ABI:       ${plan.abi}`,
          `  Signing:   ${plan.signingStatus}`,
          `  Argv:      ${plan.argv.length > 0 ? plan.argv.join(' ') : '(managed)'}`,
          ...(plan.installHint && plan.status === 'missing-toolchain' ? [`  Install:   ${plan.installHint}`] : []),
          `  Reason:    ${plan.reason}`,
        ],
        json: plan,
      };
    }

    const items = TOOLCHAIN_ADAPTERS.map((a) => {
      const probe = toolchains.find((t) => t.binary === a.binary);
      return {
        id: a.id,
        binary: a.binary,
        name: a.name,
        classification: a.classification,
        languages: a.languages,
        capabilities: a.capabilities,
        available: Boolean(probe?.available),
        version: probe?.version ?? null,
        installHint: a.installHint,
      };
    });
    const presentCount = items.filter((i) => i.available).length;
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        `Toolchain Adapters (${items.length} declared · ${presentCount} detected on host):`,
        ...items.map(
          (i) =>
            `  ${i.available ? '✓' : '·'} ${i.binary.padEnd(10)} ${i.classification.padEnd(19)} ${i.available ? i.version ?? 'installed' : 'missing'}`
        ),
      ],
      json: { total: items.length, present: presentCount, adapters: items },
    };
  }

  if (cmd === 'signing') {
    const targetArg = (getFlag('target') ?? 'web').toLowerCase();
    const requireReleaseSigning = tokens.includes('--release');
    const plan = evaluateSigningPlan({
      targetId: targetArg,
      artifactPath: getFlag('artifact'),
      availableToolchains: context?.toolchains,
      requireReleaseSigning,
    });
    return {
      command: rawInput,
      exitCode: plan.status === 'unknown-target' ? 1 : 0,
      lines: [
        `cpc signing — ${plan.targetId} (${plan.provider ?? 'none'})`,
        `  Status:    ${plan.status} (${plan.signingStatus})`,
        ...(plan.binary ? [`  Tool:      ${plan.binary} (${plan.toolAvailable ? 'detected' : 'missing on host'})`] : []),
        ...(plan.missingEnvVars.length > 0 ? [`  Missing:   ${plan.missingEnvVars.join(', ')}`] : []),
        ...(plan.argvPreview.length > 0 ? [`  Command:   ${plan.binary} ${plan.argvPreview.join(' ')}`] : []),
        `  Note:      ${plan.note}`,
      ],
      json: plan,
    };
  }

  if (cmd === 'ir') {
    const layer = (getFlag('layer') ?? 'vlir').toLowerCase();
    const archArg = (getFlag('arch') ?? 'x86-64').toLowerCase();
    if (layer !== 'vuir' && layer !== 'vlir' && layer !== 'vmir') {
      return {
        command: rawInput,
        exitCode: 1,
        lines: [`Invalid IR layer "${layer}". Expected vuir, vlir, or vmir.`],
      };
    }
    if (archArg !== 'x86-64' && archArg !== 'arm64') {
      return {
        command: rawInput,
        exitCode: 1,
        lines: [`Invalid arch "${archArg}". Expected x86-64 or arm64.`],
      };
    }
    const sourceFile = getFlag('file') ?? context?.activeFileName ?? 'src/math.ts';
    const source =
      context?.activeSource ?? 'export function add(a: number, b: number): number {\n  return a + b;\n}\nexport const answer = 42;\n';
    const langId = (getFlag('language') ?? 'typescript').toLowerCase();
    const compiled = compileSource({ source, fileName: sourceFile, languageId: langId, targetId: 'linux-x64', optimize: true });
    if (layer === 'vuir') {
      return {
        command: rawInput,
        exitCode: 0,
        lines: [
          `cpc ir --layer vuir — ${sourceFile}`,
          `  VUIR v${compiled.vuir.vuirVersion} · ${compiled.vuir.metadata.nodeCount} node(s)`,
        ],
        json: compiled.vuir,
      };
    }
    const vlirRaw = lowerVuirToVlir(compiled.vuir, source);
    const vlirOpt = optimizeVlir(vlirRaw);
    if (layer === 'vlir') {
      return {
        command: rawInput,
        exitCode: 0,
        lines: [
          `cpc ir --layer vlir — ${sourceFile}`,
          `  VLIR v${vlirOpt.module.vlirVersion} · ${vlirOpt.module.functions.length} fn(s) · ${vlirOpt.instructionsAfter} inst(s) (folded ${vlirOpt.constantsFolded}, simplified ${vlirOpt.algebraicSimplifications})`,
          ...(vlirOpt.module.skippedDeclarations.length > 0
            ? [`  Skipped:   ${vlirOpt.module.skippedDeclarations.join(', ')}`]
            : []),
        ],
        json: vlirOpt.module,
      };
    }
    const vmir = lowerVlirToVmir(vlirOpt.module, archArg);
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        `cpc ir --layer vmir --arch ${archArg} — ${sourceFile}`,
        `  VMIR v${vmir.vmirVersion} (${vmir.abi}) · ${vmir.functions.length} fn(s) · ${vmir.metadata.instructionCount} inst(s)`,
      ],
      json: vmir,
    };
  }

  if (cmd === 'native') {
    const archArg = (getFlag('arch') ?? 'x86-64').toLowerCase();
    const fmtArg = (getFlag('format') ?? 'elf64').toLowerCase();
    if (archArg !== 'x86-64' && archArg !== 'arm64') {
      return { command: rawInput, exitCode: 1, lines: [`Invalid --arch "${archArg}". Expected x86-64 or arm64.`] };
    }
    if (fmtArg !== 'elf64' && fmtArg !== 'pe-coff' && fmtArg !== 'macho64') {
      return { command: rawInput, exitCode: 1, lines: [`Invalid --format "${fmtArg}". Expected elf64, pe-coff, or macho64.`] };
    }
    const sourceFile = getFlag('file') ?? context?.activeFileName ?? 'src/math.ts';
    const inferredLang = inferLanguageFromFileName(sourceFile);
    const source =
      context?.activeSource ?? 'export function add(a: number, b: number): number {\n  return a + b;\n}\nexport const answer = 42;\n';
    const langId = (getFlag('language') ?? (inferredLang?.languageId || 'typescript')).toLowerCase();
    const parsed = parseLanguageToVlir({ languageId: langId, fileName: sourceFile, source });
    const vlir = parsed.ok
      ? optimizeVlir(parsed.vlir).module
      : optimizeVlir(lowerVuirToVlir(compileSource({ source, fileName: sourceFile, languageId: langId, targetId: archArg === 'arm64' ? 'linux-arm64' : 'linux-x64', optimize: true }).vuir, source)).module;
    const emitted = emitNativeObject(vlir, {
      arch: archArg as NativeArch,
      format: fmtArg as NativeObjectFormat,
    });
    return {
      command: rawInput,
      exitCode: emitted.ok ? 0 : 1,
      lines: [
        `cpc native — ${emitted.format} (${emitted.arch})`,
        `  Bytes:     ${emitted.byteLength}`,
        `  Symbols:   ${emitted.symbols.map((s) => `${s.name} (+${s.offset}, ${s.size}B)`).join(', ') || 'none'}`,
        ...(emitted.undefinedSymbols && emitted.undefinedSymbols.length > 0
          ? [`  Externs:   ${emitted.undefinedSymbols.join(', ')}`]
          : []),
        ...(emitted.relocationCount !== undefined && emitted.relocationCount > 0
          ? [`  Relas:     ${emitted.relocationCount}`]
          : []),
        ...(emitted.skippedFunctions.length > 0 ? [`  Skipped:   ${emitted.skippedFunctions.join(', ')}`] : []),
        `  Note:      ${emitted.note}`,
      ],
      json: {
        ok: emitted.ok,
        arch: emitted.arch,
        format: emitted.format,
        byteLength: emitted.byteLength,
        symbols: emitted.symbols,
        ...(emitted.undefinedSymbols ? { undefinedSymbols: emitted.undefinedSymbols } : {}),
        ...(emitted.relocationCount !== undefined ? { relocationCount: emitted.relocationCount } : {}),
        skippedFunctions: emitted.skippedFunctions,
        diagnostics: emitted.diagnostics,
        note: emitted.note,
      },
    };
  }

  if (cmd === 'link-obj') {
    return {
      command: rawInput,
      exitCode: 1,
      lines: [
        'cpc link-obj requires local ELF64 .o files on disk via the terminal CLI:',
        '  npm run cpc -- link-obj --obj dist/math.o --obj dist/main.o --entry main --write --out dist/app',
      ],
      json: {
        ok: false,
        error: 'link-obj requires local filesystem .o inputs via bin/cpc.ts.',
      },
    };
  }

  if (cmd === 'link') {
    const entryName = getFlag('entry') ?? 'main';
    const rawArch = (getFlag('arch') ?? 'x86-64').toLowerCase();
    const arch = rawArch === 'arm64' || rawArch === 'aarch64' ? 'arm64' : 'x86-64';
    const rawFmt = (getFlag('format') ?? 'elf64').toLowerCase();
    const format: ExecutableFormat | null =
      rawFmt === 'elf64' || rawFmt === 'elf'
        ? 'elf64'
        : rawFmt === 'pe32+' || rawFmt === 'pe' || rawFmt === 'exe' || rawFmt === 'pe-coff'
        ? 'pe32+'
        : rawFmt === 'macho64' || rawFmt === 'mach-o' || rawFmt === 'macho'
        ? 'macho64'
        : null;
    if (!format) {
      return {
        command: rawInput,
        exitCode: 1,
        lines: [`Error: Unsupported --format "${rawFmt}". Expected elf64, pe32+, or macho64.`],
        json: { ok: false, error: `Unsupported format "${rawFmt}".` },
      };
    }
    const sourceFile = getFlag('file') ?? context?.activeFileName ?? 'src/main.c';
    const inferredLang = inferLanguageFromFileName(sourceFile);
    const langId = (getFlag('language') ?? (inferredLang?.languageId || 'c')).toLowerCase();
    const source = context?.activeSource ?? 'int main(void) {\n  return 42;\n}\n';
    const parsed = parseLanguageToVlir({ languageId: langId, fileName: sourceFile, source });
    const fallbackTarget =
      format === 'pe32+'
        ? (arch === 'arm64' ? 'windows-arm64' : 'windows-x64')
        : format === 'macho64'
        ? (arch === 'arm64' ? 'macos-arm64' : 'macos-x64')
        : (arch === 'arm64' ? 'linux-arm64' : 'linux-x64');
    const vlir = parsed.ok
      ? optimizeVlir(parsed.vlir).module
      : optimizeVlir(lowerVuirToVlir(compileSource({ source, fileName: sourceFile, languageId: langId, targetId: fallbackTarget, optimize: true }).vuir, source)).module;
    const linked = linkExecutable(vlir, { format, entryName, arch });
    const label =
      format === 'pe32+'
        ? `PE32+ static executable (windows-${arch}, W^X/DEP)`
        : format === 'macho64'
        ? `Mach-O 64 static executable (macos-${arch}, unsigned)`
        : `ELF64 static executable (linux-${arch}, zero libc)`;
    return {
      command: rawInput,
      exitCode: linked.ok ? 0 : 1,
      lines: [
        `cpc link — ${label}`,
        `  Format:    ${linked.format}`,
        `  Entry:     _start -> ${linked.entrySymbol} @ 0x${linked.entryPoint.toString(16)}`,
        `  Arch:      ${linked.arch}`,
        `  Bytes:     ${linked.byteLength}`,
        `  Symbols:   ${linked.linkedSymbols.map((s) => `${s.name} (0x${s.vaddr.toString(16)})`).join(', ') || 'none'}`,
        `  Note:      ${linked.note}`,
      ],
      json: {
        ok: linked.ok,
        format: linked.format,
        arch: linked.arch,
        entryPoint: linked.entryPoint,
        entrySymbol: linked.entrySymbol,
        byteLength: linked.byteLength,
        linkedSymbols: linked.linkedSymbols,
        skippedFunctions: linked.skippedFunctions,
        diagnostics: linked.diagnostics,
        note: linked.note,
      },
    };
  }

  if (cmd === 'wasm-run') {
    const positional: string[] = [];
    for (let i = 1; i < tokens.length; i++) {
      const t = tokens[i];
      if (t.startsWith('--')) {
        if (!t.includes('=') && i + 1 < tokens.length && !tokens[i + 1].startsWith('--')) i++;
        continue;
      }
      positional.push(t);
    }
    const exportName = positional[0];
    if (!exportName) {
      return { command: rawInput, exitCode: 1, lines: ['Usage: cpc wasm-run <exportName> [intArg1 intArg2 ...] [--file <f>]'] };
    }
    const args = positional.slice(1).map((a) => Number(a));
    if (args.some((n) => !Number.isFinite(n))) {
      return { command: rawInput, exitCode: 1, lines: ['All wasm-run arguments must be finite integers.'] };
    }
    const sourceFile = getFlag('file') ?? context?.activeFileName ?? 'src/math.ts';
    const source =
      context?.activeSource ?? 'export function add(a: number, b: number): number {\n  return a + b;\n}\nexport const answer = 42;\n';
    const langId = (getFlag('language') ?? 'typescript').toLowerCase();
    const compiled = compileSource({ source, fileName: sourceFile, languageId: langId, targetId: 'wasm32-wasi', optimize: true });
    const wasmRes = compileVuirToWasm(compiled.vuir, source);
    if (!wasmRes.ok) {
      return { command: rawInput, exitCode: 1, lines: [wasmRes.note], json: wasmRes };
    }
    const exec = executeWasmInternal(wasmRes.bytes, exportName, args);
    return {
      command: rawInput,
      exitCode: exec.ok ? 0 : 1,
      lines: [
        `cpc wasm-run ${exportName}(${args.join(', ')}) [${exec.engine}]`,
        exec.ok ? `  Result:    ${exec.value} (${exec.steps} step(s))` : `  Error:     ${exec.error}`,
      ],
      json: { exportName, args, ...exec },
    };
  }

  if (cmd === 'provenance') {
    const report = auditProvenancePolicy();
    return {
      command: rawInput,
      exitCode: 0,
      lines: [
        `${report.policyName}`,
        `  Core 3P Runtime Deps: ${report.coreThirdPartyRuntimeDependencies}`,
        `  Registered Engines:   ${report.totalRegisteredEngines} (implemented=${report.statusBreakdown.implemented}, partial=${report.statusBreakdown.partial}, planned=${report.statusBreakdown.planned})`,
        `  Bootstrap Only:       ${report.bootstrapDependencies.map((b) => b.name).join(', ')}`,
        ...report.engines.map((e) => `  [${e.status.padEnd(11)}] ${e.policyEngine} (${e.ownership})`),
      ],
      json: report,
    };
  }

  if (cmd === 'clean') {
    return {
      command: rawInput,
      exitCode: 0,
      lines: ['Cleared in-memory build cache and transient artifact manifests.'],
      json: { cleared: true, target: 'in-memory-cache' },
    };
  }

  return {
    command: rawInput,
    exitCode: 1,
    lines: [`Unknown command "${cmd}". Run "cpc help" to view available commands.`],
  };
}

export interface BenchmarkEntry {
  languageId: string;
  targetId: string;
  fileName: string;
  inputBytes: number;
  vuirNodes: number;
  minMs: number;
  medianMs: number;
  p95Ms: number;
  maxMs: number;
  bytesPerMs: number;
}

export interface BenchmarkReport {
  ok: boolean;
  error?: string;
  compilerVersion: string;
  iterations: number;
  optimize: boolean;
  note: string;
  entries: BenchmarkEntry[];
}

export function benchmarkCompiler(options?: {
  languageId?: string;
  iterations?: number;
  optimize?: boolean;
}): BenchmarkReport {
  const iterations = Math.max(1, Math.min(50, Math.floor(options?.iterations ?? 10)));
  const optimize = options?.optimize ?? true;
  const note =
    'Measured live on the current runtime for Valdevra Core frontend/VUIR processing only (excludes external native toolchain execution).';

  let samples = SAMPLE_FILES.filter((s, idx, arr) => arr.findIndex((x) => x.languageId === s.languageId) === idx);
  if (options?.languageId) {
    const wanted = options.languageId.toLowerCase();
    samples = samples.filter((s) => s.languageId === wanted);
    if (samples.length === 0) {
      return {
        ok: false,
        error: `Unknown language "${options.languageId}". Run "cpc languages".`,
        compilerVersion: COMPILER_VERSION,
        iterations,
        optimize,
        note,
        entries: [],
      };
    }
  }

  const now = () => (typeof performance !== 'undefined' ? performance.now() : Date.now());
  const entries: BenchmarkEntry[] = samples.map((sample) => {
    const durations: number[] = [];
    let lastBytes = 0;
    let lastNodes = 0;
    for (let i = 0; i < iterations; i++) {
      const start = now();
      const res = compileSource({
        source: sample.content,
        fileName: sample.fileName,
        languageId: sample.languageId,
        targetId: sample.defaultTarget,
        optimize,
      });
      const elapsed = Math.max(0.001, now() - start);
      durations.push(elapsed);
      lastBytes = res.manifest.inputBytes;
      lastNodes = res.vuir.metadata.nodeCount;
    }
    durations.sort((a, b) => a - b);
    const minMs = Number(durations[0].toFixed(3));
    const maxMs = Number(durations[durations.length - 1].toFixed(3));
    const medianMs = Number(durations[Math.floor((durations.length - 1) / 2)].toFixed(3));
    const p95Idx = Math.min(durations.length - 1, Math.ceil(durations.length * 0.95) - 1);
    const p95Ms = Number(durations[p95Idx].toFixed(3));
    const bytesPerMs = Number((lastBytes / Math.max(0.001, medianMs)).toFixed(1));
    return {
      languageId: sample.languageId,
      targetId: sample.defaultTarget,
      fileName: sample.fileName,
      inputBytes: lastBytes,
      vuirNodes: lastNodes,
      minMs,
      medianMs,
      p95Ms,
      maxMs,
      bytesPerMs,
    };
  });

  return {
    ok: true,
    compilerVersion: COMPILER_VERSION,
    iterations,
    optimize,
    note,
    entries,
  };
}
