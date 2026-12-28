/**
 * Valdevra CPC — Implementation Provenance & Absolute Self-Development Policy Register
 *
 * Implements Policy §10 (Dependency & Source-Code Provenance), §11 (Bootstrap
 * Documentation), §12 (External Environment Boundary), and §14 (Honest
 * Production Completion Criteria).
 *
 * Every status entry is intentionally honest: partial subsets and planned
 * subsystems are NEVER marked complete.
 */

export type ProvenanceStatus = 'implemented' | 'partial' | 'bootstrap-only' | 'planned';

export interface ComponentProvenance {
  id: string;
  name: string;
  policyEngine: string;
  sourceFiles: string[];
  author: 'Valdevra Studio';
  ownership: 'valdevra-owned' | 'external-bootstrap' | 'external-environment';
  internalDependencies: string[];
  thirdPartyExposure: 'none' | 'bootstrap-build-only' | 'os-interface-only';
  generatedCodeProvenance: 'hand-authored' | 'external-tooling';
  licensingStatus: 'first-party-owned' | 'third-party-bootstrap' | 'platform-boundary';
  status: ProvenanceStatus;
  verificationSuites: string[];
  limitations: string;
}

export interface BootstrapDependency {
  name: string;
  role: string;
  scope: 'bootstrap-build-only';
  selfHostingExitCondition: string;
}

export interface ProvenanceAuditReport {
  policyName: 'VALDEVRA CPC — ABSOLUTE SELF-DEVELOPMENT POLICY';
  coreThirdPartyRuntimeDependencies: 0;
  totalRegisteredEngines: number;
  statusBreakdown: Record<ProvenanceStatus, number>;
  bootstrapDependencies: BootstrapDependency[];
  engines: ComponentProvenance[];
  honestGaps: string[];
  policyCompliantCore: boolean;
}

export const BOOTSTRAP_DEPENDENCIES: BootstrapDependency[] = [
  {
    name: 'Node.js (v22)',
    role: 'Temporary host execution runtime for running the TypeScript CLI bootstrap during development.',
    scope: 'bootstrap-build-only',
    selfHostingExitCondition: 'Replaced once Valdevra native ELF64/PE/Mach-O runtime & linker compile CPC itself.',
  },
  {
    name: 'TypeScript (tsc)',
    role: 'Temporary type-checker and compiler used to compile CPC source during bootstrap phase.',
    scope: 'bootstrap-build-only',
    selfHostingExitCondition: 'Replaced when Valdevra self-hosted TypeScript/CPC frontend compiles src/core directly.',
  },
  {
    name: 'esbuild / Vite',
    role: 'Temporary development bundler for the Studio web workbench UI.',
    scope: 'bootstrap-build-only',
    selfHostingExitCondition: 'Replaced for core CLI/web bundling by src/core/bundler.ts once self-hosted.',
  },
];

export const COMPONENT_PROVENANCE_REGISTER: ComponentProvenance[] = [
  {
    id: 'internal-frontend-engine',
    name: 'Internal Language Frontend Engine',
    policyEngine: 'Frontend Engine',
    sourceFiles: ['src/core/frontends.ts', 'src/core/frontend_parsers.ts', 'src/core/samples.ts', 'src/core/workspace.ts'],
    author: 'Valdevra Studio',
    ownership: 'valdevra-owned',
    internalDependencies: ['types.ts', 'vuir.ts', 'vlir.ts', 'registry.ts'],
    thirdPartyExposure: 'none',
    generatedCodeProvenance: 'hand-authored',
    licensingStatus: 'first-party-owned',
    status: 'partial',
    verificationSuites: ['compiler.test.ts', 'workspace.test.ts', 'frontend_parsers.test.ts'],
    limitations: 'Full internal frontends for JS/TS, HTML, CSS, JSON, and PHP subset plus dedicated pure-i32 VLIR function parsers for all 20 registered languages; full type checkers, control flow, memory models, and standard libraries remain in progress.',
  },
  {
    id: 'internal-semantic-engine',
    name: 'Internal Semantic Engine',
    policyEngine: 'Semantic Engine',
    sourceFiles: ['src/core/frontends.ts', 'src/core/vuir.ts', 'src/core/vlir.ts'],
    author: 'Valdevra Studio',
    ownership: 'valdevra-owned',
    internalDependencies: ['types.ts'],
    thirdPartyExposure: 'none',
    generatedCodeProvenance: 'hand-authored',
    licensingStatus: 'first-party-owned',
    status: 'partial',
    verificationSuites: ['compiler.test.ts', 'vlir.test.ts'],
    limitations: 'Validates VUIR schema, duplicate symbols, CFG/SSA invariants, and terminator legality; full multi-language type checkers (generics, lifetimes, borrow checking) remain in progress.',
  },
  {
    id: 'internal-vuir-engine',
    name: 'Internal VUIR Engine (v1.0.0)',
    policyEngine: 'VUIR Engine',
    sourceFiles: ['src/core/vuir.ts'],
    author: 'Valdevra Studio',
    ownership: 'valdevra-owned',
    internalDependencies: ['types.ts'],
    thirdPartyExposure: 'none',
    generatedCodeProvenance: 'hand-authored',
    licensingStatus: 'first-party-owned',
    status: 'implemented',
    verificationSuites: ['compiler.test.ts'],
    limitations: 'Versioned, serializable, validated, and optimized VUIR v1.0.0 with zero third-party deps.',
  },
  {
    id: 'internal-vlir-engine',
    name: 'Internal VLIR Engine (v1.0.0)',
    policyEngine: 'Low-Level IR Engine',
    sourceFiles: ['src/core/vlir.ts'],
    author: 'Valdevra Studio',
    ownership: 'valdevra-owned',
    internalDependencies: ['types.ts'],
    thirdPartyExposure: 'none',
    generatedCodeProvenance: 'hand-authored',
    licensingStatus: 'first-party-owned',
    status: 'implemented',
    verificationSuites: ['vlir.test.ts'],
    limitations: 'Typed SSA-lite CFG IR with validation, constant folding, algebraic simplification, dead-block elimination, and JSON round-trip. Lowering covers pure i32 functions/constants.',
  },
  {
    id: 'internal-vmir-engine',
    name: 'Internal VMIR Engine (v1.0.0)',
    policyEngine: 'Machine IR Engine',
    sourceFiles: ['src/core/vmir.ts'],
    author: 'Valdevra Studio',
    ownership: 'valdevra-owned',
    internalDependencies: ['types.ts', 'vlir.ts'],
    thirdPartyExposure: 'none',
    generatedCodeProvenance: 'hand-authored',
    licensingStatus: 'first-party-owned',
    status: 'implemented',
    verificationSuites: ['vmir.test.ts'],
    limitations: 'Targets x86-64 (SysV AMD64) and ARM64 (AAPCS64) with physical register pools, stack-spill allocation, validation, and serialization.',
  },
  {
    id: 'internal-optimization-engine',
    name: 'Internal Optimization Engine',
    policyEngine: 'Optimization Engine',
    sourceFiles: ['src/core/vuir.ts', 'src/core/vlir.ts', 'src/core/bundler.ts'],
    author: 'Valdevra Studio',
    ownership: 'valdevra-owned',
    internalDependencies: ['types.ts'],
    thirdPartyExposure: 'none',
    generatedCodeProvenance: 'hand-authored',
    licensingStatus: 'first-party-owned',
    status: 'partial',
    verificationSuites: ['compiler.test.ts', 'vlir.test.ts', 'bundler.test.ts'],
    limitations: 'Constant folding, dead-code/block elimination, algebraic simplification, and web tree-shaking implemented; loop optimizations, LICM, and inlining are planned.',
  },
  {
    id: 'internal-native-codegen-engine',
    name: 'Internal Native Code Generation Engine',
    policyEngine: 'Native Code Generation Engine',
    sourceFiles: ['src/core/native.ts'],
    author: 'Valdevra Studio',
    ownership: 'valdevra-owned',
    internalDependencies: ['types.ts', 'vlir.ts'],
    thirdPartyExposure: 'none',
    generatedCodeProvenance: 'hand-authored',
    licensingStatus: 'first-party-owned',
    status: 'partial',
    verificationSuites: ['native.test.ts'],
    limitations: 'Real x86-64 and ARM64 machine-code encoding for single-block pure i32 arithmetic/bitwise functions; control-flow branches, floating-point SSE/NEON, and multi-function calls are planned.',
  },
  {
    id: 'internal-assembly-engine',
    name: 'Internal Assembly Engine',
    policyEngine: 'Assembly Engine',
    sourceFiles: ['src/core/native.ts', 'src/core/vmir.ts'],
    author: 'Valdevra Studio',
    ownership: 'valdevra-owned',
    internalDependencies: ['types.ts', 'vlir.ts'],
    thirdPartyExposure: 'none',
    generatedCodeProvenance: 'hand-authored',
    licensingStatus: 'first-party-owned',
    status: 'partial',
    verificationSuites: ['native.test.ts', 'vmir.test.ts'],
    limitations: 'Directly encodes x86-64 and ARM64 instructions to bytes; standalone textual asm lexer/parser is planned.',
  },
  {
    id: 'internal-linking-engine',
    name: 'Internal Linking Engine',
    policyEngine: 'Linking Engine',
    sourceFiles: ['src/core/native.ts', 'src/core/linker.ts'],
    author: 'Valdevra Studio',
    ownership: 'valdevra-owned',
    internalDependencies: ['types.ts', 'vlir.ts'],
    thirdPartyExposure: 'none',
    generatedCodeProvenance: 'hand-authored',
    licensingStatus: 'first-party-owned',
    status: 'partial',
    verificationSuites: ['native.test.ts', 'linker.test.ts'],
    limitations: 'Emits relocatable ELF64/PE-COFF/Mach-O 64 objects (.o/.obj) AND statically links standalone zero-libc Linux x86-64 and ARM64 ELF64 executables (ET_EXEC, R+X only); dynamic linking, PE32+/Mach-O executables, and multi-object relocation linking remain planned.',
  },
  {
    id: 'internal-runtime-engine',
    name: 'Internal Runtime Engine',
    policyEngine: 'Runtime Engine',
    sourceFiles: ['src/core/wasm.ts'],
    author: 'Valdevra Studio',
    ownership: 'valdevra-owned',
    internalDependencies: ['types.ts'],
    thirdPartyExposure: 'none',
    generatedCodeProvenance: 'hand-authored',
    licensingStatus: 'first-party-owned',
    status: 'partial',
    verificationSuites: ['wasm.test.ts'],
    limitations: 'Pure-TS WebAssembly interpreter with imports, data segments, linear memory, globals, structured control flow (block/loop/if/else/br/br_if), resource limits, and wired in-memory WASI Preview 1 host (fd_write/proc_exit); GC, threads, exceptions, and native language runtimes remain planned.',
  },
  {
    id: 'internal-binary-engine',
    name: 'Internal Binary Engine',
    policyEngine: 'Binary Engine',
    sourceFiles: ['src/core/native.ts', 'src/core/wasm.ts', 'src/core/abi.ts'],
    author: 'Valdevra Studio',
    ownership: 'valdevra-owned',
    internalDependencies: ['types.ts', 'vlir.ts'],
    thirdPartyExposure: 'none',
    generatedCodeProvenance: 'hand-authored',
    licensingStatus: 'first-party-owned',
    status: 'implemented',
    verificationSuites: ['native.test.ts', 'wasm.test.ts', 'abi.test.ts'],
    limitations: 'Reads, writes, and structurally validates ELF64, PE/COFF, Mach-O 64 relocatable objects and WebAssembly v1 binaries with zero third-party deps.',
  },
  {
    id: 'internal-wasm-engine',
    name: 'Internal WebAssembly Engine',
    policyEngine: 'WebAssembly Engine',
    sourceFiles: ['src/core/wasm.ts'],
    author: 'Valdevra Studio',
    ownership: 'valdevra-owned',
    internalDependencies: ['types.ts'],
    thirdPartyExposure: 'none',
    generatedCodeProvenance: 'hand-authored',
    licensingStatus: 'first-party-owned',
    status: 'partial',
    verificationSuites: ['wasm.test.ts'],
    limitations: 'Internal binary encoder, decoder, validator, pure-TS interpreter (imports, data segments, linear memory, globals, block/loop/if/else/br/br_if), WAT subset parser, and wired in-memory WASI Preview 1 host with zero host WebAssembly delegation; operand-stack type checking, tables, and float/SIMD ops remain planned.',
  },
  {
    id: 'internal-platform-engine',
    name: 'Internal Platform Engine',
    policyEngine: 'Platform Engine',
    sourceFiles: ['src/core/registry.ts', 'src/core/signing.ts', 'src/core/abi.ts', 'src/core/adapters.ts'],
    author: 'Valdevra Studio',
    ownership: 'valdevra-owned',
    internalDependencies: ['types.ts'],
    thirdPartyExposure: 'os-interface-only',
    generatedCodeProvenance: 'hand-authored',
    licensingStatus: 'first-party-owned',
    status: 'partial',
    verificationSuites: ['signing.test.ts', 'abi.test.ts', 'adapters.test.ts'],
    limitations: 'Models 10 OS/arch targets, ABI stubs (C, d.ts, Rust, C#), and distribution signing requirements; external OS signing tools remain platform authorization boundaries per Policy §12.',
  },
  {
    id: 'internal-packaging-engine',
    name: 'Internal Packaging Engine',
    policyEngine: 'Packaging Engine',
    sourceFiles: ['src/core/bundler.ts', 'src/core/sbom.ts', 'src/core/packages.ts', 'src/core/digest.ts'],
    author: 'Valdevra Studio',
    ownership: 'valdevra-owned',
    internalDependencies: ['types.ts', 'pipeline.ts', 'registry.ts'],
    thirdPartyExposure: 'none',
    generatedCodeProvenance: 'hand-authored',
    licensingStatus: 'first-party-owned',
    status: 'implemented',
    verificationSuites: ['bundler.test.ts', 'sbom.test.ts', 'packages.test.ts'],
    limitations: 'Internal web bundler, CycloneDX 1.5 SBOM generator, user-project ecosystem manifest auditor, and offline fnv1a-256 digester.',
  },
];

export function auditProvenancePolicy(): ProvenanceAuditReport {
  const statusBreakdown: Record<ProvenanceStatus, number> = {
    implemented: 0,
    partial: 0,
    'bootstrap-only': 0,
    planned: 0,
  };
  for (const entry of COMPONENT_PROVENANCE_REGISTER) {
    statusBreakdown[entry.status] += 1;
  }

  const honestGaps = [
    'All 20 languages have dedicated pure-i32 VLIR function parsers alongside JS/TS/HTML/CSS/JSON/PHP frontends, while full language grammars, type checkers, control flow, memory models, and standard libraries remain in progress.',
    'Internal static linker now produces standalone zero-libc Linux x86-64 and ARM64 ELF64 executables (ET_EXEC, R+X only), while dynamic linking, PE32+/Mach-O executables, and multi-object relocation linking remain planned.',
    'Internal WebAssembly engine now executes function imports, data segments, linear memory, globals, structured control flow, and wired in-memory WASI Preview 1 calls (fd_write/proc_exit); operand-stack type checking, tables, and float/SIMD ops remain planned.',
    'Self-hosting milestone (CPC compiling its own source without Node/tsc bootstrap) has not yet been achieved.',
    'Distribution code signing (Apple codesign, Android apksigner, Windows signtool) remains an external OS authorization boundary.',
  ];

  const policyCompliantCore = COMPONENT_PROVENANCE_REGISTER.every(
    (e) => e.ownership === 'valdevra-owned' && e.thirdPartyExposure !== 'bootstrap-build-only'
  );

  return {
    policyName: 'VALDEVRA CPC — ABSOLUTE SELF-DEVELOPMENT POLICY',
    coreThirdPartyRuntimeDependencies: 0,
    totalRegisteredEngines: COMPONENT_PROVENANCE_REGISTER.length,
    statusBreakdown,
    bootstrapDependencies: BOOTSTRAP_DEPENDENCIES,
    engines: COMPONENT_PROVENANCE_REGISTER,
    honestGaps,
    policyCompliantCore,
  };
}
