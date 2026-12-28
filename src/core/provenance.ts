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
    limitations: 'Full internal frontends for JS/TS, HTML, CSS, JSON, and PHP subset, plus dedicated per-language VLIR structured control-flow, recursion, stack-array (including 1-based Lua/R indexing and Erlang multi-clause pattern matching), and zero-libc Linux stdout I/O lowering across ALL 20 registered programming languages; full language type checkers, heap/object/string memory models, exceptions, async/concurrency, and standard libraries remain in progress.',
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
    limitations: 'Typed SSA-lite CFG IR with validation, store_local/load_local mutable stack slots, alloca_array/load_elem/store_elem fixed-size stack arrays, br/br_if branches, constant folding, algebraic simplification, dead-block elimination, and JSON round-trip. Lowering covers i32 functions, constants, calls, loops, and stack arrays.',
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
    limitations: 'Constant folding, pure-leaf single-block function inlining, algebraic/bitwise/self/double-negation identities, strength reduction (power-of-2 mul -> shl, mul -1 -> neg, div_s/rem_s 1), constant & degenerate branch folding, dead-block elimination, dominator-based natural-loop invariant code motion (LICM), intra-block store-to-load forwarding, local CSE with commutative canonicalization, fixed-point dead instruction elimination (DCE), and web tree-shaking implemented; loop unrolling and multi-block inlining remain planned.',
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
    limitations: 'Real x86-64 and ARM64 machine-code encoding for pure i32 arithmetic, bitwise, shifts, integer comparisons, inter-function calls, multi-block CFGs with mutable stack locals and branches, fixed-size stack arrays, and Linux zero-libc stdio (write_str/write_err_str via RIP-relative/ADRP+ADD .rodata + SYS_write fd=1/2, write_i32 via __valdevra_print_i32, read_i32 via __valdevra_read_i32 SYS_read fd=0); floating-point SSE/NEON, heap allocation, and switch tables are planned.',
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
    limitations: 'Emits standard relocatable ELF64 objects (.o with .text, .rodata, .rela.text, and SHN_UNDEF externs), PE/COFF (.obj), and Mach-O 64 (.o), statically links BOTH single-module VLIR and multi-object raw ELF64 (.o + .o) images into W^X/R+X executables with separate PF_R .rodata segments, standard ELF64 relocation patching (R_X86_64_PC32/PLT32, R_AARCH64_CALL26, R_AARCH64_ADR_PREL_PG_HI21, R_AARCH64_ADD_ABS_LO12_NC), duplicate-symbol (LNK-006), arch-mismatch (LNK-007), invalid-object (LNK-008), unresolved-symbol (LNK-003), and unsupported-I/O (LNK-005) diagnostics, emits PE32+ executables with R-only .rodata and .idata import tables binding KERNEL32.DLL!ExitProcess, GetStdHandle, WriteFile, and ReadFile (full console stdin/stdout/stderr via ABI-aware __valdevra_write_str/__valdevra_print_i32/__valdevra_read_byte/__valdevra_read_i32 helpers), plus on-demand Linux zero-libc __valdevra_print_i32 and __valdevra_read_i32 helpers; dynamic linking, Authenticode signing, macOS libSystem I/O, and Apple codesign signing remain planned.',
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
    limitations: 'Pure-TS WebAssembly interpreter with all four v1 numeric value types (i32, i64 via BigInt, IEEE-754 f32/f64 with demote/promote/wrap/extend), full i32/i64 scalar opcodes (unsigned div/rem/cmp, clz/ctz/popcnt, shr_u/rotl/rotr, and all signed/unsigned 8/16/32-bit loads/stores), imports, funcref tables/elements, call_indirect, active & passive data segments, DataCount (section 12), Bulk Memory ops (memory.init/data.drop/memory.copy/memory.fill), linear memory, globals, structured control flow (block/loop/if/else/br/br_if), resource limits, and wired in-memory WASI Preview 1 host (fd_write/proc_exit); SIMD, GC, threads, exceptions, and native language runtimes remain planned.',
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
    limitations: 'Reads, writes, and structurally validates ELF64 (objects & ET_EXEC), PE/COFF (objects & PE32+ .exe), Mach-O 64 (objects & MH_EXECUTE), and WebAssembly v1 binaries with zero third-party deps.',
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
    limitations: 'Internal binary encoder, decoder, typed i32/i64/f32/f64 operand-stack validator, pure-TS interpreter (imports, funcref tables/elements, call_indirect, active & passive data segments, DataCount section 12, Bulk Memory memory.init/data.drop/memory.copy/memory.fill, 64-bit BigInt i64 arithmetic/shifts/memory/wrap/extend, IEEE-754 f32/f64 arithmetic/sqrt/abs/neg/memory/conversions/demote/promote, linear memory, globals, block/loop/if/else/br/br_if), WAT subset parser, and wired in-memory WASI Preview 1 host with zero host WebAssembly delegation; SIMD ops remain planned.',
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
    'All 20 of 20 registered programming languages now lower dedicated per-language structured control flow, recursion, fixed-size i32 stack arrays (including authentic 1-based indexing in Lua/R and multi-clause pattern matching in Erlang), and zero-libc Linux stdout I/O directly to native ELF64 executables; full language grammars, type checkers, heap/string memory models, exceptions, concurrency, and standard libraries remain in progress.',
    'Internal static linker now emits standard relocatable ELF64 objects (.o with .rodata, .rela.text, SHN_UNDEF externs) and links BOTH single-module VLIR and multi-object raw ELF64 (.o + .o) files into W^X/R+X executables with separate PF_R .rodata segments and Linux zero-libc SYS_write stdout I/O (verified cross-language native x86-64 execution), plus structurally valid Windows PE32+ executables with R-only .rodata and .idata import tables binding KERNEL32.DLL!ExitProcess, GetStdHandle, WriteFile, and ReadFile for full console stdin/stdout/stderr (x86-64 & ARM64) and unsigned macOS Mach-O 64 executables; macOS libSystem I/O, Authenticode/macOS codesign signing, floating-point SSE/NEON, and dynamic linking remain planned.',
    'Internal WebAssembly engine now executes all four v1 numeric value types (i32, i64 via BigInt, IEEE-754 f32 & f64) and full i32/i64 scalar opcode coverage (0x28..0x3e memory loads/stores, 0x45..0x66 signed/unsigned/float comparisons, 0x67..0x8a arithmetic/unsigned div-rem/clz/ctz/popcnt/shifts/rotates) with typed operand-stack validation, funcref tables, element segments, call_indirect, function imports, active & passive data segments (DataCount section 12), Bulk Memory ops (memory.init, data.drop, memory.copy, memory.fill), linear memory, globals, structured control flow, and wired in-memory WASI Preview 1 calls (fd_write/proc_exit) with zero host WebAssembly delegation; SIMD, GC, threads, and exception handling remain planned.',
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
