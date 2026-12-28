# Valdevra Cross-Platform Compiler (`cpc`)

Independent multi-language compiler workbench, Web bundler, VUIR intermediate representation engine, and `cpc` CLI (`v0.9.0-web-milestone` · VUIR `v1.0.0`).

The compiler core (`src/core`) has **zero mandatory third-party runtime dependencies**, **zero circular dependencies**, and **no dependency on Valdevra.js**.

## Quick Start

```bash
npm install
npm run dev          # Start Workbench UI + API server on http://localhost:3000
npm test             # Run all 19 unit test suites (node:test via tsx)
npm run typecheck    # Type-check with tsc --noEmit
npm run lint         # Alias for tsc --noEmit
npm run build        # Build production frontend bundle with Vite
npm run benchmark    # Run frontend/VUIR latency benchmark
npm run verify       # Full gate: typecheck + tests + build + cpc audit --repo
```

## Architecture (`src/core`)

26 acyclic, zero-dependency, browser- and Node-compatible TypeScript modules (`0` circular dependencies, `0` external runtime imports, `0` host `WebAssembly.*` delegation):

- **IR & Compilation Core**: `types.ts`, `digest.ts`, `registry.ts`, `vuir.ts` (`VUIR v1.0.0`), `vlir.ts` (`VLIR v1.0.0`), `vmir.ts` (`VMIR v1.0.0`), `frontends.ts`, `frontend_parsers.ts` (all 20 programming languages lowering structured control flow, recursion, stack arrays, and zero-libc Linux stdout I/O), `pipeline.ts`, `compiler.ts`.
- **Native, Linking & WebAssembly Engines**: `native.ts` (x86-64/ARM64 machine-code encoding, ELF64 `.o` with `.rodata`/`.rela.text`/`SHN_UNDEF` externs, PE/COFF `.obj`, Mach-O 64 `.o`, binary inspector), `linker.ts` (single-module VLIR + multi-object raw `.o + .o` ELF64 static linker, standalone PE32+ and Mach-O 64 emitters with W^X enforcement), `wasm.ts` (pure-TS WebAssembly encoder, decoder, operand-stack type validator, interpreter with `table`/`elem`/`call_indirect`, WAT subset parser, wired in-memory WASI Preview 1 host), `abi.ts`.
- **Ecosystem, Packaging & Governance**: `bundler.ts`, `packages.ts`, `diff.ts`, `sbom.ts`, `signing.ts`, `adapters.ts`, `provenance.ts`, `auditor_scan.ts`, `auditor.ts`, `workspace.ts`, `samples.ts`, `index.ts`.

## `cpc` CLI

Run locally with `npm run cpc -- <command> [options]`:

```bash
npm run cpc -- languages
npm run cpc -- targets
npm run cpc -- backends --target web
npm run cpc -- interop --language rust
npm run cpc -- compile --language typescript --target web --optimize
npm run cpc -- build --optimize --write --out dist
npm run cpc -- verify --out dist
npm run cpc -- clean --write --out dist
npm run cpc -- wasm --file src/app.ts --write --out dist/app.wasm
npm run cpc -- wasm-run add 20 22 --file src/app.ts
npm run cpc -- ir --layer vmir --arch x86-64
npm run cpc -- native --file math.rs --format elf64 --write --out dist/math.o
npm run cpc -- link --file main.c --format elf64 --arch x86-64 --write --out dist/app
npm run cpc -- link-obj --obj dist/math.o --obj dist/main.o --entry main --write --out dist/app
npm run cpc -- provenance
npm run cpc -- export --name my-app --language c --target linux-x64
npm run cpc -- audit --name my-app --language typescript --target web
npm run cpc -- audit --repo --json
npm run cpc -- sbom --dir ./my-web-app --write --out sbom.cdx.json
npm run cpc -- deps --dir . --json
npm run cpc -- bench --language typescript --iterations 5
npm run cpc -- init --name my-app --write --out cpc.config.json
npm run cpc -- doctor
npm run cpc -- toolchains
npm run cpc -- test
```

Add `--json` to inspect structured output. All filesystem operations (`--file`, `--obj`, `--dir`, `--out`, `init --write`, `sbom --write`, `create --write`, `verify`, `clean --write`) enforce workspace-root containment and refuse symlinks including intermediate ancestor directories.

### Artifact Manifest & Verification

- Offline core builds emit deterministic **`fnv1a-256`** digests so browser and Node environments produce identical metadata without platform crypto dependencies.
- `cpc build --write`, `cpc wasm --write`, `cpc native --write`, `cpc link --write`, and `cpc link-obj --write` compute host **`SHA-256`** checksums for written outputs; `cpc verify --out dist` verifies every file listed in `dist/manifest.json` (exiting `1` on missing, mismatched, escaping, or symlinked files).

## Programmatic API

```ts
import { createCompiler } from './src/core';

const compiler = createCompiler({ projectName: 'demo-app', maxCacheEntries: 128 });
const controller = new AbortController();

const result = await compiler.compileAsync(
  {
    source: 'export const value: number = 20 + 22;',
    fileName: 'src/math.ts',
    languageId: 'typescript',
    targetId: 'web',
    optimize: true,
  },
  { signal: controller.signal }
);

console.log(result.ok, result.manifest.backend, result.outputCode);
console.log(compiler.listInteropContracts());
compiler.dispose();
```

Plugins registered via `compiler.registerPlugin()` must follow semver, declare `sandboxed: true`, use valid plugin kinds, and cannot request unrestricted permissions (`*`, `fs:write:root`, `exec:unrestricted`, `env:modify`, `net:unrestricted`).

## Server API (`server.ts`)

- `GET /api/doctor` — Core health and host toolchain summary.
- `GET /api/toolchains` — Probes 24 compiler/runtime specs (`?refresh=1` bypasses the 30s cache).
- `GET /api/audit` — Runs the zero-import static core scanner (`src/core/*.ts`) for external runtime imports, cycles, host WASM delegation, Valdevra.js coupling, placeholder markers, and companion test suites.
- `POST /api/compile-native` — Isolated temp-directory checks using installed host tools without executing untrusted output binaries. Reports `digestAlgorithm: 'sha256'`. Refuses Perl compile-time `BEGIN`/`CHECK`/`UNITCHECK` blocks with HTTP `422`. TypeScript single-file checks pass `--ignoreConfig` with `cwd: tmpDir` for TypeScript 7 compatibility.

## Verified Boundaries & Current Status

- **Tests:** 19 suites (`compiler.test.ts`, `bundler.test.ts`, `sbom.test.ts`, `workspace.test.ts`, `diff.test.ts`, `session.test.ts`, `packages.test.ts`, `wasm.test.ts`, `adapters.test.ts`, `abi.test.ts`, `signing.test.ts`, `vlir.test.ts`, `vmir.test.ts`, `native.test.ts`, `linker.test.ts`, `frontend_parsers.test.ts`, `provenance.test.ts`, `auditor.test.ts`, `cli.test.ts`).
- **Native Execution (Linux x86-64 ELF64, zero `gcc`/`ld`/`libc`):** All **20/20** registered programming languages execute structured control flow, mutable locals, fixed-size `i32` stack arrays, recursion, and stdout I/O natively, and multi-object `.o + .o` cross-language linking is verified via `linkElf64Objects` and `cpc link-obj`.
- **Honest Limitations:** Frontends target an `i32` + literal-string subset rather than full language grammars, full type checkers, heap/object memory models, exceptions, concurrency, or standard libraries. `pe-coff` (`.obj`) and `macho64` (`.o`) emitters remain pure-leaf without multi-object relocation linking; PE32+ `.exe` emits a read-only `.idata` binding `KERNEL32.DLL!ExitProcess`, while Win32 `WriteFile` console stdout, Authenticode signing, native `f64` SSE2/NEON, Linux `argc`/`argv` & `SYS_read`, dynamic linking, and Apple `codesign` signing remain planned.
- **Host Toolchains (optional verification):** Only installed host compilers are detected by `cpc doctor`; missing optional toolchains report `unavailable`.
- **Signing:** Artifacts produced in this environment are unsigned development outputs; macOS, iOS, and Android distribution require platform SDKs and signing certificates. Native binaries compiled by `/api/compile-native` are never executed.
- **Valdevra.js Adapter:** No Valdevra.js repository is present in this workspace, so `@valdevra/cpc-valdevra-adapter` is not implemented or bundled.
