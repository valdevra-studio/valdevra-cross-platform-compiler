# Valdevra Cross-Platform Compiler (`cpc`)

Independent multi-language compiler workbench, Web bundler, VUIR intermediate representation engine, and `cpc` CLI (`v0.9.0-web-milestone` · VUIR `v1.0.0`).

The compiler core (`src/core`) has **zero mandatory third-party runtime dependencies**, **zero circular dependencies**, and **no dependency on Valdevra.js**.

## Quick Start

```bash
npm install
npm run dev          # Start Workbench UI + API server on http://localhost:3000
npm test             # Run all 7 unit test suites (node:test via tsx)
npm run lint         # Type-check with tsc --noEmit
npm run build        # Build production frontend bundle with Vite
```

## Architecture (`src/core`)

14 acyclic, browser- and Node-compatible TypeScript modules:

- `types.ts` — Shared contracts for languages, targets, backends, VUIR, diagnostics, manifests, interop, and plugins.
- `digest.ts` — Leaf deterministic offline hash utility (`fnv1a-256`).
- `registry.ts` — 20 programming languages + 3 Web document/data frontends (`HTML`, `CSS`, `JSON`), 10 targets, 23 capability-based backends (`BACKENDS` / `selectBackend`), 8 cross-language interop contracts, 5 built-in plugin descriptors, and 24 toolchain probe specs.
- `vuir.ts` — Versioned `VUIR v1.0.0` validator, safe optimizer (`dead-code-elimination`, `constant-folding`, `import-dedup`), and serializer.
- `frontends.ts` — Managed Web frontends (TypeScript, JavaScript, HTML5 with A11Y/SEO/security checks, CSS3, RFC 8259 JSON, hybrid PHP 8.x) and Strategy B adapter inspectors for native/VM/scripting languages.
- `packages.ts` — Zero-dependency, read-only ecosystem manifest & lockfile inspector (npm/pnpm/yarn/bun, Composer, Cargo, Go modules, Python, Maven/Gradle, .NET NuGet, RubyGems, Elixir Hex, Dart Pub, R CRAN) flagging missing lockfiles (`PKG-001`) and malformed JSON (`PKG-002`).
- `pipeline.ts` — Compiler driver, unknown language/target rejection (`LANG-001`/`TGT-003`), module graph & cycle analyzer (including dynamic `import()` tracking), live frontend/VUIR benchmark runner (`benchmarkCompiler`), export planner, bounded LRU compilation cache (`createCompilationCache`), and shared `cpc` CLI command engine.
- `bundler.ts` — Multi-file Web bundler with topological JS/CSS ordering, tree-shaking diagnostics, content-hashed assets, relative JSON asset emission, and Source Map v3 (base64-VLQ) generation aligned via frontend `lineMappings`.
- `compiler.ts` — Unified `createCompiler()` programmatic session API with shared LRU caching, `AbortSignal` cancellation (`compile`, `compileAsync`, `bundle`), `inspectEcosystems()`, `benchmark()`, `listInteropContracts()`, and strict sandboxed plugin manifest validation.
- `diff.ts` — LCS-based line diff and unified patch formatter.
- `sbom.ts` — CycloneDX 1.5 SBOM generator and release-gate evaluator.
- `workspace.ts` — Path normalization/validation, extension-to-language inference, starter templates, and snapshot import/export.
- `samples.ts` — Built-in sample workspace files.
- `index.ts` — Public programmatic entrypoint.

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
npm run cpc -- export --name my-app --language c --target linux-x64
npm run cpc -- audit --name my-app --language typescript --target web
npm run cpc -- sbom --dir ./my-web-app --write --out sbom.cdx.json
npm run cpc -- deps --dir . --json
npm run cpc -- bench --language typescript --iterations 5
npm run cpc -- init --name my-app --write --out cpc.config.json
npm run cpc -- doctor
npm run cpc -- toolchains
npm run cpc -- test
```

Add `--json` to inspect structured output. All filesystem operations (`--file`, `--dir`, `--out`, `init --write`, `sbom --write`, `create --write`, `verify`, `clean --write`) enforce workspace-root containment and refuse symlinks including intermediate ancestor directories.

### Artifact Manifest & Verification

- Offline core builds emit deterministic **`fnv1a-256`** digests so browser and Node environments produce identical metadata without platform crypto dependencies.
- `cpc build --write` computes host **`SHA-256`** checksums and byte sizes for every written artifact (`app.<hash>.js`, `.js.map`, `styles.<hash>.css`, `bundle.html`), records target/ABI/runtime/signing provenance and optional git revision in `dist/manifest.json`, and `cpc verify --out dist` verifies every file on disk (exiting `1` on missing, mismatched, escaping, or symlinked files).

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
- `POST /api/compile-native` — Isolated temp-directory checks using installed host tools without executing untrusted output binaries. Reports `digestAlgorithm: 'sha256'`. Refuses Perl compile-time `BEGIN`/`CHECK`/`UNITCHECK` blocks with HTTP `422`. TypeScript single-file checks pass `--ignoreConfig` with `cwd: tmpDir` for TypeScript 7 compatibility.

## Verified Boundaries & Current Status

- **Tests:** 12 suites (`compiler.test.ts`, `bundler.test.ts`, `sbom.test.ts`, `workspace.test.ts`, `diff.test.ts`, `session.test.ts`, `packages.test.ts`, `wasm.test.ts`, `adapters.test.ts`, `abi.test.ts`, `signing.test.ts`, `cli.test.ts`).
- **Host Toolchains (current container):** 7 of 24 detected (`node`, `tsc`, `esbuild`, `gcc`, `g++`, `python3`, `perl`). The other 17 (`php`, `rustc`, `cargo`, `go`, `javac`, `kotlinc`, `dotnet`, `clang`, `swift`, `dart`, `ruby`, `scalac`, `elixir`, `erl`, `lua`, `Rscript`, `wasm-ld`) are not installed here and report `unavailable`.
- **Signing & Native Execution:** Artifacts produced in this environment are unsigned development outputs; macOS, iOS, and Android distribution require platform SDKs and signing certificates. Native binaries compiled by `/api/compile-native` are never executed.
- **Valdevra.js Adapter:** No Valdevra.js repository is present in this workspace, so `@valdevra/cpc-valdevra-adapter` is not implemented or bundled.
