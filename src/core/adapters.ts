/**
 * Valdevra Optional Host Verification & Bootstrap Toolchain Adapter Registry.
 *
 * Under the VALDEVRA CPC — ABSOLUTE SELF-DEVELOPMENT POLICY (§3 & §11),
 * external toolchains listed here are NOT production compilation backends.
 * Production compilation routes through Valdevra's internal engines (VUIR,
 * VLIR, VMIR, native encoder, and internal WebAssembly engine). These specs
 * provide deterministic argv-only host probe plans and diagnostic parsers for
 * optional bootstrap and cross-check verification.
 */

import { TOOLCHAIN_SPECS, getCompatibility, getLanguageById, getTargetById } from './registry.ts';
import type { Diagnostic, ToolchainStatus } from './types.ts';

export type AdapterCapability =
  | 'detect'
  | 'probe-version'
  | 'validate-target'
  | 'compile'
  | 'link'
  | 'inspect-abi'
  | 'clean';

export interface AdapterArgvParams {
  inputFile: string;
  outputFile: string;
  targetId: string;
  optimize: boolean;
}

export interface ToolchainAdapterSpec {
  id: string;
  name: string;
  binary: string;
  probeArgs: string[];
  languages: string[];
  classification: 'core-bundled' | 'external-toolchain' | 'optional-sdk';
  capabilities: AdapterCapability[];
  targetTriples: Record<string, string>;
  installHint: string;
  buildArgv: (params: AdapterArgvParams) => string[];
}

export interface AdapterExecutionPlan {
  status: 'ready' | 'missing-toolchain' | 'unsupported-target';
  languageId: string;
  targetId: string;
  adapterId: string | null;
  binary: string | null;
  availableOnHost: boolean;
  detectedVersion?: string;
  targetTriple: string | null;
  abi: string;
  signingStatus: 'unsigned' | 'required-for-distribution';
  argv: string[];
  installHint?: string;
  reason: string;
}

const DEFAULT_ADAPTER_META: Record<
  string,
  {
    capabilities: AdapterCapability[];
    targetTriples: Record<string, string>;
    installHint: string;
    buildArgv: (p: AdapterArgvParams) => string[];
  }
> = {
  node: {
    capabilities: ['detect', 'probe-version', 'validate-target', 'compile', 'clean'],
    targetTriples: { web: 'wasm32/es2022', 'linux-x64': 'x86_64-unknown-linux-gnu' },
    installHint: 'Install Node.js LTS from https://nodejs.org',
    buildArgv: (p) => ['--check', p.inputFile],
  },
  tsc: {
    capabilities: ['detect', 'probe-version', 'validate-target', 'compile'],
    targetTriples: { web: 'es2022' },
    installHint: 'npm install -D typescript',
    buildArgv: (p) => ['--noEmit', '--strict', p.inputFile],
  },
  esbuild: {
    capabilities: ['detect', 'probe-version', 'compile', 'link'],
    targetTriples: { web: 'es2022', 'linux-x64': 'node22' },
    installHint: 'npm install -D esbuild',
    buildArgv: (p) => [p.inputFile, `--outfile=${p.outputFile}`, ...(p.optimize ? ['--minify'] : []), '--sourcemap'],
  },
  gcc: {
    capabilities: ['detect', 'probe-version', 'validate-target', 'compile', 'link', 'inspect-abi', 'clean'],
    targetTriples: { 'linux-x64': 'x86_64-linux-gnu', 'linux-arm64': 'aarch64-linux-gnu' },
    installHint: 'apt install gcc (Debian/Ubuntu) or install MinGW-w64 / Xcode CLT',
    buildArgv: (p) => [
      '-std=c17',
      '-Wall',
      '-Wextra',
      ...(p.optimize ? ['-O2'] : ['-O0', '-g']),
      p.inputFile,
      '-o',
      p.outputFile,
    ],
  },
  gpp: {
    capabilities: ['detect', 'probe-version', 'validate-target', 'compile', 'link', 'inspect-abi', 'clean'],
    targetTriples: { 'linux-x64': 'x86_64-linux-gnu', 'linux-arm64': 'aarch64-linux-gnu' },
    installHint: 'apt install g++ (Debian/Ubuntu) or install MinGW-w64 / Xcode CLT',
    buildArgv: (p) => [
      '-std=c++20',
      '-Wall',
      '-Wextra',
      ...(p.optimize ? ['-O2'] : ['-O0', '-g']),
      p.inputFile,
      '-o',
      p.outputFile,
    ],
  },
  clang: {
    capabilities: ['detect', 'probe-version', 'validate-target', 'compile', 'link', 'inspect-abi', 'clean'],
    targetTriples: {
      'linux-x64': 'x86_64-pc-linux-gnu',
      'linux-arm64': 'aarch64-linux-gnu',
      'macos-arm64': 'arm64-apple-darwin',
      'macos-x64': 'x86_64-apple-darwin',
      'android-arm64': 'aarch64-linux-android24',
      'ios-arm64': 'arm64-apple-ios15',
      'wasm32-wasi': 'wasm32-wasi',
    },
    installHint: 'Install LLVM/Clang (+ WASI SDK or Android NDK for cross-targets)',
    buildArgv: (p) => [
      '-Wall',
      ...(p.optimize ? ['-O2'] : ['-O0', '-g']),
      p.inputFile,
      '-o',
      p.outputFile,
    ],
  },
  'wasm-ld': {
    capabilities: ['detect', 'probe-version', 'link', 'inspect-abi'],
    targetTriples: { 'wasm32-wasi': 'wasm32-wasi' },
    installHint: 'Install LLVM lld / WASI SDK (https://github.com/WebAssembly/wasi-sdk)',
    buildArgv: (p) => ['--no-entry', '--export-dynamic', p.inputFile, '-o', p.outputFile],
  },
  python3: {
    capabilities: ['detect', 'probe-version', 'validate-target', 'compile'],
    targetTriples: { 'linux-x64': 'cpython-3', 'macos-arm64': 'cpython-3', 'windows-x64': 'cpython-3' },
    installHint: 'Install Python 3.11+ from https://python.org',
    buildArgv: (p) => ['-m', 'py_compile', p.inputFile],
  },
  perl: {
    capabilities: ['detect', 'probe-version', 'validate-target'],
    targetTriples: { 'linux-x64': 'perl5', 'macos-arm64': 'perl5' },
    installHint: 'apt install perl (Debian/Ubuntu)',
    buildArgv: (p) => ['-c', p.inputFile],
  },
  php: {
    capabilities: ['detect', 'probe-version', 'validate-target'],
    targetTriples: { 'linux-x64': 'php-cli', 'macos-arm64': 'php-cli', 'windows-x64': 'php-cli' },
    installHint: 'apt install php-cli or install PHP 8.3+',
    buildArgv: (p) => ['-l', p.inputFile],
  },
  rustc: {
    capabilities: ['detect', 'probe-version', 'validate-target', 'compile', 'link', 'inspect-abi'],
    targetTriples: {
      'linux-x64': 'x86_64-unknown-linux-gnu',
      'linux-arm64': 'aarch64-unknown-linux-gnu',
      'windows-x64': 'x86_64-pc-windows-msvc',
      'windows-arm64': 'aarch64-pc-windows-msvc',
      'macos-arm64': 'aarch64-apple-darwin',
      'macos-x64': 'x86_64-apple-darwin',
      'android-arm64': 'aarch64-linux-android',
      'ios-arm64': 'aarch64-apple-ios',
      'wasm32-wasi': 'wasm32-wasip1',
    },
    installHint: 'curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh',
    buildArgv: (p) => [
      ...(p.optimize ? ['-C', 'opt-level=3'] : ['-C', 'debuginfo=2']),
      p.inputFile,
      '-o',
      p.outputFile,
    ],
  },
  cargo: {
    capabilities: ['detect', 'probe-version', 'validate-target', 'compile', 'link', 'clean'],
    targetTriples: {
      'linux-x64': 'x86_64-unknown-linux-gnu',
      'wasm32-wasi': 'wasm32-wasip1',
    },
    installHint: 'Install Cargo alongside rustup (https://rustup.rs)',
    buildArgv: (p) => ['build', ...(p.optimize ? ['--release'] : [])],
  },
  go: {
    capabilities: ['detect', 'probe-version', 'validate-target', 'compile', 'link'],
    targetTriples: {
      'linux-x64': 'linux/amd64',
      'linux-arm64': 'linux/arm64',
      'windows-x64': 'windows/amd64',
      'windows-arm64': 'windows/arm64',
      'macos-arm64': 'darwin/arm64',
      'macos-x64': 'darwin/amd64',
      'wasm32-wasi': 'wasip1/wasm',
    },
    installHint: 'Install Go 1.22+ from https://go.dev/dl',
    buildArgv: (p) => ['build', '-o', p.outputFile, p.inputFile],
  },
  javac: {
    capabilities: ['detect', 'probe-version', 'validate-target', 'compile'],
    targetTriples: { 'linux-x64': 'jvm-bytecode', 'windows-x64': 'jvm-bytecode', 'macos-arm64': 'jvm-bytecode' },
    installHint: 'Install OpenJDK 21 (https://adoptium.net)',
    buildArgv: (p) => ['-d', p.outputFile, p.inputFile],
  },
  kotlinc: {
    capabilities: ['detect', 'probe-version', 'validate-target', 'compile'],
    targetTriples: { 'linux-x64': 'jvm-bytecode', 'android-arm64': 'android-dex' },
    installHint: 'Install Kotlin compiler via SDKMAN or Homebrew',
    buildArgv: (p) => [p.inputFile, '-include-runtime', '-d', p.outputFile],
  },
  dotnet: {
    capabilities: ['detect', 'probe-version', 'validate-target', 'compile', 'link', 'clean'],
    targetTriples: {
      'windows-x64': 'win-x64',
      'windows-arm64': 'win-arm64',
      'linux-x64': 'linux-x64',
      'linux-arm64': 'linux-arm64',
      'macos-arm64': 'osx-arm64',
    },
    installHint: 'Install .NET 8/9 SDK from https://dot.net',
    buildArgv: (p) => ['build', '-c', p.optimize ? 'Release' : 'Debug', p.inputFile],
  },
  swift: {
    capabilities: ['detect', 'probe-version', 'validate-target', 'compile', 'link'],
    targetTriples: {
      'macos-arm64': 'arm64-apple-darwin',
      'macos-x64': 'x86_64-apple-darwin',
      'ios-arm64': 'arm64-apple-ios',
      'linux-x64': 'x86_64-unknown-linux-gnu',
    },
    installHint: 'Install Swift toolchain (https://swift.org) or Xcode on macOS',
    buildArgv: (p) => [...(p.optimize ? ['-O'] : ['-Onone']), p.inputFile, '-o', p.outputFile],
  },
  dart: {
    capabilities: ['detect', 'probe-version', 'validate-target', 'compile'],
    targetTriples: {
      'linux-x64': 'linux-x64-aot',
      'windows-x64': 'windows-x64-aot',
      'macos-arm64': 'macos-arm64-aot',
      'android-arm64': 'android-arm64',
      'ios-arm64': 'ios-arm64',
      web: 'js-es2022',
    },
    installHint: 'Install Dart SDK from https://dart.dev/get-dart',
    buildArgv: (p) => ['compile', 'exe', p.inputFile, '-o', p.outputFile],
  },
  ruby: {
    capabilities: ['detect', 'probe-version', 'validate-target'],
    targetTriples: { 'linux-x64': 'mri-ruby', 'macos-arm64': 'mri-ruby' },
    installHint: 'apt install ruby or install Ruby 3.3+ via rbenv',
    buildArgv: (p) => ['-c', p.inputFile],
  },
  scalac: {
    capabilities: ['detect', 'probe-version', 'validate-target', 'compile'],
    targetTriples: { 'linux-x64': 'jvm-bytecode' },
    installHint: 'Install Scala 3 via Coursier (https://get-scala.org)',
    buildArgv: (p) => ['-d', p.outputFile, p.inputFile],
  },
  elixir: {
    capabilities: ['detect', 'probe-version', 'validate-target', 'compile'],
    targetTriples: { 'linux-x64': 'beam-otp' },
    installHint: 'Install Elixir + OTP from https://elixir-lang.org/install.html',
    buildArgv: (p) => ['-e', `Code.compile_file(${JSON.stringify(p.inputFile)})`],
  },
  erl: {
    capabilities: ['detect', 'probe-version', 'validate-target', 'compile'],
    targetTriples: { 'linux-x64': 'beam-otp' },
    installHint: 'apt install erlang or install OTP 27+',
    buildArgv: (p) => ['-noshell', '-eval', `compile:file(${JSON.stringify(p.inputFile)}), halt().`],
  },
  lua: {
    capabilities: ['detect', 'probe-version', 'validate-target', 'compile'],
    targetTriples: { 'linux-x64': 'lua-bytecode' },
    installHint: 'apt install lua5.4',
    buildArgv: (p) => [p.inputFile],
  },
  Rscript: {
    capabilities: ['detect', 'probe-version', 'validate-target'],
    targetTriples: { 'linux-x64': 'r-runtime' },
    installHint: 'apt install r-base-core',
    buildArgv: (p) => ['--vanilla', p.inputFile],
  },
};

export const TOOLCHAIN_ADAPTERS: ToolchainAdapterSpec[] = TOOLCHAIN_SPECS.map((spec) => {
  const meta = DEFAULT_ADAPTER_META[spec.id] ?? {
    capabilities: ['detect', 'probe-version'],
    targetTriples: {},
    installHint: `Install ${spec.name} (${spec.binary}) and ensure it is on PATH.`,
    buildArgv: (p: AdapterArgvParams) => [p.inputFile],
  };
  return {
    id: spec.id,
    name: spec.name,
    binary: spec.binary,
    probeArgs: [...spec.args],
    languages: [...spec.languages],
    classification: spec.classification,
    capabilities: meta.capabilities,
    targetTriples: meta.targetTriples,
    installHint: meta.installHint,
    buildArgv: meta.buildArgv,
  };
});

export function getAdapterById(id: string): ToolchainAdapterSpec | undefined {
  return TOOLCHAIN_ADAPTERS.find((a) => a.id === id || a.binary === id);
}

/**
 * Parses structured stdout/stderr diagnostics from real host compilers without
 * executing any user code. Normalizes errors, warnings, and file/line/column spans.
 */
export function parseCompilerDiagnostics(tool: string, rawOutput: string, fallbackFile = ''): Diagnostic[] {
  const diagnostics: Diagnostic[] = [];
  const text = rawOutput.replace(/\r\n/g, '\n');
  const lines = text.split('\n');
  const id = tool.toLowerCase();

  if (id === 'gcc' || id === 'g++' || id === 'gpp' || id === 'clang') {
    const re = /^([^:\n]+):(\d+):(?:(\d+):)?\s*(fatal error|error|warning|note):\s*(.+)$/;
    for (const line of lines) {
      const m = line.match(re);
      if (!m) continue;
      const sev = m[4].includes('error') ? 'error' : m[4] === 'warning' ? 'warning' : 'info';
      diagnostics.push({
        code: `${id.toUpperCase()}-${sev === 'error' ? 'ERR' : sev === 'warning' ? 'WARN' : 'NOTE'}`,
        severity: sev,
        category: 'syntax',
        message: m[5].trim(),
        location: { file: m[1].trim(), line: Number(m[2]), column: m[3] ? Number(m[3]) : 1 },
      });
    }
    return diagnostics;
  }

  if (id === 'tsc') {
    const re1 = /^([^(\n]+)\((\d+),(\d+)\):\s*(error|warning)\s+(TS\d+):\s*(.+)$/;
    const re2 = /^([^:\n]+):(\d+):(\d+)\s*-\s*(error|warning)\s+(TS\d+):\s*(.+)$/;
    for (const line of lines) {
      const m = line.match(re1) ?? line.match(re2);
      if (!m) continue;
      diagnostics.push({
        code: m[5],
        severity: m[4] === 'error' ? 'error' : 'warning',
        category: 'type',
        message: m[6].trim(),
        location: { file: m[1].trim(), line: Number(m[2]), column: Number(m[3]) },
      });
    }
    return diagnostics;
  }

  if (id === 'rustc') {
    for (let i = 0; i < lines.length; i++) {
      const m = lines[i].match(/^(error|warning)(?:\[(E\d+)\])?:\s*(.+)$/);
      if (!m) continue;
      const next = lines[i + 1]?.match(/-->\s*([^:\n]+):(\d+):(\d+)/);
      diagnostics.push({
        code: m[2] ?? (m[1] === 'error' ? 'RUST-ERR' : 'RUST-WARN'),
        severity: m[1] === 'error' ? 'error' : 'warning',
        category: 'semantic',
        message: m[3].trim(),
        location: next
          ? { file: next[1].trim(), line: Number(next[2]), column: Number(next[3]) }
          : fallbackFile
          ? { file: fallbackFile, line: 1, column: 1 }
          : undefined,
      });
    }
    return diagnostics;
  }

  if (id === 'go') {
    const re = /^([^:\n]+):(\d+):(?:(\d+):)?\s*(.+)$/;
    for (const line of lines) {
      const m = line.match(re);
      if (!m || m[1].startsWith('#')) continue;
      diagnostics.push({
        code: 'GO-ERR',
        severity: 'error',
        category: 'syntax',
        message: m[4].trim(),
        location: { file: m[1].trim(), line: Number(m[2]), column: m[3] ? Number(m[3]) : 1 },
      });
    }
    return diagnostics;
  }

  if (id === 'python3' || id === 'python') {
    for (let i = 0; i < lines.length; i++) {
      const locMatch = lines[i].match(/File\s+"([^"]+)",\s*line\s+(\d+)/);
      if (!locMatch) continue;
      let msg = 'Python syntax error';
      for (let j = i + 1; j < Math.min(lines.length, i + 5); j++) {
        const errLine = lines[j].trim();
        if (/^(?:SyntaxError|IndentationError|TabError):/.test(errLine)) {
          msg = errLine;
          break;
        }
      }
      diagnostics.push({
        code: 'PY-SYN',
        severity: 'error',
        category: 'syntax',
        message: msg,
        location: { file: locMatch[1], line: Number(locMatch[2]), column: 1 },
      });
    }
    return diagnostics;
  }

  if (id === 'perl') {
    const re = /^(.+?)\s+at\s+(\S+)\s+line\s+(\d+)/;
    for (const line of lines) {
      const m = line.match(re);
      if (!m) continue;
      const isWarn = /warning/i.test(m[1]);
      diagnostics.push({
        code: isWarn ? 'PERL-WARN' : 'PERL-ERR',
        severity: isWarn ? 'warning' : 'error',
        category: 'syntax',
        message: m[1].trim(),
        location: { file: m[2].trim(), line: Number(m[3]), column: 1 },
      });
    }
    return diagnostics;
  }

  return diagnostics;
}

/**
 * Evaluates a language + target pair against live host toolchain probes and
 * produces an explicit, honest execution plan without fabricating binaries.
 */
export function evaluateAdapterPlan(params: {
  languageId: string;
  targetId: string;
  inputFile: string;
  outputFile: string;
  optimize?: boolean;
  toolchains?: ToolchainStatus[];
}): AdapterExecutionPlan {
  const language = getLanguageById(params.languageId);
  const target = getTargetById(params.targetId);
  const optimize = params.optimize ?? true;

  if (!language || !target) {
    return {
      status: 'unsupported-target',
      languageId: params.languageId,
      targetId: params.targetId,
      adapterId: null,
      binary: null,
      availableOnHost: false,
      targetTriple: null,
      abi: 'Unknown',
      signingStatus: 'unsigned',
      argv: [],
      reason: !language
        ? `Unknown language "${params.languageId}".`
        : `Unknown target "${params.targetId}".`,
    };
  }

  const compat = getCompatibility(language.id, target.os);
  const signingStatus: 'unsigned' | 'required-for-distribution' =
    target.os === 'ios' || target.os === 'macos' || target.os === 'android'
      ? 'required-for-distribution'
      : 'unsigned';

  if (compat.status === 'Unsupported') {
    return {
      status: 'unsupported-target',
      languageId: language.id,
      targetId: target.id,
      adapterId: null,
      binary: language.toolchainBinary ?? null,
      availableOnHost: false,
      targetTriple: null,
      abi: compat.abi,
      signingStatus,
      argv: [],
      reason: compat.reason,
    };
  }

  if (language.strategy === 'managed') {
    const optionalAdapter = language.toolchainBinary ? getAdapterById(language.toolchainBinary) : undefined;
    const optProbe = optionalAdapter
      ? params.toolchains?.find((t) => t.binary === optionalAdapter.binary)
      : undefined;
    return {
      status: 'ready',
      languageId: language.id,
      targetId: target.id,
      adapterId: 'valdevra-core-managed',
      binary: optionalAdapter?.binary ?? null,
      availableOnHost: true,
      detectedVersion: optProbe?.available ? optProbe.version ?? undefined : undefined,
      targetTriple: target.id === 'web' ? 'es2022' : target.id === 'wasm32-wasi' ? 'wasm32-wasi' : null,
      abi: compat.abi,
      signingStatus,
      argv: optionalAdapter
        ? optionalAdapter.buildArgv({
            inputFile: params.inputFile,
            outputFile: params.outputFile,
            targetId: target.id,
            optimize,
          })
        : [],
      installHint: optionalAdapter?.installHint,
      reason: optProbe?.available
        ? `Handled by Valdevra Core managed frontend (optional ${optionalAdapter?.binary} ${optProbe.version ?? 'detected'} available).`
        : `Handled directly by Valdevra Core managed frontend (${language.backend}).`,
    };
  }

  // Prefer the language's primary toolchainBinary adapter
  const preferredAdapter =
    (language.toolchainBinary ? getAdapterById(language.toolchainBinary) : undefined) ??
    TOOLCHAIN_ADAPTERS.find((a) => a.languages.includes(language.id) && a.classification === 'external-toolchain') ??
    TOOLCHAIN_ADAPTERS.find((a) => a.languages.includes(language.id));

  if (!preferredAdapter) {
    return {
      status: 'ready',
      languageId: language.id,
      targetId: target.id,
      adapterId: 'valdevra-core-managed',
      binary: null,
      availableOnHost: true,
      targetTriple: target.id === 'web' ? 'es2022' : target.id === 'wasm32-wasi' ? 'wasm32-wasi' : null,
      abi: compat.abi,
      signingStatus,
      argv: [],
      reason: `Handled directly by Valdevra Core managed frontend (${language.backend}).`,
    };
  }

  const probe = params.toolchains?.find((t) => t.binary === preferredAdapter.binary);
  const available = Boolean(probe?.available);
  const triple = preferredAdapter.targetTriples[target.id] ?? null;
  const argv = preferredAdapter.buildArgv({
    inputFile: params.inputFile,
    outputFile: params.outputFile,
    targetId: target.id,
    optimize,
  });

  if (!available) {
    return {
      status: 'missing-toolchain',
      languageId: language.id,
      targetId: target.id,
      adapterId: preferredAdapter.id,
      binary: preferredAdapter.binary,
      availableOnHost: false,
      targetTriple: triple,
      abi: compat.abi,
      signingStatus,
      argv,
      installHint: preferredAdapter.installHint,
      reason: `External toolchain "${preferredAdapter.binary}" is not installed on this host.`,
    };
  }

  return {
    status: 'ready',
    languageId: language.id,
    targetId: target.id,
    adapterId: preferredAdapter.id,
    binary: preferredAdapter.binary,
    availableOnHost: true,
    detectedVersion: probe?.version ?? undefined,
    targetTriple: triple,
    abi: compat.abi,
    signingStatus,
    argv,
    installHint: preferredAdapter.installHint,
    reason: `Ready to invoke ${preferredAdapter.binary}${probe?.version ? ` (${probe.version})` : ''} for ${target.label}.`,
  };
}
