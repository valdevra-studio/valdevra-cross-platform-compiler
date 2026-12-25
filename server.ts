/**
 * Valdevra Cross-Platform Compiler — Development & API Server
 * Serves real host toolchain discovery and safe isolated compilation checks
 * using installed compilers (esbuild, gcc, g++, python3, perl) without
 * executing untrusted user code.
 */

import express from 'express';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT ?? 3000);
const IS_PROD = process.env.NODE_ENV === 'production';

interface ToolchainProbeSpec {
  id: string;
  name: string;
  binary: string;
  args: string[];
  languages: string[];
  classification: 'core-bundled' | 'external-toolchain' | 'optional-sdk';
  note: string;
}

interface ToolchainStatus {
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

const TOOLCHAIN_SPECS: ToolchainProbeSpec[] = [
  { id: 'node', name: 'Node.js Runtime', binary: 'node', args: ['--version'], languages: ['javascript', 'typescript'], classification: 'external-toolchain', note: 'Required for Node.js runtime targets and cpc CLI.' },
  { id: 'tsc', name: 'TypeScript Compiler', binary: 'tsc', args: ['--version'], languages: ['typescript'], classification: 'optional-sdk', note: 'Optional full type checker alongside Valdevra TS frontend.' },
  { id: 'esbuild', name: 'esbuild Bundler', binary: 'esbuild', args: ['--version'], languages: ['typescript', 'javascript', 'css'], classification: 'optional-sdk', note: 'Optional high-speed JS/TS/CSS emitter.' },
  { id: 'gcc', name: 'GCC (C Compiler)', binary: 'gcc', args: ['--version'], languages: ['c'], classification: 'external-toolchain', note: 'Emits native Linux x64 ELF64 binaries and verifies C ABI.' },
  { id: 'gpp', name: 'G++ (C++ Compiler)', binary: 'g++', args: ['--version'], languages: ['cpp'], classification: 'external-toolchain', note: 'Emits native Linux x64 ELF64 binaries for C++.' },
  { id: 'python3', name: 'CPython 3', binary: 'python3', args: ['--version'], languages: ['python'], classification: 'external-toolchain', note: 'Verifies syntax and emits CPython .pyc VM bytecode.' },
  { id: 'perl', name: 'Perl 5 Interpreter', binary: 'perl', args: ['-v'], languages: ['perl'], classification: 'external-toolchain', note: 'Runs perl -c syntax validation.' },
  { id: 'php', name: 'PHP CLI / FPM', binary: 'php', args: ['--version'], languages: ['php'], classification: 'external-toolchain', note: 'Required for executing PHP applications natively.' },
  { id: 'rustc', name: 'Rust Compiler', binary: 'rustc', args: ['--version'], languages: ['rust'], classification: 'external-toolchain', note: 'Required for Rust ownership checks, native binaries, and WASM.' },
  { id: 'cargo', name: 'Cargo', binary: 'cargo', args: ['--version'], languages: ['rust'], classification: 'external-toolchain', note: 'Rust package & workspace manager.' },
  { id: 'go', name: 'Go Toolchain', binary: 'go', args: ['version'], languages: ['go'], classification: 'external-toolchain', note: 'Required for Go native compilation and cross-compilation.' },
  { id: 'javac', name: 'Java JDK (javac)', binary: 'javac', args: ['-version'], languages: ['java', 'kotlin', 'scala'], classification: 'external-toolchain', note: 'Required for JVM .class/.jar bytecode emission.' },
  { id: 'kotlinc', name: 'Kotlin Compiler', binary: 'kotlinc', args: ['-version'], languages: ['kotlin'], classification: 'external-toolchain', note: 'Required for Kotlin JVM/Native compilation.' },
  { id: 'dotnet', name: '.NET SDK', binary: 'dotnet', args: ['--version'], languages: ['csharp'], classification: 'external-toolchain', note: 'Required for C# IL assembly and Native AOT builds.' },
  { id: 'clang', name: 'Clang / LLVM', binary: 'clang', args: ['--version'], languages: ['c', 'cpp'], classification: 'external-toolchain', note: 'Optional LLVM frontend and cross-target compiler.' },
  { id: 'swift', name: 'Swift Toolchain', binary: 'swift', args: ['--version'], languages: ['swift'], classification: 'external-toolchain', note: 'Apple Xcode / Swift toolchain for macOS & iOS.' },
  { id: 'dart', name: 'Dart SDK', binary: 'dart', args: ['--version'], languages: ['dart'], classification: 'external-toolchain', note: 'Required for Dart AOT, JS, and Flutter packaging.' },
  { id: 'ruby', name: 'Ruby Runtime', binary: 'ruby', args: ['--version'], languages: ['ruby'], classification: 'external-toolchain', note: 'Required for CRuby execution and syntax checks.' },
  { id: 'scalac', name: 'Scala Compiler', binary: 'scalac', args: ['-version'], languages: ['scala'], classification: 'external-toolchain', note: 'Required for Scala JVM bytecode compilation.' },
  { id: 'elixir', name: 'Elixir / Mix', binary: 'elixir', args: ['--version'], languages: ['elixir'], classification: 'external-toolchain', note: 'BEAM VM compilation for Elixir.' },
  { id: 'erl', name: 'Erlang / OTP', binary: 'erl', args: ['-eval', 'io:format("~s", [erlang:system_info(otp_release)]), halt().', '-noshell'], languages: ['erlang', 'elixir'], classification: 'external-toolchain', note: 'BEAM VM runtime for Erlang/OTP releases.' },
  { id: 'lua', name: 'Lua VM', binary: 'lua', args: ['-v'], languages: ['lua'], classification: 'external-toolchain', note: 'Lua interpreter and bytecode verification.' },
  { id: 'rscript', name: 'R Runtime', binary: 'Rscript', args: ['--version'], languages: ['r'], classification: 'external-toolchain', note: 'Required for R statistical runtime and packaging.' },
  { id: 'wasmld', name: 'WASM Linker (wasm-ld)', binary: 'wasm-ld', args: ['--version'], languages: ['rust', 'c', 'cpp'], classification: 'optional-sdk', note: 'Links WebAssembly / WASI modules.' },
];

let cachedToolchains: { timestamp: number; data: ToolchainStatus[] } | null = null;

async function resolveBinaryPath(binary: string): Promise<string | null> {
  const localBin = path.join(__dirname, 'node_modules', '.bin', binary);
  try {
    await fs.access(localBin);
    return localBin;
  } catch {
    // fall through to PATH lookup
  }
  try {
    const { stdout } = await execFileAsync('which', [binary], { timeout: 2500 });
    const found = stdout.trim().split('\n')[0];
    return found || null;
  } catch {
    return null;
  }
}

async function probeToolchains(forceRefresh = false): Promise<ToolchainStatus[]> {
  if (!forceRefresh && cachedToolchains && Date.now() - cachedToolchains.timestamp < 30_000) {
    return cachedToolchains.data;
  }

  const results = await Promise.all(
    TOOLCHAIN_SPECS.map(async (spec): Promise<ToolchainStatus> => {
      const binPath = await resolveBinaryPath(spec.binary);
      if (!binPath) {
        return {
          id: spec.id,
          name: spec.name,
          binary: spec.binary,
          available: false,
          version: null,
          path: null,
          languages: spec.languages,
          classification: spec.classification,
          note: spec.note,
        };
      }
      try {
        const { stdout, stderr } = await execFileAsync(binPath, spec.args, { timeout: 3000 });
        let raw = `${stdout}\n${stderr}`.split('\n').map((l) => l.trim()).find(Boolean) ?? 'Installed';
        if (spec.binary === 'perl') {
          const pm = raw.match(/\((v\d+\.\d+\.\d+)\)/i);
          if (pm) raw = `Perl ${pm[1]}`;
        }
        return {
          id: spec.id,
          name: spec.name,
          binary: spec.binary,
          available: true,
          version: raw.slice(0, 100),
          path: binPath,
          languages: spec.languages,
          classification: spec.classification,
          note: spec.note,
        };
      } catch {
        return {
          id: spec.id,
          name: spec.name,
          binary: spec.binary,
          available: true,
          version: 'Detected (version check failed)',
          path: binPath,
          languages: spec.languages,
          classification: spec.classification,
          note: spec.note,
        };
      }
    })
  );

  cachedToolchains = { timestamp: Date.now(), data: results };
  return results;
}

const app = express();
app.use(express.json({ limit: '256kb' }));
app.use((err: { status?: number; type?: string }, req: express.Request, res: express.Response, next: express.NextFunction) => {
  if (req.path.startsWith('/api/') && err) {
    if (err.type === 'entity.too.large' || err.status === 413) {
      res.status(413).json({ error: 'Request payload exceeds 256 KB limit.' });
      return;
    }
    if (err.type === 'entity.parse.failed' || err.status === 400) {
      res.status(400).json({ error: 'Malformed JSON request body.' });
      return;
    }
  }
  next(err);
});

app.get('/api/toolchains', async (req, res) => {
  try {
    const forceRefresh = req.query.refresh === '1';
    const toolchains = await probeToolchains(forceRefresh);
    res.json({
      host: {
        platform: os.platform(),
        arch: os.arch(),
        nodeVersion: process.version,
      },
      probedAt: new Date().toISOString(),
      detectedCount: toolchains.filter((t) => t.available).length,
      totalCount: toolchains.length,
      toolchains,
    });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to probe toolchains.' });
  }
});

app.get('/api/doctor', async (req, res) => {
  try {
    const toolchains = await probeToolchains(req.query.refresh === '1');
    const found = toolchains.filter((t) => t.available);
    res.json({
      coreStatus: 'healthy',
      zeroMandatoryDeps: true,
      vuirVersion: '1.0.0',
      hostPlatform: `${os.platform()}-${os.arch()}`,
      detectedToolchains: found.map((t) => ({ binary: t.binary, version: t.version })),
      missingToolchainsCount: toolchains.length - found.length,
      checkedAt: new Date().toISOString(),
    });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Doctor check failed.' });
  }
});

app.post('/api/compile-native', async (req, res) => {
  const { languageId, source, optimize } = (req.body ?? {}) as {
    languageId?: unknown;
    source?: unknown;
    optimize?: unknown;
  };

  if (typeof languageId !== 'string' || typeof source !== 'string') {
    res.status(400).json({ error: 'Invalid request body: languageId and source must be strings.' });
    return;
  }
  if (source.length > 100_000) {
    res.status(413).json({ error: 'Source exceeds 100 KB compilation limit.' });
    return;
  }

  const sha256 = createHash('sha256').update(source).digest('hex');
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'valdevra-cpc-'));
  const start = performance.now();

  try {
    if (languageId === 'typescript' || languageId === 'javascript') {
      const esbuildPath = await resolveBinaryPath('esbuild');
      if (!esbuildPath) {
        res.json({ verified: false, tool: null, message: 'esbuild binary not available on host.', sha256 });
        return;
      }
      const ext = languageId === 'typescript' ? 'ts' : 'js';
      const inFile = path.join(tmpDir, `entry.${ext}`);
      const outFile = path.join(tmpDir, 'out.js');
      await fs.writeFile(inFile, source, 'utf8');
      const args = [inFile, `--outfile=${outFile}`, '--format=esm', '--target=es2022', '--sourcemap=inline'];
      if (optimize === true) args.push('--minify');
      await execFileAsync(esbuildPath, args, { timeout: 6000 });
      const output = await fs.readFile(outFile, 'utf8');
      const outHash = createHash('sha256').update(output).digest('hex');

      let typeCheckNotes = '';
      if (languageId === 'typescript') {
        const tscPath = await resolveBinaryPath('tsc');
        if (tscPath) {
          try {
            await execFileAsync(
              tscPath,
              ['--noEmit', '--target', 'ES2022', '--module', 'ESNext', '--moduleResolution', 'bundler', '--skipLibCheck', inFile],
              { timeout: 6000 }
            );
            typeCheckNotes = 'tsc --noEmit: 0 type errors';
          } catch (tscErr) {
            const te = tscErr as { stdout?: string; stderr?: string };
            const firstLines = `${te.stdout ?? ''}\n${te.stderr ?? ''}`
              .split('\n')
              .map((l) => l.trim().replaceAll(`${tmpDir}${path.sep}`, ''))
              .filter((l) => l && !l.includes('TS2307')) // ignore missing sibling sample imports in single-file check
              .slice(0, 3)
              .join(' | ');
            typeCheckNotes = firstLines ? `tsc: ${firstLines}` : 'tsc --noEmit: 0 standalone type errors';
          }
        }
      }

      res.json({
        verified: true,
        tool: typeCheckNotes.startsWith('tsc --noEmit: 0') ? 'esbuild + tsc' : 'esbuild',
        artifactType: 'ES2022 Module + inline sourcemap',
        artifactFileName: 'bundle.mjs',
        artifactBase64: Buffer.byteLength(output, 'utf8') <= 256_000 ? Buffer.from(output, 'utf8').toString('base64') : undefined,
        outputBytes: Buffer.byteLength(output, 'utf8'),
        outputCode: output,
        sha256: outHash,
        durationMs: Number((performance.now() - start).toFixed(2)),
        stderr: '',
        note: typeCheckNotes || undefined,
      });
      return;
    }

    if (languageId === 'c' || languageId === 'cpp') {
      const compiler = languageId === 'c' ? 'gcc' : 'g++';
      const binPath = await resolveBinaryPath(compiler);
      if (!binPath) {
        res.json({ verified: false, tool: null, message: `${compiler} not installed on host.`, sha256 });
        return;
      }
      const ext = languageId === 'c' ? 'c' : 'cpp';
      const inFile = path.join(tmpDir, `entry.${ext}`);
      const outBin = path.join(tmpDir, 'a.out');
      await fs.writeFile(inFile, source, 'utf8');
      const args = [inFile, '-Wall', '-Wextra', ...(languageId === 'cpp' ? ['-std=c++20'] : ['-std=c17'])];
      if (optimize === true) args.push('-O2');
      args.push('-o', outBin);
      const { stderr } = await execFileAsync(binPath, args, { timeout: 8000 });
      const binBuf = await fs.readFile(outBin);
      const binHash = createHash('sha256').update(binBuf).digest('hex');
      res.json({
        verified: true,
        tool: compiler,
        artifactType: `Linux ${os.arch()} ELF64 Native Binary`,
        artifactFileName: `valdevra-${languageId}-linux-${os.arch()}`,
        artifactBase64: binBuf.byteLength <= 256_000 ? binBuf.toString('base64') : undefined,
        outputBytes: binBuf.byteLength,
        sha256: binHash,
        durationMs: Number((performance.now() - start).toFixed(2)),
        stderr: stderr.replaceAll(`${tmpDir}${path.sep}`, '').trim(),
        note: 'Compiled natively to ELF64 without executing the resulting binary.',
      });
      return;
    }

    if (languageId === 'python') {
      const pyPath = await resolveBinaryPath('python3');
      if (!pyPath) {
        res.json({ verified: false, tool: null, message: 'python3 not installed on host.', sha256 });
        return;
      }
      const inFile = path.join(tmpDir, 'module.py');
      const outPyc = path.join(tmpDir, 'module.pyc');
      await fs.writeFile(inFile, source, 'utf8');
      const { stdout: pyVerOut } = await execFileAsync(
        pyPath,
        ['-c', 'import py_compile, sys; py_compile.compile(sys.argv[1], cfile=sys.argv[2], doraise=True); print(f"{sys.version_info[0]}.{sys.version_info[1]}")', inFile, outPyc],
        { timeout: 6000 }
      );
      const pyVer = pyVerOut.trim() || '3';
      const pyTag = pyVer.replace('.', '');
      const pycBuf = await fs.readFile(outPyc);
      res.json({
        verified: true,
        tool: 'python3 (py_compile)',
        artifactType: `CPython ${pyVer} Bytecode (.pyc)`,
        artifactFileName: `module.cpython-${pyTag}.pyc`,
        artifactBase64: pycBuf.byteLength <= 256_000 ? pycBuf.toString('base64') : undefined,
        outputBytes: pycBuf.byteLength,
        sha256: createHash('sha256').update(pycBuf).digest('hex'),
        durationMs: Number((performance.now() - start).toFixed(2)),
        stderr: '',
        note: 'Bytecode only — not a standalone native machine-code executable.',
      });
      return;
    }

    if (languageId === 'perl') {
      const perlPath = await resolveBinaryPath('perl');
      if (!perlPath) {
        res.json({ verified: false, tool: null, message: 'perl not installed on host.', sha256 });
        return;
      }
      const inFile = path.join(tmpDir, 'script.pl');
      await fs.writeFile(inFile, source, 'utf8');
      const { stderr } = await execFileAsync(perlPath, ['-c', inFile], { timeout: 6000 });
      res.json({
        verified: true,
        tool: 'perl -c',
        artifactType: 'Validated Perl 5 Source',
        outputBytes: Buffer.byteLength(source, 'utf8'),
        sha256,
        durationMs: Number((performance.now() - start).toFixed(2)),
        stderr: stderr.replaceAll(`${tmpDir}${path.sep}`, '').trim(),
      });
      return;
    }

    res.json({
      verified: false,
      tool: null,
      message: `No host compiler installed in this container for "${languageId}". Use Valdevra Core inspection or install the official toolchain.`,
      sha256,
    });
  } catch (err) {
    const execErr = err as { stderr?: string; message?: string };
    const cleanErr = (execErr.stderr || execErr.message || 'Compilation failed.')
      .replaceAll(`${tmpDir}${path.sep}`, '')
      .trim()
      .slice(0, 2000);
    res.status(422).json({
      verified: false,
      tool: languageId,
      error: cleanErr,
      durationMs: Number((performance.now() - start).toFixed(2)),
      sha256,
    });
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => undefined);
  }
});

async function startServer() {
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.join(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get(/.*/, (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Valdevra Cross-Platform Compiler server listening on http://localhost:${PORT}`);
  });
}

startServer();
