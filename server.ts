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

import { parseCompilerDiagnostics } from './src/core/adapters.ts';
import { scanCoreSources } from './src/core/auditor_scan.ts';
import { TOOLCHAIN_SPECS } from './src/core/registry.ts';
import type { ToolchainStatus } from './src/core/types.ts';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT ?? 3000);
const IS_PROD = process.env.NODE_ENV === 'production';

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

app.get('/api/audit', async (_req, res) => {
  try {
    const coreDir = path.join(__dirname, 'src', 'core');
    const entries = await fs.readdir(coreDir, { withFileTypes: true });
    const files = await Promise.all(
      entries
        .filter((e) => e.isFile() && e.name.endsWith('.ts'))
        .map(async (e) => ({
          path: `src/core/${e.name}`,
          content: await fs.readFile(path.join(coreDir, e.name), 'utf8'),
        }))
    );
    const sourceScan = scanCoreSources(files);
    res.json({
      auditedAt: new Date().toISOString(),
      sourceScan,
    });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Core source audit failed.' });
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
  if (Buffer.byteLength(source, 'utf8') > 100_000) {
    res.status(413).json({ error: 'Source exceeds 100 KB compilation limit.' });
    return;
  }

  const sanitizeTmpPath = (text: string, dir: string): string =>
    text.replaceAll(`${dir}${path.sep}`, '').replaceAll(dir, '<workspace>');

  const sha256 = createHash('sha256').update(source).digest('hex');
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'valdevra-cpc-'));
  const start = performance.now();

  try {
    if (languageId === 'typescript' || languageId === 'javascript') {
      const esbuildPath = await resolveBinaryPath('esbuild');
      if (!esbuildPath) {
        res.json({ verified: false, tool: null, message: 'esbuild binary not available on host.', sha256, digestAlgorithm: 'sha256' });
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
              ['--ignoreConfig', '--noEmit', '--target', 'ES2022', '--module', 'ESNext', '--moduleResolution', 'bundler', '--skipLibCheck', inFile],
              { cwd: tmpDir, timeout: 6000 }
            );
            typeCheckNotes = 'tsc --noEmit: 0 type errors';
          } catch (tscErr) {
            const te = tscErr as { stdout?: string; stderr?: string };
            const firstLines = `${te.stdout ?? ''}\n${te.stderr ?? ''}`
              .split('\n')
              .map((l) => sanitizeTmpPath(l.trim(), tmpDir))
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
        digestAlgorithm: 'sha256',
        durationMs: Number((performance.now() - start).toFixed(2)),
        stderr: '',
        note: typeCheckNotes || undefined,
      });
      return;
    }

    if (languageId === 'css') {
      const esbuildPath = await resolveBinaryPath('esbuild');
      if (!esbuildPath) {
        res.json({ verified: false, tool: null, message: 'esbuild binary not available on host.', sha256, digestAlgorithm: 'sha256' });
        return;
      }
      const inFile = path.join(tmpDir, 'entry.css');
      const outFile = path.join(tmpDir, 'out.css');
      await fs.writeFile(inFile, source, 'utf8');
      const args = [inFile, `--outfile=${outFile}`];
      if (optimize === true) args.push('--minify');
      await execFileAsync(esbuildPath, args, { timeout: 6000 });
      const output = await fs.readFile(outFile, 'utf8');
      const outHash = createHash('sha256').update(output).digest('hex');
      const outputBytes = Buffer.byteLength(output, 'utf8');
      res.json({
        verified: true,
        tool: 'esbuild',
        artifactType: optimize === true ? 'Minified CSS3 Stylesheet' : 'Processed CSS3 Stylesheet',
        artifactFileName: optimize === true ? 'styles.min.css' : 'styles.css',
        artifactBase64: outputBytes <= 256_000 ? Buffer.from(output, 'utf8').toString('base64') : undefined,
        outputBytes,
        outputCode: output,
        sha256: outHash,
        digestAlgorithm: 'sha256',
        durationMs: Number((performance.now() - start).toFixed(2)),
        stderr: '',
        note: 'Verified and emitted by host esbuild CSS pipeline.',
      });
      return;
    }

    if (languageId === 'c' || languageId === 'cpp') {
      const compiler = languageId === 'c' ? 'gcc' : 'g++';
      const binPath = await resolveBinaryPath(compiler);
      if (!binPath) {
        res.json({ verified: false, tool: null, message: `${compiler} not installed on host.`, sha256, digestAlgorithm: 'sha256' });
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
      const cleanStderr = sanitizeTmpPath(stderr, tmpDir).trim();
      res.json({
        verified: true,
        tool: compiler,
        artifactType: `Linux ${os.arch()} ELF64 Native Binary`,
        artifactFileName: `valdevra-${languageId}-linux-${os.arch()}`,
        artifactBase64: binBuf.byteLength <= 256_000 ? binBuf.toString('base64') : undefined,
        outputBytes: binBuf.byteLength,
        sha256: binHash,
        digestAlgorithm: 'sha256',
        durationMs: Number((performance.now() - start).toFixed(2)),
        stderr: cleanStderr,
        diagnostics: cleanStderr ? parseCompilerDiagnostics(compiler, cleanStderr, `entry.${ext}`) : [],
        note: 'Compiled natively to ELF64 without executing the resulting binary.',
      });
      return;
    }

    if (languageId === 'python') {
      const pyPath = await resolveBinaryPath('python3');
      if (!pyPath) {
        res.json({ verified: false, tool: null, message: 'python3 not installed on host.', sha256, digestAlgorithm: 'sha256' });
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
        digestAlgorithm: 'sha256',
        durationMs: Number((performance.now() - start).toFixed(2)),
        stderr: '',
        note: 'Bytecode only — not a standalone native machine-code executable.',
      });
      return;
    }

    if (languageId === 'perl') {
      const perlPath = await resolveBinaryPath('perl');
      if (!perlPath) {
        res.json({ verified: false, tool: null, message: 'perl not installed on host.', sha256, digestAlgorithm: 'sha256' });
        return;
      }
      const perlNoComments = source.replace(/#[^\n]*/g, '');
      const hasCompileTimeBlock = /(?:^|[;\s{}])(?:BEGIN|CHECK|UNITCHECK|INIT)\s*\{/.test(perlNoComments);
      const hasUnsafeUse = Array.from(
        perlNoComments.matchAll(/(?:^|[;\s{}])use\s+([A-Za-z0-9_:.]+)/g)
      ).some((m) => !/^(?:strict|warnings|utf8|feature|constant|v?\d+(?:\.\d+)*)$/i.test(m[1]));
      const hasRequire = /(?:^|[;\s{}])require\b/.test(perlNoComments);
      if (hasCompileTimeBlock || hasUnsafeUse || hasRequire) {
        res.status(422).json({
          verified: false,
          tool: 'perl -c',
          error:
            'Refusing Perl compile-time execution block (BEGIN/CHECK/UNITCHECK/INIT), require, or non-pragma use statement during static syntax verification.',
          durationMs: Number((performance.now() - start).toFixed(2)),
          sha256,
          digestAlgorithm: 'sha256',
        });
        return;
      }
      const inFile = path.join(tmpDir, 'script.pl');
      await fs.writeFile(inFile, source, 'utf8');
      const { stderr } = await execFileAsync(perlPath, ['-c', inFile], { timeout: 6000 });
      res.json({
        verified: true,
        tool: 'perl -c',
        artifactType: 'Validated Perl 5 Source',
        artifactFileName: 'script.pl',
        outputBytes: Buffer.byteLength(source, 'utf8'),
        sha256,
        digestAlgorithm: 'sha256',
        durationMs: Number((performance.now() - start).toFixed(2)),
        stderr: sanitizeTmpPath(stderr, tmpDir).trim(),
        note: 'Syntax checked with perl -c; compile-time blocks, require, and non-pragma use statements are refused for safe static verification.',
      });
      return;
    }

    res.json({
      verified: false,
      tool: null,
      message: `No host compiler installed in this container for "${languageId}". Use Valdevra Core inspection or install the official toolchain.`,
      sha256,
      digestAlgorithm: 'sha256',
    });
  } catch (err) {
    const execErr = err as { stderr?: string; message?: string };
    const cleanErr = sanitizeTmpPath(execErr.stderr || execErr.message || 'Compilation failed.', tmpDir)
      .trim()
      .slice(0, 2000);
    const parserTool =
      languageId === 'c'
        ? 'gcc'
        : languageId === 'cpp'
        ? 'g++'
        : languageId === 'python'
        ? 'python3'
        : languageId === 'perl'
        ? 'perl'
        : languageId === 'typescript'
        ? 'tsc'
        : languageId;
    res.status(422).json({
      verified: false,
      tool: languageId,
      error: cleanErr,
      diagnostics: parseCompilerDiagnostics(parserTool, cleanErr),
      durationMs: Number((performance.now() - start).toFixed(2)),
      sha256,
      digestAlgorithm: 'sha256',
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
