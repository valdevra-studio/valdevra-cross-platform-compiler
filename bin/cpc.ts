#!/usr/bin/env node
/**
 * Valdevra Cross-Platform Compiler CLI (cpc)
 * Run with: npm run cpc -- <command> [options]
 */

import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { bundleWebProject } from '../src/core/bundler';
import { inspectProjectEcosystems, isEcosystemManifestFile, type EcosystemFileInput, type EcosystemReport } from '../src/core/packages';
import { compileSource, deterministicDigest, runCliCommand } from '../src/core/pipeline';
import { COMPILER_VERSION, TOOLCHAIN_SPECS } from '../src/core/registry';
import { SAMPLE_FILES } from '../src/core/samples';
import { parseLanguageToVlir } from '../src/core/frontend_parsers';
import { inspectElf64Executable, linkElf64Objects, linkExecutable, type ExecutableFormat } from '../src/core/linker';
import { emitNativeObject, type NativeArch, type NativeObjectFormat } from '../src/core/native';
import { lowerVuirToVlir, optimizeVlir } from '../src/core/vlir';
import { compileVuirToWasm } from '../src/core/wasm';
import { runProjectAudit, type ProjectAuditReport } from '../src/core/auditor';
import { createStarterContent, inferLanguageFromFileName } from '../src/core/workspace';
import type { ToolchainStatus } from '../src/core/types';

process.stdout.on('error', (err: NodeJS.ErrnoException) => {
  if (err.code === 'EPIPE') process.exit(0);
});

function sha256Hex(data: string | Buffer): string {
  return createHash('sha256').update(data).digest('hex');
}

function assertNoSymlinkAncestors(rootDir: string, targetPath: string, label: string): void {
  const rel = path.relative(rootDir, targetPath);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`Unsafe path outside root: ${label}`);
  }
  const parts = rel.split(path.sep).filter(Boolean);
  let current = rootDir;
  for (let i = 0; i < parts.length; i++) {
    current = path.join(current, parts[i]);
    if (fs.existsSync(current)) {
      const st = fs.lstatSync(current);
      if (st.isSymbolicLink()) {
        throw new Error(`Refusing symlink path segment in ${label}: ${parts.slice(0, i + 1).join('/')}`);
      }
      if (i < parts.length - 1 && !st.isDirectory()) {
        throw new Error(`Expected directory for path segment in ${label}: ${parts.slice(0, i + 1).join('/')}`);
      }
    }
  }
}

function readGitRevision(dir: string): string | null {
  try {
    const rev = execFileSync('git', ['rev-parse', '--short', 'HEAD'], {
      cwd: dir,
      encoding: 'utf8',
      timeout: 1500,
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    return /^[a-f0-9]{4,40}$/i.test(rev) ? rev : null;
  } catch {
    return null;
  }
}

function probeLocalToolchains(): ToolchainStatus[] {
  const localBinDir = path.join(process.cwd(), 'node_modules', '.bin');
  return TOOLCHAIN_SPECS.map((spec) => {
    let binPath: string | null = null;
    const candidate = path.join(localBinDir, spec.binary);
    if (fs.existsSync(candidate)) {
      binPath = candidate;
    } else {
      try {
        const found = execFileSync('which', [spec.binary], { encoding: 'utf8', timeout: 1500, stdio: ['ignore', 'pipe', 'ignore'] })
          .trim()
          .split('\n')[0];
        if (found) binPath = found;
      } catch {
        binPath = null;
      }
    }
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
    let version = 'Detected';
    try {
      const res = spawnSync(binPath, spec.args, { encoding: 'utf8', timeout: 2500 });
      let first = `${res.stdout ?? ''}\n${res.stderr ?? ''}`
        .split('\n')
        .map((l) => l.trim())
        .find(Boolean);
      if (first && spec.binary === 'perl') {
        const pm = first.match(/\((v\d+\.\d+\.\d+)\)/i);
        if (pm) first = `Perl ${pm[1]}`;
      }
      if (first) version = first.slice(0, 100);
    } catch {
      version = 'Detected';
    }
    return {
      id: spec.id,
      name: spec.name,
      binary: spec.binary,
      available: true,
      version,
      path: binPath,
      languages: spec.languages,
      classification: spec.classification,
      note: spec.note,
    };
  });
}

const rawArgs = process.argv.slice(2);
const wantJson = rawArgs.includes('--json');

let activeFileName: string | undefined;
let activeSource: string | undefined;
const consumedIndices = new Set<number>();
const fileFlagEqIdx = rawArgs.findIndex((token) => token.startsWith('--file='));
const fileFlagIdx = rawArgs.indexOf('--file');
let filePath: string | undefined;

if (fileFlagEqIdx >= 0) {
  filePath = rawArgs[fileFlagEqIdx].slice('--file='.length);
  consumedIndices.add(fileFlagEqIdx);
  if (!filePath) {
    console.error('Option --file requires a valid file path.');
    process.exit(1);
  }
} else if (fileFlagIdx >= 0) {
  const nextArg = rawArgs[fileFlagIdx + 1];
  if (!nextArg || nextArg.startsWith('--')) {
    console.error('Option --file requires a valid file path.');
    process.exit(1);
  }
  filePath = nextArg;
  consumedIndices.add(fileFlagIdx);
  consumedIndices.add(fileFlagIdx + 1);
}

if (filePath) {
  try {
    const cwdRoot = path.resolve(process.cwd());
    const resolved = path.resolve(cwdRoot, filePath);
    if (!resolved.startsWith(cwdRoot + path.sep)) {
      console.error(`Refusing to read --file outside workspace root: "${filePath}".`);
      process.exit(1);
    }
    const stat = fs.lstatSync(resolved);
    if (!stat.isFile() || stat.isSymbolicLink()) {
      console.error(`Refusing --file "${filePath}": must be a regular non-symlink file.`);
      process.exit(1);
    }
    if (stat.size > 512_000) {
      console.error(`Refusing --file "${filePath}": exceeds 512 KB limit.`);
      process.exit(1);
    }
    activeSource = fs.readFileSync(resolved, 'utf8');
    activeFileName = path.relative(cwdRoot, resolved).replace(/\\/g, '/');
  } catch (err) {
    console.error(`Failed to read --file "${filePath}": ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}

const filteredArgs = rawArgs.filter((token, idx) => {
  if (token === '--json') return false;
  if (consumedIndices.has(idx)) return false;
  return true;
});

// Load optional cpc.config.json defaults from current working directory
interface CpcConfig {
  name?: string;
  entry?: string;
  optimize?: boolean;
  targets?: string[];
}
let localConfig: CpcConfig = {};
const configPath = path.resolve(process.cwd(), 'cpc.config.json');
if (fs.existsSync(configPath)) {
  try {
    const cfgStat = fs.lstatSync(configPath);
    if (!cfgStat.isFile() || cfgStat.isSymbolicLink()) {
      console.error('Refusing cpc.config.json: must be a regular non-symlink file.');
      process.exit(1);
    }
    const rawConfig = JSON.parse(fs.readFileSync(configPath, 'utf8')) as unknown;
    if (rawConfig && typeof rawConfig === 'object' && !Array.isArray(rawConfig)) {
      const cfg = rawConfig as Record<string, unknown>;
      if (typeof cfg.name === 'string') localConfig.name = cfg.name;
      if (typeof cfg.entry === 'string') localConfig.entry = cfg.entry.replace(/\\/g, '/').replace(/^\/+/, '');
      if (typeof cfg.optimize === 'boolean') localConfig.optimize = cfg.optimize;
      if (Array.isArray(cfg.targets)) {
        localConfig.targets = cfg.targets.filter((t): t is string => typeof t === 'string');
      }
    }
  } catch (err) {
    console.error(`Invalid cpc.config.json: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}

const getCliFlag = (name: string): string | undefined => {
  const prefix = `--${name}=`;
  const eq = filteredArgs.find((t) => t.startsWith(prefix));
  if (eq) return eq.slice(prefix.length) || undefined;
  const idx = filteredArgs.indexOf(`--${name}`);
  const next = idx >= 0 ? filteredArgs[idx + 1] : undefined;
  return next && !next.startsWith('--') ? next : undefined;
};

const primaryCmd = (filteredArgs[0] ?? 'help').toLowerCase();

if (primaryCmd === 'link-obj') {
  const cwdRoot = path.resolve(process.cwd());
  const objPaths: string[] = [];
  for (let i = 1; i < filteredArgs.length; i++) {
    const tok = filteredArgs[i];
    if (tok.startsWith('--obj=')) {
      const val = tok.slice('--obj='.length);
      for (const part of val.split(',')) {
        if (part.trim()) objPaths.push(part.trim());
      }
    } else if (tok === '--obj') {
      const next = filteredArgs[i + 1];
      if (!next || next.startsWith('--')) {
        console.error('Option --obj requires a path to an ELF64 .o file.');
        process.exit(1);
      }
      i++;
      for (const part of next.split(',')) {
        if (part.trim()) objPaths.push(part.trim());
      }
    }
  }
  if (objPaths.length === 0) {
    console.error('Usage: cpc link-obj --obj <a.o> [--obj <b.o>...] [--entry <fn>] [--arch x86-64|arm64] [--write] [--out <f>]');
    process.exit(1);
  }
  const buffers: Uint8Array[] = [];
  for (const rel of objPaths) {
    const resolved = path.resolve(cwdRoot, rel);
    if (!resolved.startsWith(cwdRoot + path.sep)) {
      console.error(`Refusing to read --obj outside workspace root: "${rel}".`);
      process.exit(1);
    }
    try {
      assertNoSymlinkAncestors(cwdRoot, resolved, rel);
      const st = fs.lstatSync(resolved);
      if (!st.isFile() || st.isSymbolicLink()) {
        console.error(`Refusing --obj "${rel}": must be a regular non-symlink file.`);
        process.exit(1);
      }
      if (st.size > 16 * 1024 * 1024) {
        console.error(`Refusing --obj "${rel}": exceeds 16 MB limit.`);
        process.exit(1);
      }
      buffers.push(new Uint8Array(fs.readFileSync(resolved)));
    } catch (err) {
      console.error(`Failed to read --obj "${rel}": ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  }
  const rawArch = getCliFlag('arch')?.toLowerCase();
  const arch: NativeArch | undefined =
    rawArch === 'arm64' || rawArch === 'aarch64' ? 'arm64' : rawArch === 'x86-64' || rawArch === 'x64' ? 'x86-64' : undefined;
  const entryName = getCliFlag('entry') ?? 'main';
  const linked = linkElf64Objects(buffers, { entryName, arch });
  const inspected = linked.ok ? inspectElf64Executable(linked.bytes) : null;
  let writtenFile: string | undefined;
  let sha256: string | undefined;
  if (linked.ok && filteredArgs.includes('--write')) {
    const outArg = getCliFlag('out') ?? 'dist/app';
    const targetPath = path.resolve(cwdRoot, outArg);
    if (!targetPath.startsWith(cwdRoot + path.sep)) {
      console.error(`Refusing to write outside workspace root: "${outArg}".`);
      process.exit(1);
    }
    assertNoSymlinkAncestors(cwdRoot, targetPath, outArg);
    if (fs.existsSync(targetPath)) {
      const existingStat = fs.lstatSync(targetPath);
      if (!existingStat.isFile() || existingStat.isSymbolicLink()) {
        console.error(`Refusing to overwrite non-regular file or symlink: "${outArg}".`);
        process.exit(1);
      }
    }
    const buf = Buffer.from(linked.bytes);
    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    fs.writeFileSync(targetPath, buf, { mode: 0o755 });
    writtenFile = path.relative(cwdRoot, targetPath).replace(/\\/g, '/');
    sha256 = sha256Hex(buf);
  }
  if (wantJson) {
    console.log(
      JSON.stringify(
        {
          ok: linked.ok,
          format: 'elf64',
          arch: linked.arch,
          entryPoint: linked.entryPoint,
          entrySymbol: linked.entrySymbol,
          byteLength: linked.byteLength,
          inputs: objPaths,
          linkedSymbols: linked.linkedSymbols,
          segments: inspected?.programHeaders.length ?? 0,
          diagnostics: linked.diagnostics,
          note: linked.note,
          ...(writtenFile ? { writtenFiles: [writtenFile], sha256, checksumAlgorithm: 'sha256', signingStatus: 'unsigned' } : {}),
        },
        null,
        2
      )
    );
  } else {
    console.log(`cpc link-obj — ELF64 (${linked.arch}) · ${objPaths.length} object(s)`);
    if (linked.ok) {
      console.log(`  Entry:     _start -> ${linked.entrySymbol} @ 0x${linked.entryPoint.toString(16)}`);
      console.log(`  Bytes:     ${linked.byteLength} (${inspected?.programHeaders.length ?? 0} PT_LOAD segment(s))`);
      console.log(`  Symbols:   ${linked.linkedSymbols.map((s) => `${s.name} (0x${s.vaddr.toString(16)})`).join(', ')}`);
      if (writtenFile && sha256) {
        console.log(`  SHA-256:   ${sha256}`);
        console.log(`  Written:   ${writtenFile}`);
      }
    } else {
      for (const d of linked.diagnostics) console.error(`  [${d.code}] ${d.message}`);
    }
    console.log(`  Note:      ${linked.note}`);
  }
  process.exit(linked.ok ? 0 : 1);
}

const needsProbe = ['doctor', 'toolchains', 'adapters', 'signing', 'audit', 'sbom', 'export', 'deploy'].includes(primaryCmd);

const cwd = path.resolve(process.cwd());
const collectWebFilesFromDir = (dirArg: string): {
  projectDir: string;
  files: Array<{ id: string; fileName: string; languageId: string; content: string }>;
  config: { name?: string; entry?: string; optimize?: boolean };
} => {
  const projectDir = path.resolve(cwd, dirArg);
  if (projectDir !== cwd && !projectDir.startsWith(cwd + path.sep)) {
    console.error(`Refusing to read outside workspace root: "${dirArg}".`);
    process.exit(1);
  }
  if (!fs.existsSync(projectDir)) {
    console.error(`Project directory not found: "${dirArg}".`);
    process.exit(1);
  }
  const projectStat = fs.lstatSync(projectDir);
  if (!projectStat.isDirectory() || projectStat.isSymbolicLink()) {
    console.error(`Refusing project directory "${dirArg}": must be a regular non-symlink directory.`);
    process.exit(1);
  }
  const config: { name?: string; entry?: string; optimize?: boolean } = {};
  const dirCfgPath = path.join(projectDir, 'cpc.config.json');
  if (fs.existsSync(dirCfgPath)) {
    try {
      const dirCfgStat = fs.lstatSync(dirCfgPath);
      if (!dirCfgStat.isFile() || dirCfgStat.isSymbolicLink()) {
        console.error(`Refusing cpc.config.json in "${dirArg}": must be a regular non-symlink file.`);
        process.exit(1);
      }
      const dc = JSON.parse(fs.readFileSync(dirCfgPath, 'utf8')) as Record<string, unknown>;
      if (typeof dc.entry === 'string') config.entry = dc.entry.replace(/\\/g, '/').replace(/^\/+/, '');
      if (typeof dc.optimize === 'boolean') config.optimize = dc.optimize;
      if (typeof dc.name === 'string') config.name = dc.name;
    } catch (err) {
      console.error(`Invalid cpc.config.json in "${dirArg}": ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  }
  const files: Array<{ id: string; fileName: string; languageId: string; content: string }> = [];
  const SKIP_DIRS = new Set(['node_modules', 'dist', '.git']);
  const WEB_LANGS = new Set(['typescript', 'javascript', 'html', 'css', 'json']);
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (files.length >= 200) return;
      if (entry.name.startsWith('.') || SKIP_DIRS.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (!full.startsWith(projectDir + path.sep)) continue;
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        const stat = fs.statSync(full);
        if (stat.size > 256_000) continue;
        const rel = path.relative(projectDir, full).replace(/\\/g, '/');
        const inferred = inferLanguageFromFileName(rel);
        if (!WEB_LANGS.has(inferred.languageId)) continue;
        if (!/\.(ts|tsx|mts|cts|js|mjs|cjs|html|htm|css|json)$/i.test(rel)) continue;
        files.push({
          id: `dir-${files.length + 1}`,
          fileName: rel,
          languageId: inferred.languageId,
          content: fs.readFileSync(full, 'utf8'),
        });
      }
    }
  };
  walk(projectDir);
  if (files.length === 0) {
    console.error(`No web source files found in "${dirArg}".`);
    process.exit(1);
  }
  return { projectDir, files, config };
};

const LOCKFILE_BASENAMES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lock',
  'bun.lockb',
  'composer.lock',
  'cargo.lock',
  'go.sum',
  'poetry.lock',
  'uv.lock',
  'pipfile.lock',
  'gradle.lockfile',
  'packages.lock.json',
  'gemfile.lock',
  'mix.lock',
  'pubspec.lock',
  'renv.lock',
]);

const collectEcosystemFilesFromDir = (dirArg: string): EcosystemFileInput[] => {
  const projectDir = path.resolve(cwd, dirArg);
  if (projectDir !== cwd && !projectDir.startsWith(cwd + path.sep)) {
    console.error(`Refusing to inspect outside workspace root: "${dirArg}".`);
    process.exit(1);
  }
  if (!fs.existsSync(projectDir)) {
    console.error(`Project directory not found: "${dirArg}".`);
    process.exit(1);
  }
  const projectStat = fs.lstatSync(projectDir);
  if (!projectStat.isDirectory() || projectStat.isSymbolicLink()) {
    console.error(`Refusing directory "${dirArg}": must be a regular non-symlink directory.`);
    process.exit(1);
  }
  const found: EcosystemFileInput[] = [];
  const SKIP_DIRS = new Set(['node_modules', 'dist', '.git', 'build', 'target']);
  const walk = (dir: string, depth: number) => {
    if (depth > 4 || found.length >= 100) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (found.length >= 100) return;
      if (entry.isSymbolicLink()) continue;
      if (entry.name.startsWith('.') || SKIP_DIRS.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (!full.startsWith(projectDir + path.sep)) continue;
      if (entry.isDirectory()) {
        walk(full, depth + 1);
      } else if (entry.isFile() && isEcosystemManifestFile(entry.name)) {
        const rel = path.relative(projectDir, full).replace(/\\/g, '/');
        const lower = entry.name.toLowerCase();
        if (LOCKFILE_BASENAMES.has(lower)) {
          found.push({ fileName: rel, content: '' });
        } else {
          const stat = fs.lstatSync(full);
          if (stat.isSymbolicLink() || stat.size > 512_000) continue;
          found.push({ fileName: rel, content: fs.readFileSync(full, 'utf8') });
        }
      }
    }
  };
  walk(projectDir, 0);
  return found;
};

let bundleSummary: Parameters<typeof runCliCommand>[1] extends infer C ? (C extends { bundleSummary?: infer B } ? B : undefined) : undefined;
let verifySummary: Parameters<typeof runCliCommand>[1] extends infer C ? (C extends { verifySummary?: infer V } ? V : undefined) : undefined;
let ecosystemReport: EcosystemReport | undefined;
let projectAudit: ProjectAuditReport | undefined;
let sbomDependencies: string[] | undefined;
let writtenFiles: string[] = [];
if (primaryCmd === 'audit' && (filteredArgs.includes('--repo') || filteredArgs.includes('--project'))) {
  const coreDir = path.resolve(cwd, 'src/core');
  if (fs.existsSync(coreDir)) {
    const coreStat = fs.lstatSync(coreDir);
    if (coreStat.isDirectory() && !coreStat.isSymbolicLink() && coreDir.startsWith(cwd + path.sep)) {
      const coreFiles = fs
        .readdirSync(coreDir, { withFileTypes: true })
        .filter((e) => e.isFile() && !e.isSymbolicLink() && e.name.endsWith('.ts'))
        .map((e) => ({
          path: `src/core/${e.name}`,
          content: fs.readFileSync(path.join(coreDir, e.name), 'utf8'),
        }));
      projectAudit = runProjectAudit({ coreFiles });
    }
  }
}
if (primaryCmd === 'deps') {
  const dirArg = getCliFlag('dir') ?? '.';
  const ecoFiles = collectEcosystemFilesFromDir(dirArg);
  ecosystemReport = inspectProjectEcosystems(ecoFiles);
}
if (primaryCmd === 'sbom') {
  const dirArg = getCliFlag('dir');
  if (dirArg) {
    const depSet = new Set<string>();
    const ecoFiles = collectEcosystemFilesFromDir(dirArg);
    const ecoReport = inspectProjectEcosystems(ecoFiles);
    for (const d of ecoReport.allDependencies) depSet.add(d);
    const projectDir = path.resolve(cwd, dirArg);
    const hasWebFiles = fs.existsSync(projectDir) && fs.readdirSync(projectDir).some((n) => n === 'src' || /\.(ts|tsx|js|mjs|cjs|html|htm|css)$/i.test(n));
    if (hasWebFiles) {
      try {
        const loaded = collectWebFilesFromDir(dirArg);
        const entryFile = getCliFlag('entry') ?? loaded.config.entry ?? 'src/app.ts';
        const res = bundleWebProject(loaded.files, { entryFile, optimize: false });
        for (const e of res.graph.edges) depSet.add(e.specifier);
      } catch {
        // Ecosystem dependencies alone are sufficient if no web entry bundle exists
      }
    }
    sbomDependencies = Array.from(depSet).sort();
  }
}
if (primaryCmd === 'build') {
  const dirArg = getCliFlag('dir');
  let optimize = filteredArgs.includes('--optimize') || (!filteredArgs.includes('--no-optimize') && Boolean(localConfig.optimize));
  let entryFile = getCliFlag('entry') ?? localConfig.entry ?? 'src/app.ts';
  let webFiles: Array<{ id: string; fileName: string; languageId: string; content: string }>;

  if (dirArg) {
    const loaded = collectWebFilesFromDir(dirArg);
    if (!getCliFlag('entry') && loaded.config.entry) entryFile = loaded.config.entry;
    if (!filteredArgs.includes('--optimize') && !filteredArgs.includes('--no-optimize') && loaded.config.optimize !== undefined) {
      optimize = loaded.config.optimize;
    }
    if (loaded.config.name) localConfig.name = loaded.config.name;
    webFiles = loaded.files;
  } else {
    webFiles = SAMPLE_FILES.filter((s) => s.group === 'web-project').map((s) => ({
      id: s.id,
      fileName: s.fileName,
      languageId: s.languageId,
      content: activeFileName && s.fileName === activeFileName && activeSource !== undefined ? activeSource : s.content,
    }));
  }
  const res = bundleWebProject(webFiles, { entryFile, optimize });
  bundleSummary = {
    ok: res.ok,
    entryFile: res.entryFile,
    files: res.graph.files.length,
    hashedJsFile: res.hashedJsFile,
    hashedCssFile: res.hashedCssFile,
    sourceMapFile: res.hashedSourceMapFile,
    jsBytes: res.stats.jsBytes,
    cssBytes: res.stats.cssBytes,
    bundleBytes: res.stats.bundleBytes,
    durationMs: res.stats.durationMs,
    usedExports: res.treeShaking.usedExports,
    unusedExports: res.treeShaking.unusedExports,
    cycles: res.graph.cycles,
  };

  if (filteredArgs.includes('--write') && res.ok) {
    const cwd = path.resolve(process.cwd());
    const outArg = getCliFlag('out') ?? 'dist';
    const outDir = path.resolve(cwd, outArg);
    if (!outDir.startsWith(cwd + path.sep)) {
      console.error(`Refusing to write outside project root: "${outArg}".`);
      process.exit(1);
    }
    if (fs.existsSync(outDir)) {
      const outStat = fs.lstatSync(outDir);
      if (!outStat.isDirectory() || outStat.isSymbolicLink()) {
        console.error(`Refusing to write into non-directory or symlink: "${outArg}".`);
        process.exit(1);
      }
    }
    const writeSafe = (relToDist: string, data: string) => {
      const targetPath = path.resolve(outDir, relToDist);
      if (!targetPath.startsWith(outDir + path.sep)) {
        throw new Error(`Unsafe output path: ${relToDist}`);
      }
      assertNoSymlinkAncestors(outDir, targetPath, relToDist);
      fs.mkdirSync(path.dirname(targetPath), { recursive: true });
      fs.writeFileSync(targetPath, data, 'utf8');
      writtenFiles.push(path.relative(cwd, targetPath).replace(/\\/g, '/'));
    };
    const jsRel = res.hashedJsFile.replace(/^dist\//, '');
    const cssRel = res.hashedCssFile.replace(/^dist\//, '');
    const mapRel = res.hashedSourceMapFile.replace(/^dist\//, '');
    const buildId = `bld-${deterministicDigest(`${jsRel}|${cssRel}|${optimize}`).slice(0, 10)}`;
    const jsWithMapComment = `${res.bundledJs}\n//# sourceMappingURL=${path.basename(mapRel)}\n`;
    const emittedEntries: Array<[string, string]> = [
      [jsRel, jsWithMapComment],
      [mapRel, res.sourceMapJson],
      [cssRel, res.bundledCss],
      ['bundle.html', res.bundleHtml],
    ];
    const checksums: Record<string, string> = {};
    const artifactSizes: Record<string, number> = {};
    let totalOutputBytes = 0;
    for (const [rel, payload] of emittedEntries) {
      writeSafe(rel, payload);
      checksums[rel] = sha256Hex(payload);
      const size = Buffer.byteLength(payload, 'utf8');
      artifactSizes[rel] = size;
      totalOutputBytes += size;
    }
    const sourceRevision = readGitRevision(cwd);
    writeSafe(
      'manifest.json',
      JSON.stringify(
        {
          manifestVersion: '1.0.0',
          buildId,
          compilerVersion: COMPILER_VERSION,
          project: localConfig.name ?? 'valdevra-web-starter',
          sourceRevision,
          targetId: 'web',
          targetOs: 'web',
          targetArch: 'js',
          abi: 'Browser ES2022',
          runtimeRequirement: 'Modern Browser (ES2022)',
          entryFile: res.entryFile,
          optimize,
          hashedJsFile: jsRel,
          hashedCssFile: cssRel,
          sourceMapFile: mapRel,
          totalOutputBytes,
          checksumAlgorithm: 'sha256',
          checksums,
          artifactSizes,
          signingStatus: 'unsigned',
          reproducible: true,
          assets: res.assets,
          treeShaking: res.treeShaking,
          digestAlgorithm: 'fnv1a-256',
        },
        null,
        2
      )
    );
  }
}

if (primaryCmd === 'verify') {
  const outArg = getCliFlag('out') ?? 'dist';
  const outDir = path.resolve(cwd, outArg);
  if (!outDir.startsWith(cwd + path.sep)) {
    console.error(`Refusing to verify outside workspace root: "${outArg}".`);
    process.exit(1);
  }
  const relOut = path.relative(cwd, outDir).replace(/\\/g, '/');
  if (!fs.existsSync(outDir)) {
    verifySummary = {
      ok: false,
      outDir: relOut,
      manifestVersion: 'unknown',
      buildId: 'none',
      algorithm: 'sha256',
      checked: 0,
      passed: 0,
      failed: 1,
      results: [{ file: 'manifest.json', status: 'missing', expectedSha256: '', reason: `Output directory not found: ${relOut}` }],
    };
  } else {
    const outStat = fs.lstatSync(outDir);
    if (!outStat.isDirectory() || outStat.isSymbolicLink()) {
      console.error(`Refusing to verify non-directory or symlink: "${outArg}".`);
      process.exit(1);
    }
    const manifestPath = path.join(outDir, 'manifest.json');
    if (!fs.existsSync(manifestPath)) {
      verifySummary = {
        ok: false,
        outDir: relOut,
        manifestVersion: 'unknown',
        buildId: 'none',
        algorithm: 'sha256',
        checked: 0,
        passed: 0,
        failed: 1,
        results: [{ file: 'manifest.json', status: 'missing', expectedSha256: '', reason: 'Missing manifest.json' }],
      };
    } else if (fs.lstatSync(manifestPath).isSymbolicLink()) {
      verifySummary = {
        ok: false,
        outDir: relOut,
        manifestVersion: 'unknown',
        buildId: 'none',
        algorithm: 'sha256',
        checked: 0,
        passed: 0,
        failed: 1,
        results: [{ file: 'manifest.json', status: 'unsafe', expectedSha256: '', reason: 'Refusing symlink manifest.json' }],
      };
    } else {
      let manifest: Record<string, unknown> | null = null;
      try {
        manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as Record<string, unknown>;
      } catch (err) {
        verifySummary = {
          ok: false,
          outDir: relOut,
          manifestVersion: 'unknown',
          buildId: 'none',
          algorithm: 'sha256',
          checked: 0,
          passed: 0,
          failed: 1,
          results: [{ file: 'manifest.json', status: 'mismatch', expectedSha256: '', reason: `Invalid JSON: ${err instanceof Error ? err.message : String(err)}` }],
        };
      }
      if (manifest) {
        const checksums =
          manifest.checksums && typeof manifest.checksums === 'object' && !Array.isArray(manifest.checksums)
            ? (manifest.checksums as Record<string, unknown>)
            : null;
        const sizes =
          manifest.artifactSizes && typeof manifest.artifactSizes === 'object' && !Array.isArray(manifest.artifactSizes)
            ? (manifest.artifactSizes as Record<string, unknown>)
            : {};
        const algorithm = typeof manifest.checksumAlgorithm === 'string' ? manifest.checksumAlgorithm : 'sha256';
        const results: Array<{
          file: string;
          status: 'ok' | 'missing' | 'mismatch' | 'unsafe';
          expectedSha256: string;
          actualSha256?: string;
          expectedBytes?: number;
          actualBytes?: number;
          reason?: string;
        }> = [];
        if (!checksums || Object.keys(checksums).length === 0) {
          results.push({
            file: 'manifest.json',
            status: 'mismatch',
            expectedSha256: '',
            reason: 'Manifest has no host SHA-256 checksums. Re-run `cpc build --write`.',
          });
        } else if (algorithm !== 'sha256') {
          results.push({
            file: 'manifest.json',
            status: 'mismatch',
            expectedSha256: '',
            reason: `Unsupported checksumAlgorithm "${algorithm}". Expected "sha256".`,
          });
        } else {
          for (const [relFile, expectedRaw] of Object.entries(checksums)) {
            const expectedSha = typeof expectedRaw === 'string' ? expectedRaw : '';
            const expectedBytes = typeof sizes[relFile] === 'number' ? (sizes[relFile] as number) : undefined;
            const resolved = path.resolve(outDir, relFile);
            if (!resolved.startsWith(outDir + path.sep)) {
              results.push({ file: relFile, status: 'unsafe', expectedSha256: expectedSha, expectedBytes, reason: 'Path escapes output directory' });
              continue;
            }
            try {
              assertNoSymlinkAncestors(outDir, resolved, relFile);
            } catch (err) {
              results.push({ file: relFile, status: 'unsafe', expectedSha256: expectedSha, expectedBytes, reason: err instanceof Error ? err.message : String(err) });
              continue;
            }
            if (!fs.existsSync(resolved)) {
              results.push({ file: relFile, status: 'missing', expectedSha256: expectedSha, expectedBytes, reason: 'Artifact file missing' });
              continue;
            }
            const st = fs.lstatSync(resolved);
            if (!st.isFile() || st.isSymbolicLink()) {
              results.push({ file: relFile, status: 'unsafe', expectedSha256: expectedSha, expectedBytes, reason: 'Artifact is not a regular non-symlink file' });
              continue;
            }
            const data = fs.readFileSync(resolved);
            const actualSha = sha256Hex(data);
            const actualBytes = data.byteLength;
            if (actualSha !== expectedSha) {
              results.push({ file: relFile, status: 'mismatch', expectedSha256: expectedSha, actualSha256: actualSha, expectedBytes, actualBytes, reason: 'SHA-256 digest mismatch' });
            } else if (expectedBytes !== undefined && actualBytes !== expectedBytes) {
              results.push({ file: relFile, status: 'mismatch', expectedSha256: expectedSha, actualSha256: actualSha, expectedBytes, actualBytes, reason: 'Byte size mismatch' });
            } else {
              results.push({ file: relFile, status: 'ok', expectedSha256: expectedSha, actualSha256: actualSha, expectedBytes, actualBytes });
            }
          }
        }
        const passed = results.filter((r) => r.status === 'ok').length;
        const failed = results.length - passed;
        verifySummary = {
          ok: failed === 0 && results.length > 0,
          outDir: relOut,
          manifestVersion: typeof manifest.manifestVersion === 'string' ? manifest.manifestVersion : 'unknown',
          buildId: typeof manifest.buildId === 'string' ? manifest.buildId : 'unknown',
          algorithm,
          checked: results.length,
          passed,
          failed,
          results,
        };
      }
    }
  }
}

let cleanedDir: string | undefined;
let cleanMissingDir: string | undefined;
if (primaryCmd === 'clean' && filteredArgs.includes('--write')) {
  const outArg = getCliFlag('out') ?? 'dist';
  const targetDir = path.resolve(cwd, outArg);
  if (!targetDir.startsWith(cwd + path.sep)) {
    console.error(`Refusing to clean outside workspace root: "${outArg}".`);
    process.exit(1);
  }
  if (!fs.existsSync(targetDir)) {
    cleanMissingDir = path.relative(cwd, targetDir).replace(/\\/g, '/');
  } else {
    const stat = fs.lstatSync(targetDir);
    if (!stat.isDirectory() || stat.isSymbolicLink()) {
      console.error(`Refusing to delete "${outArg}": must be a regular non-symlink directory.`);
      process.exit(1);
    }
    const manifestPath = path.join(targetDir, 'manifest.json');
    let isCpcOut = false;
    if (fs.existsSync(manifestPath)) {
      try {
        const m = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as Record<string, unknown>;
        isCpcOut =
          (m.digestAlgorithm === 'fnv1a-256' ||
            (m.manifestVersion === '1.0.0' && m.checksumAlgorithm === 'sha256')) &&
          Array.isArray(m.assets);
      } catch {
        isCpcOut = false;
      }
    }
    if (!isCpcOut) {
      console.error(`Refusing to delete "${outArg}": missing Valdevra cpc manifest.json.`);
      process.exit(1);
    }
    fs.rmSync(targetDir, { recursive: true, force: true });
    cleanedDir = path.relative(cwd, targetDir).replace(/\\/g, '/');
  }
}

const result = runCliCommand(filteredArgs.join(' ') || 'help', {
  activeFileName,
  activeSource,
  toolchains: needsProbe ? probeLocalToolchains() : undefined,
  dependencies: sbomDependencies,
  bundleSummary,
  verifySummary,
  ecosystemReport,
  projectAudit,
});

if (primaryCmd === 'init' && filteredArgs.includes('--write') && result.exitCode === 0 && result.json && typeof result.json === 'object') {
  const outArg = getCliFlag('out') ?? 'cpc.config.json';
  const targetPath = path.resolve(cwd, outArg);
  if (!targetPath.startsWith(cwd + path.sep)) {
    console.error(`Refusing to write outside workspace root: "${outArg}".`);
    process.exit(1);
  }
  assertNoSymlinkAncestors(cwd, targetPath, outArg);
  if (fs.existsSync(targetPath)) {
    console.error(`Refusing to overwrite existing file: "${outArg}". Remove it first or pass --out <new-file>.`);
    process.exit(1);
  }
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  fs.writeFileSync(targetPath, JSON.stringify(result.json, null, 2) + '\n', 'utf8');
  writtenFiles.push(path.relative(cwd, targetPath).replace(/\\/g, '/'));
}

if (primaryCmd === 'sbom' && filteredArgs.includes('--write') && result.exitCode === 0 && result.json && typeof result.json === 'object') {
  const outArg = getCliFlag('out') ?? 'sbom.cdx.json';
  const targetPath = path.resolve(cwd, outArg);
  if (!targetPath.startsWith(cwd + path.sep)) {
    console.error(`Refusing to write outside workspace root: "${outArg}".`);
    process.exit(1);
  }
  assertNoSymlinkAncestors(cwd, targetPath, outArg);
  if (fs.existsSync(targetPath)) {
    const existingStat = fs.lstatSync(targetPath);
    if (!existingStat.isFile() || existingStat.isSymbolicLink()) {
      console.error(`Refusing to overwrite non-regular file or symlink: "${outArg}".`);
      process.exit(1);
    }
  }
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  fs.writeFileSync(targetPath, JSON.stringify(result.json, null, 2) + '\n', 'utf8');
  writtenFiles.push(path.relative(cwd, targetPath).replace(/\\/g, '/'));
}

if (primaryCmd === 'wasm' && filteredArgs.includes('--write') && result.exitCode === 0) {
  const outArg = getCliFlag('out') ?? 'dist/module.wasm';
  const targetPath = path.resolve(cwd, outArg);
  if (!targetPath.startsWith(cwd + path.sep)) {
    console.error(`Refusing to write outside workspace root: "${outArg}".`);
    process.exit(1);
  }
  assertNoSymlinkAncestors(cwd, targetPath, outArg);
  if (fs.existsSync(targetPath)) {
    const existingStat = fs.lstatSync(targetPath);
    if (!existingStat.isFile() || existingStat.isSymbolicLink()) {
      console.error(`Refusing to overwrite non-regular file or symlink: "${outArg}".`);
      process.exit(1);
    }
  }
  const wasmFileArg = getCliFlag('file') ?? activeFileName ?? 'src/math.ts';
  const wasmLangArg = getCliFlag('language')?.toLowerCase() ?? 'typescript';
  const wasmSource =
    activeSource ?? 'export function add(a: number, b: number): number {\n  return a + b;\n}\nexport const answer = 42;\n';
  const compiled = compileSource({
    source: wasmSource,
    fileName: wasmFileArg,
    languageId: wasmLangArg,
    targetId: 'wasm32-wasi',
    optimize: true,
  });
  const wasmRes = compileVuirToWasm(compiled.vuir, wasmSource);
  if (!wasmRes.ok) {
    console.error(wasmRes.note);
    process.exit(1);
  }
  const buf = Buffer.from(wasmRes.bytes);
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  fs.writeFileSync(targetPath, buf);
  const relWritten = path.relative(cwd, targetPath).replace(/\\/g, '/');
  writtenFiles.push(relWritten);
  if (result.json && typeof result.json === 'object') {
    (result.json as Record<string, unknown>).sha256 = sha256Hex(buf);
    (result.json as Record<string, unknown>).checksumAlgorithm = 'sha256';
    (result.json as Record<string, unknown>).signingStatus = 'unsigned';
  } else {
    result.lines.push(`  SHA-256:   ${sha256Hex(buf)}`);
  }
}

if (primaryCmd === 'native' && filteredArgs.includes('--write') && result.exitCode === 0) {
  const archArg = (getCliFlag('arch') ?? 'x86-64').toLowerCase() as NativeArch;
  const fmtArg = (getCliFlag('format') ?? 'elf64').toLowerCase() as NativeObjectFormat;
  const ext = fmtArg === 'pe-coff' ? '.obj' : '.o';
  const outArg = getCliFlag('out') ?? `dist/module-${archArg}${ext}`;
  const targetPath = path.resolve(cwd, outArg);
  if (!targetPath.startsWith(cwd + path.sep)) {
    console.error(`Refusing to write outside workspace root: "${outArg}".`);
    process.exit(1);
  }
  assertNoSymlinkAncestors(cwd, targetPath, outArg);
  if (fs.existsSync(targetPath)) {
    const existingStat = fs.lstatSync(targetPath);
    if (!existingStat.isFile() || existingStat.isSymbolicLink()) {
      console.error(`Refusing to overwrite non-regular file or symlink: "${outArg}".`);
      process.exit(1);
    }
  }
  const srcFile = getCliFlag('file') ?? activeFileName ?? 'src/math.ts';
  const inferredLang = inferLanguageFromFileName(srcFile);
  const srcLang = (getCliFlag('language') ?? (inferredLang?.languageId || 'typescript')).toLowerCase();
  const srcText =
    activeSource ?? 'export function add(a: number, b: number): number {\n  return a + b;\n}\nexport const answer = 42;\n';
  const parsed = parseLanguageToVlir({ languageId: srcLang, fileName: srcFile, source: srcText });
  const vlir = parsed.ok
    ? optimizeVlir(parsed.vlir).module
    : optimizeVlir(
        lowerVuirToVlir(
          compileSource({
            source: srcText,
            fileName: srcFile,
            languageId: srcLang,
            targetId: archArg === 'arm64' ? 'linux-arm64' : 'linux-x64',
            optimize: true,
          }).vuir,
          srcText
        )
      ).module;
  const emitted = emitNativeObject(vlir, { arch: archArg, format: fmtArg });
  if (!emitted.ok) {
    console.error(emitted.note);
    process.exit(1);
  }
  const buf = Buffer.from(emitted.bytes);
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  fs.writeFileSync(targetPath, buf);
  writtenFiles.push(path.relative(cwd, targetPath).replace(/\\/g, '/'));
  if (result.json && typeof result.json === 'object') {
    (result.json as Record<string, unknown>).sha256 = sha256Hex(buf);
    (result.json as Record<string, unknown>).checksumAlgorithm = 'sha256';
    (result.json as Record<string, unknown>).signingStatus = 'unsigned';
  } else {
    result.lines.push(`  SHA-256:   ${sha256Hex(buf)}`);
  }
}

if (primaryCmd === 'link' && filteredArgs.includes('--write') && result.exitCode === 0) {
  const outArg = getCliFlag('out') ?? 'dist/app';
  const targetPath = path.resolve(cwd, outArg);
  if (!targetPath.startsWith(cwd + path.sep)) {
    console.error(`Refusing to write outside workspace root: "${outArg}".`);
    process.exit(1);
  }
  assertNoSymlinkAncestors(cwd, targetPath, outArg);
  if (fs.existsSync(targetPath)) {
    const existingStat = fs.lstatSync(targetPath);
    if (!existingStat.isFile() || existingStat.isSymbolicLink()) {
      console.error(`Refusing to overwrite non-regular file or symlink: "${outArg}".`);
      process.exit(1);
    }
  }
  const srcFile = getCliFlag('file') ?? activeFileName ?? 'src/main.c';
  const srcLang = getCliFlag('language')?.toLowerCase() ?? (inferLanguageFromFileName(srcFile)?.languageId || 'c');
  const srcText = activeSource ?? 'int main(void) {\n  return 42;\n}\n';
  const rawArch = (getCliFlag('arch') ?? 'x86-64').toLowerCase();
  const arch = rawArch === 'arm64' || rawArch === 'aarch64' ? 'arm64' : 'x86-64';
  const rawFmt = (getCliFlag('format') ?? 'elf64').toLowerCase();
  const format: ExecutableFormat =
    rawFmt === 'pe32+' || rawFmt === 'pe' || rawFmt === 'exe' || rawFmt === 'pe-coff'
      ? 'pe32+'
      : rawFmt === 'macho64' || rawFmt === 'mach-o' || rawFmt === 'macho'
      ? 'macho64'
      : 'elf64';
  const entryName = getCliFlag('entry') ?? 'main';
  const parsed = parseLanguageToVlir({ languageId: srcLang, fileName: srcFile, source: srcText });
  const fallbackTarget =
    format === 'pe32+'
      ? (arch === 'arm64' ? 'windows-arm64' : 'windows-x64')
      : format === 'macho64'
      ? (arch === 'arm64' ? 'macos-arm64' : 'macos-x64')
      : (arch === 'arm64' ? 'linux-arm64' : 'linux-x64');
  const vlir = parsed.ok
    ? optimizeVlir(parsed.vlir).module
    : optimizeVlir(lowerVuirToVlir(compileSource({ source: srcText, fileName: srcFile, languageId: srcLang, targetId: fallbackTarget, optimize: true }).vuir, srcText)).module;
  const linked = linkExecutable(vlir, { format, entryName, arch });
  if (!linked.ok) {
    console.error(linked.note);
    process.exit(1);
  }
  const buf = Buffer.from(linked.bytes);
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  fs.writeFileSync(targetPath, buf, { mode: 0o755 });
  writtenFiles.push(path.relative(cwd, targetPath).replace(/\\/g, '/'));
  if (result.json && typeof result.json === 'object') {
    (result.json as Record<string, unknown>).sha256 = sha256Hex(buf);
    (result.json as Record<string, unknown>).checksumAlgorithm = 'sha256';
    (result.json as Record<string, unknown>).signingStatus = 'unsigned';
  } else {
    result.lines.push(`  SHA-256:   ${sha256Hex(buf)}`);
  }
}

if (primaryCmd === 'abi' && filteredArgs.includes('--write') && result.exitCode === 0 && result.json && typeof result.json === 'object') {
  const abiPayload = result.json as { moduleName?: string; extension?: string; content?: string };
  if (typeof abiPayload.content === 'string') {
    const defaultOut = `dist/${abiPayload.moduleName ?? 'valdevra_module'}${abiPayload.extension ?? '.h'}`;
    const outArg = getCliFlag('out') ?? defaultOut;
    const targetPath = path.resolve(cwd, outArg);
    if (!targetPath.startsWith(cwd + path.sep)) {
      console.error(`Refusing to write outside workspace root: "${outArg}".`);
      process.exit(1);
    }
    assertNoSymlinkAncestors(cwd, targetPath, outArg);
    if (fs.existsSync(targetPath)) {
      const existingStat = fs.lstatSync(targetPath);
      if (!existingStat.isFile() || existingStat.isSymbolicLink()) {
        console.error(`Refusing to overwrite non-regular file or symlink: "${outArg}".`);
        process.exit(1);
      }
    }
    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    fs.writeFileSync(targetPath, abiPayload.content, 'utf8');
    writtenFiles.push(path.relative(cwd, targetPath).replace(/\\/g, '/'));
    (result.json as Record<string, unknown>).sha256 = sha256Hex(abiPayload.content);
    (result.json as Record<string, unknown>).checksumAlgorithm = 'sha256';
  }
}

if (primaryCmd === 'create' && filteredArgs.includes('--write') && result.exitCode === 0 && result.json && typeof result.json === 'object') {
  const bp = result.json as { name: string; language: string; target: string; entry: string; config: string };
  const cwd = path.resolve(process.cwd());
  if (bp.name.startsWith('.') || bp.name.includes('..') || !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(bp.name)) {
    console.error(`Refusing invalid project directory name: "${bp.name}".`);
    process.exit(1);
  }
  const safeName = bp.name;
  const targetDir = path.resolve(cwd, safeName);
  if (!targetDir.startsWith(cwd + path.sep)) {
    console.error(`Refusing to create project outside workspace root: "${safeName}".`);
    process.exit(1);
  }
  if (fs.existsSync(targetDir)) {
    const stat = fs.lstatSync(targetDir);
    if (!stat.isDirectory() || stat.isSymbolicLink()) {
      console.error(`Refusing to scaffold into non-directory or symlink: "${safeName}".`);
      process.exit(1);
    }
    if (fs.readdirSync(targetDir).length > 0) {
      console.error(`Refusing to overwrite non-empty directory: "${safeName}".`);
      process.exit(1);
    }
  }
  const writeCreateFile = (rel: string, data: string) => {
    const dest = path.resolve(targetDir, rel);
    if (!dest.startsWith(targetDir + path.sep)) throw new Error(`Unsafe scaffold path: ${rel}`);
    assertNoSymlinkAncestors(targetDir, dest, rel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, data, 'utf8');
    writtenFiles.push(path.relative(cwd, dest).replace(/\\/g, '/'));
  };
  writeCreateFile(
    bp.config,
    JSON.stringify(
      {
        name: safeName,
        version: '1.0.0',
        profile: bp.target === 'web' ? 'web-app' : bp.target === 'wasm32-wasi' ? 'wasm-module' : 'native-cli',
        entry: bp.entry,
        targets: [bp.target],
        optimize: true,
      },
      null,
      2
    ) + '\n'
  );
  writeCreateFile(bp.entry, createStarterContent(bp.language, bp.entry));
  if (bp.language === 'typescript' || bp.language === 'javascript') {
    writeCreateFile('public/index.html', createStarterContent('html', 'public/index.html'));
    writeCreateFile('public/styles.css', createStarterContent('css', 'public/styles.css'));
  }
}

if (wantJson) {
  const payload =
    (writtenFiles.length > 0 || cleanedDir || cleanMissingDir) && result.json && typeof result.json === 'object'
      ? {
          ...(result.json as Record<string, unknown>),
          ...(primaryCmd === 'create' && writtenFiles.length > 0 ? { dryRun: false } : {}),
          ...(writtenFiles.length > 0 ? { writtenFiles } : {}),
          ...(cleanedDir ? { cleanedDir } : {}),
          ...(cleanMissingDir ? { cleared: false, target: cleanMissingDir, reason: 'directory-not-found' } : {}),
        }
      : result.json ?? result;
  console.log(JSON.stringify(payload, null, 2));
} else {
  if (cleanMissingDir) {
    console.log(`No output directory to remove: ${cleanMissingDir}`);
  } else {
    for (const line of result.lines) {
      if (writtenFiles.length > 0 && primaryCmd === 'create' && line.includes('Dry-run blueprint')) continue;
      console.log(line);
    }
  }
  if (writtenFiles.length > 0) {
    console.log(`  Written:      ${writtenFiles.join(', ')}`);
  }
  if (cleanedDir) {
    console.log(`  Removed:      ${cleanedDir}`);
  }
}
process.exitCode = result.exitCode;
