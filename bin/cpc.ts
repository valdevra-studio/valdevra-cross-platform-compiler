#!/usr/bin/env node
/**
 * Valdevra Cross-Platform Compiler CLI (cpc)
 * Run with: npm run cpc -- <command> [options]
 */

import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { bundleWebProject } from '../src/core/bundler';
import { runCliCommand } from '../src/core/pipeline';
import { TOOLCHAIN_SPECS } from '../src/core/registry';
import { SAMPLE_FILES } from '../src/core/samples';
import { createStarterContent, inferLanguageFromFileName } from '../src/core/workspace';
import type { ToolchainStatus } from '../src/core/types';

process.stdout.on('error', (err: NodeJS.ErrnoException) => {
  if (err.code === 'EPIPE') process.exit(0);
});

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
const needsProbe = ['doctor', 'toolchains', 'audit', 'sbom', 'export', 'deploy'].includes(primaryCmd);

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
  if (!fs.existsSync(projectDir) || !fs.statSync(projectDir).isDirectory()) {
    console.error(`Project directory not found: "${dirArg}".`);
    process.exit(1);
  }
  const config: { name?: string; entry?: string; optimize?: boolean } = {};
  const dirCfgPath = path.join(projectDir, 'cpc.config.json');
  if (fs.existsSync(dirCfgPath)) {
    try {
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
        if (!/\.(ts|tsx|mts|js|mjs|html|htm|css|json)$/i.test(rel)) continue;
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

let bundleSummary: Parameters<typeof runCliCommand>[1] extends infer C ? (C extends { bundleSummary?: infer B } ? B : undefined) : undefined;
let sbomDependencies: string[] | undefined;
let writtenFiles: string[] = [];
if (primaryCmd === 'sbom') {
  const dirArg = getCliFlag('dir');
  if (dirArg) {
    const loaded = collectWebFilesFromDir(dirArg);
    const entryFile = getCliFlag('entry') ?? loaded.config.entry ?? 'src/app.ts';
    const res = bundleWebProject(loaded.files, { entryFile, optimize: false });
    sbomDependencies = Array.from(new Set(res.graph.edges.map((e) => e.specifier))).sort();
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
    const writeSafe = (relToDist: string, data: string) => {
      const targetPath = path.resolve(outDir, relToDist);
      if (!targetPath.startsWith(outDir + path.sep)) {
        throw new Error(`Unsafe output path: ${relToDist}`);
      }
      fs.mkdirSync(path.dirname(targetPath), { recursive: true });
      fs.writeFileSync(targetPath, data, 'utf8');
      writtenFiles.push(path.relative(cwd, targetPath).replace(/\\/g, '/'));
    };
    const jsRel = res.hashedJsFile.replace(/^dist\//, '');
    const cssRel = res.hashedCssFile.replace(/^dist\//, '');
    writeSafe(jsRel, res.bundledJs);
    writeSafe(cssRel, res.bundledCss);
    writeSafe('bundle.html', res.bundleHtml);
    writeSafe(
      'manifest.json',
      JSON.stringify(
        {
          project: localConfig.name ?? 'valdevra-web-starter',
          entryFile: res.entryFile,
          optimize,
          hashedJsFile: jsRel,
          hashedCssFile: cssRel,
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
        isCpcOut = m.digestAlgorithm === 'fnv1a-256' && Array.isArray(m.assets);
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
});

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
