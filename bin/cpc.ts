#!/usr/bin/env node
/**
 * Valdevra Cross-Platform Compiler CLI (cpc)
 * Run with: npm run cpc -- <command> [options]
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { runCliCommand } from '../src/core/pipeline';
import type { ToolchainStatus } from '../src/core/types';

process.stdout.on('error', (err: NodeJS.ErrnoException) => {
  if (err.code === 'EPIPE') process.exit(0);
});

const CLI_TOOLCHAIN_SPECS: Array<{ id: string; name: string; binary: string; args: string[]; languages: string[]; note: string }> = [
  { id: 'node', name: 'Node.js Runtime', binary: 'node', args: ['--version'], languages: ['javascript', 'typescript'], note: 'JavaScript runtime and cpc CLI.' },
  { id: 'tsc', name: 'TypeScript Compiler', binary: 'tsc', args: ['--version'], languages: ['typescript'], note: 'Optional full type checker.' },
  { id: 'esbuild', name: 'esbuild Bundler', binary: 'esbuild', args: ['--version'], languages: ['typescript', 'javascript', 'css'], note: 'Optional fast bundler.' },
  { id: 'gcc', name: 'GCC', binary: 'gcc', args: ['--version'], languages: ['c'], note: 'Native C compiler.' },
  { id: 'gpp', name: 'G++', binary: 'g++', args: ['--version'], languages: ['cpp'], note: 'Native C++ compiler.' },
  { id: 'python3', name: 'CPython 3', binary: 'python3', args: ['--version'], languages: ['python'], note: 'CPython bytecode & syntax check.' },
  { id: 'perl', name: 'Perl 5', binary: 'perl', args: ['-v'], languages: ['perl'], note: 'Perl syntax check.' },
  { id: 'php', name: 'PHP CLI', binary: 'php', args: ['--version'], languages: ['php'], note: 'PHP runtime adapter.' },
  { id: 'rustc', name: 'Rust', binary: 'rustc', args: ['--version'], languages: ['rust'], note: 'Rust compiler adapter.' },
  { id: 'go', name: 'Go', binary: 'go', args: ['version'], languages: ['go'], note: 'Go toolchain adapter.' },
  { id: 'javac', name: 'Java JDK', binary: 'javac', args: ['-version'], languages: ['java', 'kotlin', 'scala'], note: 'JVM bytecode compiler.' },
  { id: 'dotnet', name: '.NET SDK', binary: 'dotnet', args: ['--version'], languages: ['csharp'], note: '.NET SDK adapter.' },
];

function probeLocalToolchains(): ToolchainStatus[] {
  const localBinDir = path.join(process.cwd(), 'node_modules', '.bin');
  return CLI_TOOLCHAIN_SPECS.map((spec) => {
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
        classification: 'external-toolchain',
        note: spec.note,
      };
    }
    let version = 'Installed';
    try {
      const out = execFileSync(binPath, spec.args, { encoding: 'utf8', timeout: 1500, stdio: ['ignore', 'pipe', 'pipe'] });
      const first = out.split('\n').map((l) => l.trim()).find(Boolean);
      if (first) version = first.slice(0, 80);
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
      classification: 'external-toolchain',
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
    const resolved = path.resolve(process.cwd(), filePath);
    activeSource = fs.readFileSync(resolved, 'utf8');
    activeFileName = filePath.replace(/\\/g, '/');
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

const primaryCmd = (filteredArgs[0] ?? 'help').toLowerCase();
const needsProbe = ['doctor', 'toolchains', 'audit', 'sbom', 'export'].includes(primaryCmd);

const result = runCliCommand(filteredArgs.join(' ') || 'help', {
  activeFileName,
  activeSource,
  toolchains: needsProbe ? probeLocalToolchains() : undefined,
});

if (wantJson) {
  console.log(JSON.stringify(result.json ?? result, null, 2));
} else {
  for (const line of result.lines) {
    console.log(line);
  }
}
process.exitCode = result.exitCode;
