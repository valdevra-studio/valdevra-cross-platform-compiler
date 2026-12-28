/**
 * Valdevra Package & Ecosystem Dependency Inspector (Part VIII §21)
 * Zero-dependency, read-only awareness of native ecosystem manifests and
 * lockfiles without replacing ecosystem package managers or executing scripts.
 */

import type { Diagnostic } from './types';

export interface EcosystemFileInput {
  fileName: string;
  content: string;
}

export interface DetectedEcosystem {
  id:
    | 'npm'
    | 'composer'
    | 'cargo'
    | 'go-modules'
    | 'python'
    | 'maven'
    | 'gradle'
    | 'nuget'
    | 'rubygems'
    | 'hex'
    | 'pub'
    | 'cran';
  name: string;
  packageManager: string;
  languages: string[];
  manifestFile: string;
  lockfilesFound: string[];
  lockfileStatus: 'present' | 'missing';
  dependencies: string[];
  devDependencies: string[];
  reproducible: boolean;
}

export interface EcosystemReport {
  ecosystems: DetectedEcosystem[];
  allDependencies: string[];
  reproducible: boolean;
  warnings: Diagnostic[];
}

export const ECOSYSTEM_FILE_NAMES = new Set([
  'package.json',
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lock',
  'bun.lockb',
  'composer.json',
  'composer.lock',
  'cargo.toml',
  'cargo.lock',
  'go.mod',
  'go.sum',
  'pyproject.toml',
  'requirements.txt',
  'poetry.lock',
  'uv.lock',
  'pipfile',
  'pipfile.lock',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'gradle.lockfile',
  'packages.lock.json',
  'gemfile',
  'gemfile.lock',
  'mix.exs',
  'mix.lock',
  'pubspec.yaml',
  'pubspec.lock',
  'description',
  'renv.lock',
]);

function baseName(fileName: string): string {
  const norm = fileName.replace(/\\/g, '/');
  return norm.includes('/') ? norm.slice(norm.lastIndexOf('/') + 1) : norm;
}

function parseJsonObject(content: string): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(content) as unknown;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function objectKeys(value: unknown): string[] {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return [];
  return Object.keys(value as Record<string, unknown>).sort();
}

function parseTomlSectionKeys(content: string, sectionNames: string[]): string[] {
  const wanted = new Set(sectionNames.map((s) => s.toLowerCase()));
  const deps: string[] = [];
  let inWanted = false;
  for (const raw of content.split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, '').trim();
    if (!line) continue;
    const sec = line.match(/^\[([^\]]+)\]$/);
    if (sec) {
      inWanted = wanted.has(sec[1].trim().toLowerCase());
      continue;
    }
    if (!inWanted) continue;
    const kv = line.match(/^([A-Za-z0-9_.-]+)\s*=/);
    if (kv && !deps.includes(kv[1])) deps.push(kv[1]);
  }
  return deps.sort();
}

function parseGoModRequires(content: string): string[] {
  const deps = new Set<string>();
  let inBlock = false;
  for (const raw of content.split(/\r?\n/)) {
    const line = raw.replace(/\/\/.*$/, '').trim();
    if (!line) continue;
    if (/^require\s*\($/.test(line)) {
      inBlock = true;
      continue;
    }
    if (inBlock && line === ')') {
      inBlock = false;
      continue;
    }
    const single = line.match(/^require\s+([^\s(]+)\s+/);
    if (single) {
      deps.add(single[1]);
      continue;
    }
    if (inBlock) {
      const mod = line.match(/^([^\s]+)\s+v?/);
      if (mod) deps.add(mod[1]);
    }
  }
  return Array.from(deps).sort();
}

function parseRequirementsTxt(content: string): string[] {
  const deps = new Set<string>();
  for (const raw of content.split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, '').trim();
    if (!line || line.startsWith('-')) continue;
    const m = line.match(/^([A-Za-z0-9_.-]+)/);
    if (m) deps.add(m[1]);
  }
  return Array.from(deps).sort();
}

function parseGemfile(content: string): string[] {
  const deps = new Set<string>();
  const re = /^\s*gem\s+['"]([^'"]+)['"]/gm;
  let m: RegExpExecArray | null;
  while ((m = re.exec(content)) !== null) deps.add(m[1]);
  return Array.from(deps).sort();
}

function parsePomDependencies(content: string): string[] {
  const deps = new Set<string>();
  const re = /<dependency>[\s\S]*?<groupId>\s*([^<\s]+)\s*<\/groupId>[\s\S]*?<artifactId>\s*([^<\s]+)\s*<\/artifactId>[\s\S]*?<\/dependency>/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(content)) !== null) deps.add(`${m[1]}:${m[2]}`);
  return Array.from(deps).sort();
}

function parseCsprojPackages(content: string): string[] {
  const deps = new Set<string>();
  const re = /<PackageReference\s+[^>]*Include=["']([^"']+)["']/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(content)) !== null) deps.add(m[1]);
  return Array.from(deps).sort();
}

function parsePubspecDeps(content: string): { dependencies: string[]; devDependencies: string[] } {
  const deps: string[] = [];
  const devDeps: string[] = [];
  let section: 'deps' | 'dev' | null = null;
  for (const raw of content.split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, '');
    if (!line.trim()) continue;
    if (/^[A-Za-z_][A-Za-z0-9_]*:/.test(line)) {
      const key = line.split(':')[0].trim();
      section = key === 'dependencies' ? 'deps' : key === 'dev_dependencies' ? 'dev' : null;
      continue;
    }
    if (section && /^\s{2}[A-Za-z_][A-Za-z0-9_-]*\s*:/.test(line)) {
      const pkg = line.trim().split(':')[0].trim();
      if (section === 'deps') deps.push(pkg);
      else devDeps.push(pkg);
    }
  }
  return { dependencies: deps.sort(), devDependencies: devDeps.sort() };
}

function parseMixDeps(content: string): string[] {
  const deps = new Set<string>();
  const re = /\{\s*:([a-z_][a-z0-9_]*)\s*,/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(content)) !== null) deps.add(m[1]);
  return Array.from(deps).sort();
}

export function isEcosystemManifestFile(fileName: string): boolean {
  const base = baseName(fileName).toLowerCase();
  return ECOSYSTEM_FILE_NAMES.has(base) || base.endsWith('.csproj');
}

export function inspectProjectEcosystems(files: EcosystemFileInput[]): EcosystemReport {
  const byLowerBase = new Map<string, EcosystemFileInput[]>();
  for (const f of files) {
    const key = baseName(f.fileName).toLowerCase();
    const list = byLowerBase.get(key) ?? [];
    list.push(f);
    byLowerBase.set(key, list);
  }

  const findNames = (candidates: string[]): string[] => {
    const found: string[] = [];
    for (const c of candidates) {
      const entries = byLowerBase.get(c.toLowerCase());
      if (entries) {
        for (const e of entries) found.push(e.fileName);
      }
    }
    return found.sort();
  };

  const ecosystems: DetectedEcosystem[] = [];
  const warnings: Diagnostic[] = [];

  const pushMissingLockWarning = (eco: DetectedEcosystem) => {
    if (eco.lockfileStatus === 'missing') {
      warnings.push({
        code: 'PKG-001',
        severity: 'warning',
        category: 'compatibility',
        message: `${eco.name} manifest "${eco.manifestFile}" has no lockfile detected; dependency resolution may not be reproducible.`,
        suggestion: `Commit the ecosystem lockfile generated by ${eco.packageManager}.`,
      });
    }
  };

  // 1. JavaScript / TypeScript (npm / pnpm / Yarn / Bun)
  const pkgFiles = byLowerBase.get('package.json') ?? [];
  for (const pkg of pkgFiles) {
    const parsed = parseJsonObject(pkg.content);
    if (!parsed) {
      warnings.push({
        code: 'PKG-002',
        severity: 'error',
        category: 'syntax',
        message: `Malformed JSON in "${pkg.fileName}".`,
      });
      continue;
    }
    const lockfilesFound = findNames(['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb']);
    const pm = lockfilesFound.some((l) => l.endsWith('pnpm-lock.yaml'))
      ? 'pnpm'
      : lockfilesFound.some((l) => l.endsWith('yarn.lock'))
      ? 'yarn'
      : lockfilesFound.some((l) => /bun\.lockb?$/i.test(l))
      ? 'bun'
      : 'npm';
    const eco: DetectedEcosystem = {
      id: 'npm',
      name: 'Node.js / Web',
      packageManager: pm,
      languages: ['javascript', 'typescript'],
      manifestFile: pkg.fileName,
      lockfilesFound,
      lockfileStatus: lockfilesFound.length > 0 ? 'present' : 'missing',
      dependencies: objectKeys(parsed.dependencies),
      devDependencies: objectKeys(parsed.devDependencies),
      reproducible: lockfilesFound.length > 0,
    };
    ecosystems.push(eco);
    pushMissingLockWarning(eco);
  }

  // 2. PHP Composer
  for (const comp of byLowerBase.get('composer.json') ?? []) {
    const parsed = parseJsonObject(comp.content);
    if (!parsed) {
      warnings.push({ code: 'PKG-002', severity: 'error', category: 'syntax', message: `Malformed JSON in "${comp.fileName}".` });
      continue;
    }
    const lockfilesFound = findNames(['composer.lock']);
    const eco: DetectedEcosystem = {
      id: 'composer',
      name: 'PHP Composer',
      packageManager: 'composer',
      languages: ['php'],
      manifestFile: comp.fileName,
      lockfilesFound,
      lockfileStatus: lockfilesFound.length > 0 ? 'present' : 'missing',
      dependencies: objectKeys(parsed.require),
      devDependencies: objectKeys(parsed['require-dev']),
      reproducible: lockfilesFound.length > 0,
    };
    ecosystems.push(eco);
    pushMissingLockWarning(eco);
  }

  // 3. Rust Cargo
  for (const cargo of byLowerBase.get('cargo.toml') ?? []) {
    const lockfilesFound = findNames(['cargo.lock']);
    const eco: DetectedEcosystem = {
      id: 'cargo',
      name: 'Rust Cargo',
      packageManager: 'cargo',
      languages: ['rust'],
      manifestFile: cargo.fileName,
      lockfilesFound,
      lockfileStatus: lockfilesFound.length > 0 ? 'present' : 'missing',
      dependencies: parseTomlSectionKeys(cargo.content, ['dependencies']),
      devDependencies: parseTomlSectionKeys(cargo.content, ['dev-dependencies']),
      reproducible: lockfilesFound.length > 0,
    };
    ecosystems.push(eco);
    pushMissingLockWarning(eco);
  }

  // 4. Go modules
  for (const gomod of byLowerBase.get('go.mod') ?? []) {
    const lockfilesFound = findNames(['go.sum']);
    const eco: DetectedEcosystem = {
      id: 'go-modules',
      name: 'Go Modules',
      packageManager: 'go',
      languages: ['go'],
      manifestFile: gomod.fileName,
      lockfilesFound,
      lockfileStatus: lockfilesFound.length > 0 ? 'present' : 'missing',
      dependencies: parseGoModRequires(gomod.content),
      devDependencies: [],
      reproducible: lockfilesFound.length > 0,
    };
    ecosystems.push(eco);
    pushMissingLockWarning(eco);
  }

  // 5. Python
  for (const py of byLowerBase.get('pyproject.toml') ?? []) {
    const lockfilesFound = findNames(['poetry.lock', 'uv.lock', 'pipfile.lock']);
    const eco: DetectedEcosystem = {
      id: 'python',
      name: 'Python',
      packageManager: lockfilesFound.some((l) => l.endsWith('uv.lock'))
        ? 'uv'
        : lockfilesFound.some((l) => l.endsWith('poetry.lock'))
        ? 'poetry'
        : 'pip',
      languages: ['python'],
      manifestFile: py.fileName,
      lockfilesFound,
      lockfileStatus: lockfilesFound.length > 0 ? 'present' : 'missing',
      dependencies: parseTomlSectionKeys(py.content, ['project.dependencies', 'tool.poetry.dependencies']),
      devDependencies: parseTomlSectionKeys(py.content, ['tool.poetry.group.dev.dependencies', 'tool.poetry.dev-dependencies']),
      reproducible: lockfilesFound.length > 0,
    };
    ecosystems.push(eco);
    pushMissingLockWarning(eco);
  }
  for (const req of byLowerBase.get('requirements.txt') ?? []) {
    if ((byLowerBase.get('pyproject.toml')?.length ?? 0) > 0) break;
    const lockfilesFound = findNames(['uv.lock', 'poetry.lock', 'pipfile.lock']);
    const eco: DetectedEcosystem = {
      id: 'python',
      name: 'Python',
      packageManager: 'pip',
      languages: ['python'],
      manifestFile: req.fileName,
      lockfilesFound,
      lockfileStatus: lockfilesFound.length > 0 ? 'present' : 'missing',
      dependencies: parseRequirementsTxt(req.content),
      devDependencies: [],
      reproducible: lockfilesFound.length > 0,
    };
    ecosystems.push(eco);
    pushMissingLockWarning(eco);
  }

  // 6. Maven / Gradle
  for (const pom of byLowerBase.get('pom.xml') ?? []) {
    const eco: DetectedEcosystem = {
      id: 'maven',
      name: 'Apache Maven',
      packageManager: 'mvn',
      languages: ['java', 'kotlin', 'scala'],
      manifestFile: pom.fileName,
      lockfilesFound: [],
      lockfileStatus: 'missing',
      dependencies: parsePomDependencies(pom.content),
      devDependencies: [],
      reproducible: false,
    };
    ecosystems.push(eco);
    pushMissingLockWarning(eco);
  }
  for (const grad of [...(byLowerBase.get('build.gradle') ?? []), ...(byLowerBase.get('build.gradle.kts') ?? [])]) {
    const lockfilesFound = findNames(['gradle.lockfile']);
    const eco: DetectedEcosystem = {
      id: 'gradle',
      name: 'Gradle',
      packageManager: 'gradle',
      languages: ['java', 'kotlin', 'scala'],
      manifestFile: grad.fileName,
      lockfilesFound,
      lockfileStatus: lockfilesFound.length > 0 ? 'present' : 'missing',
      dependencies: [],
      devDependencies: [],
      reproducible: lockfilesFound.length > 0,
    };
    ecosystems.push(eco);
    pushMissingLockWarning(eco);
  }

  // 7. .NET NuGet
  for (const f of files) {
    if (!baseName(f.fileName).toLowerCase().endsWith('.csproj')) continue;
    const lockfilesFound = findNames(['packages.lock.json']);
    const eco: DetectedEcosystem = {
      id: 'nuget',
      name: '.NET NuGet',
      packageManager: 'dotnet',
      languages: ['csharp'],
      manifestFile: f.fileName,
      lockfilesFound,
      lockfileStatus: lockfilesFound.length > 0 ? 'present' : 'missing',
      dependencies: parseCsprojPackages(f.content),
      devDependencies: [],
      reproducible: lockfilesFound.length > 0,
    };
    ecosystems.push(eco);
    pushMissingLockWarning(eco);
  }

  // 8. RubyGems
  for (const gem of byLowerBase.get('gemfile') ?? []) {
    const lockfilesFound = findNames(['gemfile.lock']);
    const eco: DetectedEcosystem = {
      id: 'rubygems',
      name: 'RubyGems',
      packageManager: 'bundle',
      languages: ['ruby'],
      manifestFile: gem.fileName,
      lockfilesFound,
      lockfileStatus: lockfilesFound.length > 0 ? 'present' : 'missing',
      dependencies: parseGemfile(gem.content),
      devDependencies: [],
      reproducible: lockfilesFound.length > 0,
    };
    ecosystems.push(eco);
    pushMissingLockWarning(eco);
  }

  // 9. Elixir Hex
  for (const mix of byLowerBase.get('mix.exs') ?? []) {
    const lockfilesFound = findNames(['mix.lock']);
    const eco: DetectedEcosystem = {
      id: 'hex',
      name: 'Elixir Hex',
      packageManager: 'mix',
      languages: ['elixir'],
      manifestFile: mix.fileName,
      lockfilesFound,
      lockfileStatus: lockfilesFound.length > 0 ? 'present' : 'missing',
      dependencies: parseMixDeps(mix.content),
      devDependencies: [],
      reproducible: lockfilesFound.length > 0,
    };
    ecosystems.push(eco);
    pushMissingLockWarning(eco);
  }

  // 10. Dart Pub
  for (const pub of byLowerBase.get('pubspec.yaml') ?? []) {
    const lockfilesFound = findNames(['pubspec.lock']);
    const parsed = parsePubspecDeps(pub.content);
    const eco: DetectedEcosystem = {
      id: 'pub',
      name: 'Dart Pub',
      packageManager: 'dart pub',
      languages: ['dart'],
      manifestFile: pub.fileName,
      lockfilesFound,
      lockfileStatus: lockfilesFound.length > 0 ? 'present' : 'missing',
      dependencies: parsed.dependencies,
      devDependencies: parsed.devDependencies,
      reproducible: lockfilesFound.length > 0,
    };
    ecosystems.push(eco);
    pushMissingLockWarning(eco);
  }

  // 11. R CRAN
  for (const desc of byLowerBase.get('description') ?? []) {
    const lockfilesFound = findNames(['renv.lock']);
    const eco: DetectedEcosystem = {
      id: 'cran',
      name: 'R CRAN',
      packageManager: 'renv / R',
      languages: ['r'],
      manifestFile: desc.fileName,
      lockfilesFound,
      lockfileStatus: lockfilesFound.length > 0 ? 'present' : 'missing',
      dependencies: [],
      devDependencies: [],
      reproducible: lockfilesFound.length > 0,
    };
    ecosystems.push(eco);
    pushMissingLockWarning(eco);
  }

  const allDependencies = Array.from(
    new Set(ecosystems.flatMap((e) => [...e.dependencies, ...e.devDependencies]))
  ).sort();
  const reproducible = ecosystems.length === 0 ? true : ecosystems.every((e) => e.reproducible);

  return {
    ecosystems,
    allDependencies,
    reproducible,
    warnings,
  };
}
