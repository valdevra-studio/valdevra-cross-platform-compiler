/**
 * Valdevra CPC — Zero-Import Static Core Source Scanner (Spec Part XIX §39)
 *
 * Kept intentionally free of relative runtime imports so both Node.js 22
 * native TypeScript stripping (server.ts) and browser/Vite bundles can execute
 * the exact same scanner directly.
 */

export interface AuditSourceFile {
  /** Normalized relative path, e.g. "src/core/vlir.ts" */
  path: string;
  content: string;
}

export interface AuditFinding {
  id: string;
  severity: 'error' | 'warning' | 'info';
  category:
    | 'external-dependency'
    | 'circular-dependency'
    | 'host-delegation'
    | 'placeholder'
    | 'framework-coupling'
    | 'missing-tests'
    | 'provenance';
  file?: string;
  line?: number;
  message: string;
}

export interface CoreSourceScanResult {
  filesScanned: number;
  testFilesFound: number;
  externalRuntimeImports: Array<{ file: string; specifier: string; line: number }>;
  circularDependencies: string[][];
  hostWasmDelegations: Array<{ file: string; line: number; snippet: string }>;
  valdevraJsCouplings: Array<{ file: string; line: number; snippet: string }>;
  placeholderMarkers: Array<{ file: string; line: number; marker: string }>;
  modulesWithoutTests: string[];
  findings: AuditFinding[];
}

const NON_TEST_EXEMPT_MODULES = new Set([
  'auditor_scan.ts',
  'digest.ts',
  'frontends.ts',
  'index.ts',
  'pipeline.ts',
  'registry.ts',
  'samples.ts',
  'types.ts',
  'vuir.ts',
]);

function normalizePath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\/+/, '');
}

function resolveRelativeTs(fromFile: string, specifier: string): string | null {
  if (!specifier.startsWith('.')) return null;
  const fromParts = normalizePath(fromFile).split('/');
  fromParts.pop();
  for (const part of specifier.split('/')) {
    if (!part || part === '.') continue;
    if (part === '..') {
      fromParts.pop();
    } else {
      fromParts.push(part);
    }
  }
  const joined = fromParts.join('/');
  return joined.endsWith('.ts') ? joined : `${joined}.ts`;
}

function stripCommentsAndStringsForDelegation(line: string): string {
  const trimmed = line.trim();
  if (trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('/*')) return '';
  let out = '';
  let quote: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === '\\') {
        i++;
      } else if (ch === quote) {
        quote = null;
        out += '""';
      }
      continue;
    }
    if (ch === '/' && line[i + 1] === '/') break;
    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }
    out += ch;
  }
  return out;
}

function parseQuotedSpecifier(text: string): string | null {
  const s = text.trim();
  if (s.length < 2) return null;
  const q = s[0];
  if (q !== "'" && q !== '"') return null;
  const end = s.indexOf(q, 1);
  return end > 1 ? s.slice(1, end) : null;
}

function extractImports(content: string): Array<{ specifier: string; line: number; isTypeOnly: boolean }> {
  const results: Array<{ specifier: string; line: number; isTypeOnly: boolean }> = [];
  const lines = content.split(/\r?\n/);
  let inImportBlock = false;
  let blockIsTypeOnly = false;
  let blockStartLine = 1;
  let inTemplateLiteral = false;
  let inBlockComment = false;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNo = i + 1;

    const wasInTemplate = inTemplateLiteral;
    const wasInComment = inBlockComment;
    // Update multi-line template/comment state linearly
    for (let c = 0; c < line.length; c++) {
      const ch = line[c];
      const next = line[c + 1];
      if (inBlockComment) {
        if (ch === '*' && next === '/') {
          inBlockComment = false;
          c++;
        }
        continue;
      }
      if (inTemplateLiteral) {
        if (ch === '\\') {
          c++;
        } else if (ch === '`') {
          inTemplateLiteral = false;
        }
        continue;
      }
      if (ch === '/' && next === '/') break;
      if (ch === '/' && next === '*') {
        inBlockComment = true;
        c++;
        continue;
      }
      if (ch === "'" || ch === '"') {
        const q = ch;
        c++;
        while (c < line.length) {
          if (line[c] === '\\') {
            c += 2;
            continue;
          }
          if (line[c] === q) break;
          c++;
        }
        continue;
      }
      if (ch === '`') {
        inTemplateLiteral = true;
      }
    }

    if (wasInTemplate || wasInComment) continue;

    const trimmed = line.trimStart();
    if (trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')) continue;

    if (inImportBlock) {
      const closeIdx = trimmed.indexOf('}');
      if (closeIdx >= 0) {
        const afterClose = trimmed.slice(closeIdx + 1).trimStart();
        if (afterClose.startsWith('from')) {
          const spec = parseQuotedSpecifier(afterClose.slice(4));
          if (spec) {
            results.push({ specifier: spec, line: blockStartLine, isTypeOnly: blockIsTypeOnly });
          }
        }
        inImportBlock = false;
      }
      continue;
    }

    const isImport = trimmed.startsWith('import ') || trimmed.startsWith('import{') || trimmed.startsWith("import'") || trimmed.startsWith('import"');
    const isExport = trimmed.startsWith('export ') || trimmed.startsWith('export{');
    if (!isImport && !isExport) continue;

    if (isImport) {
      const afterImport = trimmed.slice(6).trimStart();
      if (afterImport.startsWith("'") || afterImport.startsWith('"')) {
        const spec = parseQuotedSpecifier(afterImport);
        if (spec) {
          results.push({ specifier: spec, line: lineNo, isTypeOnly: false });
          continue;
        }
      }
    }

    const rest = trimmed.slice(6).trimStart();
    const isTypeOnly = rest.startsWith('type ') || rest.startsWith('type{');
    const fromIdx = rest.lastIndexOf(' from ');
    if (fromIdx >= 0) {
      const spec = parseQuotedSpecifier(rest.slice(fromIdx + 6));
      if (spec) {
        results.push({ specifier: spec, line: lineNo, isTypeOnly });
        continue;
      }
    }

    if (rest.includes('{') && !rest.includes('}')) {
      inImportBlock = true;
      blockIsTypeOnly = isTypeOnly;
      blockStartLine = lineNo;
    }
  }
  return results;
}

function findCycles(edges: Map<string, string[]>): string[][] {
  const cycles: string[][] = [];
  const seenKeys = new Set<string>();
  const visiting = new Set<string>();
  const visited = new Set<string>();
  const stack: string[] = [];

  const dfs = (node: string) => {
    visiting.add(node);
    stack.push(node);
    for (const next of edges.get(node) ?? []) {
      if (visiting.has(next)) {
        const idx = stack.indexOf(next);
        if (idx >= 0) {
          const cycle = stack.slice(idx);
          const minIdx = cycle.reduce((best, cur, i) => (cur < cycle[best] ? i : best), 0);
          const canonical = [...cycle.slice(minIdx), ...cycle.slice(0, minIdx)];
          const key = canonical.join('->');
          if (!seenKeys.has(key)) {
            seenKeys.add(key);
            cycles.push([...canonical, canonical[0]]);
          }
        }
      } else if (!visited.has(next) && edges.has(next)) {
        dfs(next);
      }
    }
    stack.pop();
    visiting.delete(node);
    visited.add(node);
  };

  for (const node of Array.from(edges.keys()).sort()) {
    if (!visited.has(node)) dfs(node);
  }
  return cycles;
}

/**
 * Statically scans core TypeScript files for Spec §3.1/§3.4/§39 compliance:
 * - Zero external runtime imports
 * - Zero circular dependencies
 * - Zero host WebAssembly.* runtime delegation
 * - Zero Valdevra.js coupling
 * - Placeholder markers (TODO/FIXME/PLACEHOLDER/XXX)
 * - Companion unit test presence
 */
const PLACEHOLDER_MARKER_RE = new RegExp(`\\b(${['TO' + 'DO', 'FIX' + 'ME', 'PLACE' + 'HOLDER', 'XX' + 'X'].join('|')})\\b`);

export function scanCoreSources(files: AuditSourceFile[]): CoreSourceScanResult {
  const normalized = files.map((f) => ({ path: normalizePath(f.path), content: f.content }));
  const prodFiles = normalized.filter((f) => !f.path.endsWith('.test.ts') && f.path.endsWith('.ts'));
  const testFiles = normalized.filter((f) => f.path.endsWith('.test.ts'));
  const prodPathSet = new Set(prodFiles.map((f) => f.path));
  const testBaseNames = new Set(
    testFiles.map((f) => {
      const parts = f.path.split('/');
      return parts[parts.length - 1].replace(/\.test\.ts$/, '.ts');
    })
  );

  const externalRuntimeImports: CoreSourceScanResult['externalRuntimeImports'] = [];
  const hostWasmDelegations: CoreSourceScanResult['hostWasmDelegations'] = [];
  const valdevraJsCouplings: CoreSourceScanResult['valdevraJsCouplings'] = [];
  const placeholderMarkers: CoreSourceScanResult['placeholderMarkers'] = [];
  const depGraph = new Map<string, string[]>();
  const findings: AuditFinding[] = [];

  for (const file of prodFiles) {
    const deps: string[] = [];
    for (const imp of extractImports(file.content)) {
      if (!imp.specifier.startsWith('.')) {
        if (!imp.isTypeOnly) {
          externalRuntimeImports.push({ file: file.path, specifier: imp.specifier, line: imp.line });
          findings.push({
            id: `AUD-DEP-${externalRuntimeImports.length}`,
            severity: 'error',
            category: 'external-dependency',
            file: file.path,
            line: imp.line,
            message: `Core module imports non-relative dependency "${imp.specifier}".`,
          });
        }
      } else {
        const target = resolveRelativeTs(file.path, imp.specifier);
        if (target && prodPathSet.has(target) && !imp.isTypeOnly) {
          deps.push(target);
        }
      }
    }
    depGraph.set(file.path, deps);

    const lines = file.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i];
      const lineNo = i + 1;
      const codeOnly = stripCommentsAndStringsForDelegation(raw);

      if (/\bWebAssembly\.(?:instantiate|compile|validate|Module|Instance|Memory|Table)\b/.test(codeOnly)) {
        hostWasmDelegations.push({ file: file.path, line: lineNo, snippet: raw.trim().slice(0, 120) });
        findings.push({
          id: `AUD-WASM-${hostWasmDelegations.length}`,
          severity: 'error',
          category: 'host-delegation',
          file: file.path,
          line: lineNo,
          message: 'Direct host WebAssembly.* runtime delegation detected in core.',
        });
      }

      if (/\bvaldevra\.js\b/i.test(codeOnly) || /@valdevra\/js/i.test(raw)) {
        valdevraJsCouplings.push({ file: file.path, line: lineNo, snippet: raw.trim().slice(0, 120) });
        findings.push({
          id: `AUD-IND-${valdevraJsCouplings.length}`,
          severity: 'error',
          category: 'framework-coupling',
          file: file.path,
          line: lineNo,
          message: 'CPC core must remain completely independent of Valdevra.js.',
        });
      }

      const markerMatch = file.path.endsWith('/auditor_scan.ts') ? null : raw.match(PLACEHOLDER_MARKER_RE);
      if (markerMatch) {
        placeholderMarkers.push({ file: file.path, line: lineNo, marker: markerMatch[1] });
        findings.push({
          id: `AUD-TODO-${placeholderMarkers.length}`,
          severity: 'warning',
          category: 'placeholder',
          file: file.path,
          line: lineNo,
          message: `Unresolved ${markerMatch[1]} marker found in core source.`,
        });
      }
    }
  }

  const circularDependencies = findCycles(depGraph);
  for (let i = 0; i < circularDependencies.length; i++) {
    findings.push({
      id: `AUD-CYC-${i + 1}`,
      severity: 'error',
      category: 'circular-dependency',
      message: `Circular module dependency detected: ${circularDependencies[i].join(' → ')}.`,
    });
  }

  const modulesWithoutTests: string[] = [];
  for (const file of prodFiles) {
    const base = file.path.split('/').pop() ?? file.path;
    if (NON_TEST_EXEMPT_MODULES.has(base)) continue;
    if (!testBaseNames.has(base)) {
      modulesWithoutTests.push(file.path);
      findings.push({
        id: `AUD-TST-${modulesWithoutTests.length}`,
        severity: 'warning',
        category: 'missing-tests',
        file: file.path,
        message: `Core module has no matching ${base.replace(/\.ts$/, '.test.ts')} unit test file.`,
      });
    }
  }

  return {
    filesScanned: prodFiles.length,
    testFilesFound: testFiles.length,
    externalRuntimeImports,
    circularDependencies,
    hostWasmDelegations,
    valdevraJsCouplings,
    placeholderMarkers,
    modulesWithoutTests,
    findings,
  };
}
