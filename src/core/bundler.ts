/**
 * Valdevra Zero-Dependency Web Bundler (Phase 3 Milestone)
 * Resolves multi-file ESM imports (TS/JS), strips TypeScript annotations,
 * compiles HTML/CSS assets, detects unused exports & circular dependencies,
 * and emits a deterministic standalone bundle + content-hashed asset manifest.
 */

import { buildModuleGraph, compileSource, deterministicDigest, type CompilationCache } from './pipeline';
import type { Diagnostic, ModuleGraph } from './types';

export interface WorkspaceFile {
  id: string;
  fileName: string;
  languageId: string;
  content: string;
}

export interface BundleAsset {
  originalPath: string;
  emittedPath: string;
  kind: 'script' | 'stylesheet' | 'document' | 'data';
  bytes: number;
  sha256: string;
}

export interface WebBundleResult {
  ok: boolean;
  entryFile: string;
  bundleHtml: string;
  bundledJs: string;
  bundledCss: string;
  hashedJsFile: string;
  hashedCssFile: string;
  hashedSourceMapFile: string;
  sourceMapJson: string;
  assets: BundleAsset[];
  dynamicChunks: string[];
  graph: ModuleGraph;
  diagnostics: Diagnostic[];
  treeShaking: {
    totalExports: number;
    usedExports: string[];
    unusedExports: string[];
  };
  stats: {
    inputBytes: number;
    jsBytes: number;
    cssBytes: number;
    htmlBytes: number;
    bundleBytes: number;
    durationMs: number;
  };
}

function byteLen(str: string): number {
  if (typeof TextEncoder !== 'undefined') {
    return new TextEncoder().encode(str).length;
  }
  return str.length;
}

const VLQ_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function encodeVlq(value: number): string {
  let vlq = value < 0 ? ((-value) << 1) + 1 : value << 1;
  let out = '';
  do {
    let digit = vlq & 31;
    vlq >>>= 5;
    if (vlq > 0) digit |= 32;
    out += VLQ_CHARS[digit];
  } while (vlq > 0);
  return out;
}

function buildBundleSourceMap(
  generatedFile: string,
  chunks: Array<{
    fileName: string;
    originalContent: string;
    emittedCode: string;
    compiledCode: string;
    lineMappings?: Array<{ generatedLine: number; sourceLine: number }>;
  }>
): string {
  const sources = chunks.map((c) => c.fileName);
  const sourcesContent = chunks.map((c) => c.originalContent);
  const mappingLines: string[] = [];
  let prevSourceIdx = 0;
  let prevOrigLine = 0;

  for (let chunkIdx = 0; chunkIdx < chunks.length; chunkIdx++) {
    const chunk = chunks[chunkIdx];
    const emittedLines = chunk.emittedCode.split('\n');
    const compiledLines = chunk.compiledCode.split('\n');
    const origLineByCompiled = new Map<number, number>();
    for (const lm of chunk.lineMappings ?? []) {
      origLineByCompiled.set(lm.generatedLine - 1, lm.sourceLine - 1);
    }
    const maxOrigLine = Math.max(0, chunk.originalContent.split('\n').length - 1);
    let searchCursor = 0;

    if (chunkIdx > 0) {
      // Blank separator line between modules (joined by '\n\n')
      mappingLines.push('');
    }
    // Line 0 is the `/* Module: <file> */` banner
    mappingLines.push('');
    for (let lineIdx = 1; lineIdx < emittedLines.length; lineIdx++) {
      const emittedTrim = emittedLines[lineIdx].trim();
      let targetOrigLine = -1;

      if (emittedTrim) {
        // Match forward in compiledLines to locate the corresponding original sourceLine via lineMappings
        const probe = emittedTrim.replace(/^const\s+\w+\s*=\s*\w+;$/, '');
        if (probe) {
          for (let ci = searchCursor; ci < compiledLines.length; ci++) {
            const compTrim = compiledLines[ci].trim();
            if (!compTrim) continue;
            const compStripped = compTrim
              .replace(/^export\s+default\s+/, '')
              .replace(/^export\s+(?=(?:async\s+)?(?:function|const|let|var|class)\b)/, '');
            if (compStripped === emittedTrim || compTrim === emittedTrim) {
              const mapped = origLineByCompiled.get(ci);
              targetOrigLine = mapped !== undefined ? mapped : ci;
              searchCursor = ci + 1;
              break;
            }
          }
        }
      }

      if (targetOrigLine < 0) {
        if (!emittedTrim) {
          mappingLines.push('');
          continue;
        }
        targetOrigLine = Math.min(maxOrigLine, origLineByCompiled.get(searchCursor) ?? Math.max(0, lineIdx - 1));
      } else {
        targetOrigLine = Math.min(maxOrigLine, Math.max(0, targetOrigLine));
      }

      const segment =
        encodeVlq(0) +
        encodeVlq(chunkIdx - prevSourceIdx) +
        encodeVlq(targetOrigLine - prevOrigLine) +
        encodeVlq(0);
      prevSourceIdx = chunkIdx;
      prevOrigLine = targetOrigLine;
      mappingLines.push(segment);
    }
  }

  return JSON.stringify(
    {
      version: 3,
      file: generatedFile.replace(/^.*\//, ''),
      sourceRoot: '',
      sources,
      sourcesContent,
      names: [],
      mappings: mappingLines.join(';'),
    },
    null,
    2
  );
}

function extractNamedExports(code: string): string[] {
  const names: string[] = [];
  const seen = new Set<string>();
  const add = (n: string) => {
    if (n && !seen.has(n)) {
      seen.add(n);
      names.push(n);
    }
  };
  const re = /^\s*export\s+(?:async\s+)?(?:function|const|let|var|class)\s+([A-Za-z_]\w*)/gm;
  let m: RegExpExecArray | null;
  while ((m = re.exec(code)) !== null) {
    add(m[1]);
  }
  const listRe = /^\s*export\s+\{([^}]+)\}\s*;?\s*$/gm;
  while ((m = listRe.exec(code)) !== null) {
    for (const part of m[1].split(',')) {
      const trimmed = part.trim();
      if (!trimmed || /^type\s+/.test(trimmed)) continue;
      const exported = trimmed.split(/\s+as\s+/)[1]?.trim() ?? trimmed.split(/\s+as\s+/)[0]?.trim();
      if (exported) add(exported);
    }
  }
  return names;
}

function extractNamedImports(code: string): { names: string[]; hasWildcard: boolean } {
  const names: string[] = [];
  let hasWildcard = false;
  const tokenRe =
    /\/\*[\s\S]*?\*\/|\/\/[^\n]*|`(?:\\.|[^`\\])*`|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b(?:import|export)\s+type\s+(?:\{[^}]*\}|\*\s+as\s+[A-Za-z_]\w*)\s+from\s+['"][^'"]+['"]|\b(?:import|export)\s+\{([^}]+)\}\s+from\s+['"][^'"]+['"]|\b(?:import|export)\s+\*\s+(?:as\s+[A-Za-z_]\w*\s+)?from\s+['"][^'"]+['"]/g;
  let m: RegExpExecArray | null;
  while ((m = tokenRe.exec(code)) !== null) {
    if (m[1] !== undefined) {
      for (const part of m[1].split(',')) {
        const trimmed = part.trim();
        if (!trimmed || /^type\s+/.test(trimmed)) continue;
        const cleaned = trimmed.split(/\s+as\s+/)[0]?.trim();
        if (cleaned) names.push(cleaned);
      }
    } else if (/^(?:import|export)\s+\*/.test(m[0])) {
      hasWildcard = true;
    }
  }
  return { names, hasWildcard };
}

function stripModuleSyntax(code: string): string {
  const aliases: string[] = [];
  const collectAliases = (specList: string) => {
    for (const part of specList.split(',')) {
      const trimmed = part.trim();
      if (!trimmed || /^type\s+/.test(trimmed)) continue;
      const match = trimmed.match(/^([A-Za-z_]\w*)\s+as\s+([A-Za-z_]\w*)$/);
      if (match && match[1] !== match[2]) {
        aliases.push(`const ${match[2]} = ${match[1]};`);
      }
    }
    return '';
  };
  const withoutNamedImports = code
    .replace(/^\s*import\s+\{([^}]+)\}\s+from\s+['"][^'"]+['"];?\s*$/gm, (_all, specList: string) =>
      collectAliases(specList),
    )
    .replace(/^\s*export\s+\{([^}]+)\}\s+from\s+['"][^'"]+['"];?\s*$/gm, (_all, specList: string) =>
      collectAliases(specList),
    );
  const body = withoutNamedImports
    .replace(/^\s*import\s+[\s\S]*?from\s+['"][^'"]+['"];?\s*$/gm, '')
    .replace(/^\s*import\s+['"][^'"]+['"];?\s*$/gm, '')
    .replace(/^\s*export\s+\*(?:\s+as\s+[A-Za-z_]\w*)?\s+from\s+['"][^'"]+['"];?\s*$/gm, '')
    .replace(/^\s*export\s+\{([^}]*)\};?\s*$/gm, (_all, specList: string) => collectAliases(specList))
    .replace(/^(\s*)export\s+default\s+/gm, '$1')
    .replace(/^(\s*)export\s+(?=(?:async\s+)?(?:function|const|let|var|class)\b)/gm, '$1')
    .trim();
  return aliases.length > 0 ? `${aliases.join('\n')}\n${body}`.trim() : body;
}

export function bundleWebProject(
  files: WorkspaceFile[],
  options?: { entryFile?: string; optimize?: boolean; cache?: CompilationCache }
): WebBundleResult {
  const start = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const optimize = options?.optimize ?? true;
  const entryFile = options?.entryFile ?? 'src/app.ts';
  const compile = (req: Parameters<typeof compileSource>[0]) =>
    options?.cache ? options.cache.compile(req).result : compileSource(req);

  const webFiles = files.filter((f) =>
    ['typescript', 'javascript', 'html', 'css', 'json'].includes(f.languageId)
  );
  const graph = buildModuleGraph(webFiles.map((f) => ({ fileName: f.fileName, content: f.content })));
  const diagnostics: Diagnostic[] = [];

  for (const cycle of graph.cycles) {
    diagnostics.push({
      code: 'BND-CYCLE',
      severity: 'error',
      category: 'import',
      message: `Circular module dependency detected: ${cycle.join(' → ')}`,
      suggestion: 'Extract shared types or helpers into a third module to break the cycle.',
    });
  }

  for (const edge of graph.unresolved) {
    diagnostics.push({
      code: 'BND-UNRES',
      severity: 'warning',
      category: 'import',
      message: `Unresolved relative import "${edge.specifier}" in ${edge.from}.`,
      suggestion: `Verify that "${edge.to}" exists in the workspace.`,
    });
  }

  const scriptFiles = webFiles.filter((f) => f.languageId === 'typescript' || f.languageId === 'javascript');
  const cssFiles = webFiles.filter((f) => f.languageId === 'css');
  const htmlFile = webFiles.find((f) => f.languageId === 'html');
  const jsonFiles = webFiles.filter((f) => f.languageId === 'json');

  // Order scripts topologically so imported dependencies execute before dependents
  const scriptByName = new Map(scriptFiles.map((f) => [f.fileName, f]));
  const orderedScripts: WorkspaceFile[] = [];
  const visitedScripts = new Set<string>();
  const visitScript = (name: string) => {
    if (visitedScripts.has(name)) return;
    visitedScripts.add(name);
    for (const edge of graph.edges) {
      if (edge.from === name && edge.resolved && scriptByName.has(edge.to)) {
        visitScript(edge.to);
      }
    }
    const mod = scriptByName.get(name);
    if (mod) orderedScripts.push(mod);
  };
  const nonEntryNames = scriptFiles
    .map((f) => f.fileName)
    .filter((n) => n !== entryFile)
    .sort((a, b) => a.localeCompare(b));
  for (const name of nonEntryNames) visitScript(name);
  if (scriptByName.has(entryFile)) visitScript(entryFile);

  const allImportedNames = new Set<string>();
  let anyWildcardImport = false;
  const allExports: string[] = [];
  const emittedJsChunks: string[] = [];
  const sourceMapChunks: Array<{
    fileName: string;
    originalContent: string;
    emittedCode: string;
    compiledCode: string;
    lineMappings?: Array<{ generatedLine: number; sourceLine: number }>;
  }> = [];
  const assets: BundleAsset[] = [];
  let inputBytes = 0;

  for (const file of orderedScripts) {
    inputBytes += byteLen(file.content);
    const extracted = extractNamedImports(file.content);
    for (const imp of extracted.names) allImportedNames.add(imp);
    if (extracted.hasWildcard) anyWildcardImport = true;
    const compiled = compile({
      source: file.content,
      fileName: file.fileName,
      languageId: file.languageId,
      targetId: 'web',
      optimize,
    });
    diagnostics.push(...compiled.diagnostics);
    const fileExports = extractNamedExports(compiled.outputCode);
    for (const exp of fileExports) {
      if (file.fileName !== entryFile) allExports.push(exp);
    }
    const stripped = stripModuleSyntax(compiled.outputCode);
    if (stripped) {
      const chunkText = `/* Module: ${file.fileName} */\n${stripped}`;
      emittedJsChunks.push(chunkText);
      sourceMapChunks.push({
        fileName: file.fileName,
        originalContent: file.content,
        emittedCode: chunkText,
        compiledCode: compiled.outputCode,
        lineMappings: compiled.sourceMap?.lineMappings,
      });
    }
  }

  const usedExports = anyWildcardImport ? [...allExports] : allExports.filter((n) => allImportedNames.has(n));
  const unusedExports = anyWildcardImport ? [] : allExports.filter((n) => !allImportedNames.has(n));
  if (unusedExports.length > 0) {
    diagnostics.push({
      code: 'OPT-TREE',
      severity: 'info',
      category: 'optimization',
      message: `Tree-shaking candidate(s): unused export(s) ${unusedExports.join(', ')}.`,
      suggestion: 'Remove unused exports or verify they are consumed by an external entrypoint.',
    });
  }

  const bundledJs = emittedJsChunks.join('\n\n');
  const jsHash = deterministicDigest(bundledJs).slice(0, 8);
  const hashedJsFile = `dist/assets/app.${jsHash}.js`;
  const hashedSourceMapFile = `${hashedJsFile}.map`;
  const sourceMapJson = buildBundleSourceMap(hashedJsFile, sourceMapChunks);
  assets.push({
    originalPath: entryFile,
    emittedPath: hashedJsFile,
    kind: 'script',
    bytes: byteLen(bundledJs),
    sha256: deterministicDigest(bundledJs),
  });
  assets.push({
    originalPath: entryFile,
    emittedPath: hashedSourceMapFile,
    kind: 'data',
    bytes: byteLen(sourceMapJson),
    sha256: deterministicDigest(sourceMapJson),
  });

  // Order CSS files topologically so imported stylesheets precede dependents
  const cssByName = new Map(cssFiles.map((f) => [f.fileName, f]));
  const orderedCss: WorkspaceFile[] = [];
  const visitedCss = new Set<string>();
  const visitCss = (name: string) => {
    if (visitedCss.has(name)) return;
    visitedCss.add(name);
    for (const edge of graph.edges) {
      if (edge.from === name && edge.resolved && cssByName.has(edge.to)) {
        visitCss(edge.to);
      }
    }
    const mod = cssByName.get(name);
    if (mod) orderedCss.push(mod);
  };
  const sortedCssNames = cssFiles.map((f) => f.fileName).sort((a, b) => a.localeCompare(b));
  for (const name of sortedCssNames) visitCss(name);

  // Compile CSS files, stripping local @import statements that are already inlined
  const cssChunks: string[] = [];
  for (const css of orderedCss) {
    inputBytes += byteLen(css.content);
    const resolvedCssSpecs = new Set<string>();
    for (const edge of graph.edges) {
      if (edge.from === css.fileName && edge.resolved && cssByName.has(edge.to)) {
        resolvedCssSpecs.add(edge.specifier);
      }
    }
    const sourceForCompile =
      resolvedCssSpecs.size > 0
        ? css.content.replace(
            /(?:\/\*[\s\S]*?\*\/)|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(@import\s+(?:url\(\s*(?:"([^"]+)"|'([^']+)'|([^)\s'"]+))\s*\)|"([^"]+)"|'([^']+)')[^;]*;\s*)/gi,
            (match, _imp, u1, u2, u3, s1, s2) => {
              const spec = u1 ?? u2 ?? u3 ?? s1 ?? s2;
              if (spec && resolvedCssSpecs.has(spec)) return '';
              return match;
            },
          )
        : css.content;
    const compiled = compile({
      source: sourceForCompile,
      fileName: css.fileName,
      languageId: 'css',
      targetId: 'web',
      optimize,
    });
    diagnostics.push(...compiled.diagnostics);
    if (compiled.outputCode.trim()) cssChunks.push(compiled.outputCode);
  }
  const bundledCss = cssChunks.join('\n');
  const cssHash = deterministicDigest(bundledCss).slice(0, 8);
  const hashedCssFile = `dist/assets/styles.${cssHash}.css`;
  assets.push({
    originalPath: cssFiles[0]?.fileName ?? 'public/styles.css',
    emittedPath: hashedCssFile,
    kind: 'stylesheet',
    bytes: byteLen(bundledCss),
    sha256: deterministicDigest(bundledCss),
  });

  // Compile JSON config files
  let projectConfig: Record<string, unknown> = {};
  for (const jf of jsonFiles) {
    inputBytes += byteLen(jf.content);
    const compiled = compile({
      source: jf.content,
      fileName: jf.fileName,
      languageId: 'json',
      targetId: 'web',
      optimize,
    });
    diagnostics.push(...compiled.diagnostics);
    if (compiled.ok) {
      const isPrimaryConfig =
        jf.fileName.endsWith('cpc.config.json') ||
        jf.fileName.endsWith('package.json') ||
        Object.keys(projectConfig).length === 0;
      if (isPrimaryConfig) {
        try {
          const parsedJson = JSON.parse(compiled.outputCode) as unknown;
          if (parsedJson && typeof parsedJson === 'object' && !Array.isArray(parsedJson)) {
            projectConfig = parsedJson as Record<string, unknown>;
          }
        } catch {
          // already reported by compileSource
        }
      }
    }
    assets.push({
      originalPath: jf.fileName,
      emittedPath: `dist/${jf.fileName.replace(/\\/g, '/').replace(/^\/+/, '')}`,
      kind: 'data',
      bytes: byteLen(compiled.outputCode),
      sha256: compiled.manifest.sha256,
    });
  }

  // Compile HTML & inject real bundled assets + live mount harness
  const rawHtml = htmlFile?.content ?? '<!doctype html><html lang="en"><head><title>Valdevra Build</title></head><body><main><h1>Valdevra Web Output</h1></main></body></html>';
  if (htmlFile) inputBytes += byteLen(htmlFile.content);
  const htmlCompiled = compile({
    source: rawHtml,
    fileName: htmlFile?.fileName ?? 'public/index.html',
    languageId: 'html',
    targetId: 'web',
    optimize: false,
  });
  diagnostics.push(...htmlCompiled.diagnostics);

  const projectName = typeof projectConfig.name === 'string' ? projectConfig.name : 'valdevra-web-starter';
  const runtimeBridge = `
;(function(){
  function send(level, args) {
    try {
      var text = Array.prototype.slice.call(args).map(function(a) {
        if (typeof a === 'string') return a;
        try { return JSON.stringify(a); } catch (_) { return String(a); }
      }).join(' ');
      if (window.parent && window.parent !== window) {
        window.parent.postMessage({ source: 'valdevra-preview', level: level, text: text }, '*');
      }
    } catch (_) {}
  }
  ['log', 'warn', 'error'].forEach(function(level) {
    var orig = console[level];
    console[level] = function() {
      send(level, arguments);
      if (orig) orig.apply(console, arguments);
    };
  });
  if (window.parent && window.parent !== window) {
    window.parent.postMessage({ source: 'valdevra-preview', level: 'clear', text: '' }, '*');
  }
  try {
    ${bundledJs}
    const mountTarget = document.querySelector('main') || document.body;
    const panel = document.createElement('section');
    panel.style.cssText = 'margin-top:24px;padding:16px 20px;border:1px solid #e2e8f0;border-radius:8px;background:#f8fafc;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:#0f172a;';
    const lines = [];
    if (typeof createSummary === 'function' && typeof renderBanner === 'function') {
      const summary = createSummary(${JSON.stringify(projectName)}, 'web');
      const banner = renderBanner(summary);
      lines.push('Runtime output: ' + banner);
      lines.push('Computed bytes: ' + summary.bytes + ' B');
      send('log', ['Executed createSummary() -> ' + banner + ' (' + summary.bytes + ' B)']);
    } else {
      lines.push('Bundle executed successfully with no exported createSummary() entrypoint.');
      send('log', ['Bundle executed successfully (no createSummary entrypoint exported).']);
    }
    panel.innerHTML = lines.map(function(l){
      var d = document.createElement('div');
      d.textContent = l;
      d.style.marginBottom = '4px';
      return d.outerHTML;
    }).join('');
    mountTarget.appendChild(panel);
  } catch (err) {
    var msg = 'Runtime error: ' + (err && err.message ? err.message : String(err));
    send('error', [msg]);
    var box = document.createElement('pre');
    box.style.cssText = 'margin-top:16px;padding:12px;background:#fef2f2;color:#991b1b;border:1px solid #fecaca;border-radius:6px;font-size:12px;';
    box.textContent = msg;
    (document.querySelector('main') || document.body).appendChild(box);
  }
})();`;

  // Inject CSS and inline script safely using replacement callbacks (prevents $&/$' corruption)
  const safeCss = bundledCss.replace(/<\/style/gi, '<\\/style');
  const safeBridge = runtimeBridge.replace(/<\/script/gi, '<\\/script');
  let injectedStyle = false;
  let injectedScript = false;
  let bundleHtml = htmlCompiled.outputCode
    .replace(/<link[^>]*rel=["']stylesheet["'][^>]*href=["'](?!https?:\/\/|\/\/)[^"']+["'][^>]*>/gi, '')
    .replace(/<link[^>]*href=["'](?!https?:\/\/|\/\/)[^"']+["'][^>]*rel=["']stylesheet["'][^>]*>/gi, '')
    .replace(/<script[^>]*src=["'](?!https?:\/\/|\/\/)[^"']+["'][^>]*>\s*<\/script>/gi, '')
    .replace(/<\/head>/i, (tag) => {
      injectedStyle = true;
      return `  <style>\n${safeCss}\n  </style>\n${tag}`;
    })
    .replace(/<\/body>/i, (tag) => {
      injectedScript = true;
      return `  <script>\n${safeBridge}\n  </script>\n${tag}`;
    });

  if (!injectedStyle) {
    bundleHtml = `<style>${safeCss}</style>\n${bundleHtml}`;
  }
  if (!injectedScript) {
    bundleHtml = `${bundleHtml}\n<script>${safeBridge}</script>`;
  }

  assets.push({
    originalPath: htmlFile?.fileName ?? 'public/index.html',
    emittedPath: 'dist/bundle.html',
    kind: 'document',
    bytes: byteLen(bundleHtml),
    sha256: deterministicDigest(bundleHtml),
  });

  const hasErrors = diagnostics.some((d) => d.severity === 'error');
  const durationMs = Math.max(
    0.1,
    Number(((typeof performance !== 'undefined' ? performance.now() : Date.now()) - start).toFixed(2))
  );

  const dynamicChunks = Array.from(
    new Set(graph.edges.filter((e) => e.isDynamic && e.resolved).map((e) => e.to))
  ).sort();

  return {
    ok: !hasErrors,
    entryFile,
    bundleHtml,
    bundledJs,
    bundledCss,
    hashedJsFile,
    hashedCssFile,
    hashedSourceMapFile,
    sourceMapJson,
    assets,
    dynamicChunks,
    graph,
    diagnostics,
    treeShaking: {
      totalExports: allExports.length,
      usedExports,
      unusedExports,
    },
    stats: {
      inputBytes,
      jsBytes: byteLen(bundledJs),
      cssBytes: byteLen(bundledCss),
      htmlBytes: byteLen(htmlCompiled.outputCode),
      bundleBytes: byteLen(bundleHtml),
      durationMs,
    },
  };
}
