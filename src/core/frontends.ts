/**
 * Valdevra Language Frontends (Zero-Dependency Strategy A + Strategy B Inspectors)
 * Managed frontends: TypeScript, JavaScript, PHP (hybrid), HTML, CSS, JSON.
 * Adapter inspectors: Python, Java, C#, Go, Rust, Ruby, Kotlin, Swift, Dart,
 * C, C++, Scala, Elixir, Erlang, Lua, Perl, R.
 */

import type {
  Diagnostic,
  LanguageDefinition,
  SourceMapSummary,
  VuirModule,
  VuirNode,
} from './types';
import { countVuirNodes } from './vuir';

export interface FrontendOutput {
  outputCode: string;
  vuir: VuirModule;
  diagnostics: Diagnostic[];
  sourceMap?: SourceMapSummary;
  constantsFolded: number;
  deadCodeRemoved: number;
}

function findLineCol(source: string, index: number): { line: number; column: number } {
  let line = 1;
  let col = 1;
  for (let i = 0; i < index && i < source.length; i++) {
    if (source[i] === '\n') {
      line += 1;
      col = 1;
    } else {
      col += 1;
    }
  }
  return { line, column: col };
}

function checkBalancedDelimiters(
  source: string,
  file: string,
  options?: { hashComments?: boolean; percentComments?: boolean; rustLifetimes?: boolean }
): Diagnostic[] {
  const diagnostics: Diagnostic[] = [];
  const stack: Array<{ ch: string; line: number; col: number }> = [];
  const pairs: Record<string, string> = { '(': ')', '{': '}', '[': ']' };
  const closers: Record<string, string> = { ')': '(', '}': '{', ']': '[' };
  const hashComments = options?.hashComments ?? false;
  const percentComments = options?.percentComments ?? false;
  const rustLifetimes = options?.rustLifetimes ?? false;

  let line = 1;
  let col = 0;
  let inString: string | null = null;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = 0; i < source.length; i++) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === '\n') {
      line += 1;
      col = 0;
      inLineComment = false;
      continue;
    }
    col += 1;

    if (inBlockComment) {
      if (ch === '*' && next === '/') {
        inBlockComment = false;
        i += 1;
        col += 1;
      }
      continue;
    }
    if (inLineComment) continue;

    if (inString) {
      if (ch === '\\') {
        i += 1;
        col += 1;
      } else if (ch === inString) {
        inString = null;
      }
      continue;
    }

    if (hashComments && ch === '#' && next !== '[') {
      inLineComment = true;
      continue;
    }
    if (percentComments && ch === '%') {
      inLineComment = true;
      continue;
    }
    if (ch === '/' && next === '/') {
      inLineComment = true;
      i += 1;
      col += 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      inBlockComment = true;
      i += 1;
      col += 1;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      // In Rust, `'a`, `'static`, `'_` are lifetimes rather than char literals unless closed immediately like `'a'`
      if (rustLifetimes && ch === "'") {
        const isEscapedChar = next === '\\';
        const isSingleChar = next !== undefined && source[i + 2] === "'";
        if (!isEscapedChar && !isSingleChar && next !== undefined && /[A-Za-z_]/.test(next)) {
          continue;
        }
      }
      inString = ch;
      continue;
    }

    if (pairs[ch]) {
      stack.push({ ch, line, col });
    } else if (closers[ch]) {
      const top = stack.pop();
      if (!top || top.ch !== closers[ch]) {
        diagnostics.push({
          code: 'SYN-001',
          severity: 'error',
          category: 'syntax',
          message: `Unmatched closing "${ch}".`,
          suggestion: top ? `Expected closing "${pairs[top.ch]}" before "${ch}".` : `Remove stray "${ch}".`,
          location: { file, line, column: col },
        });
      }
    }
  }

  for (const unclosed of stack) {
    diagnostics.push({
      code: 'SYN-002',
      severity: 'error',
      category: 'syntax',
      message: `Unclosed "${unclosed.ch}" delimiter.`,
      suggestion: `Add matching "${pairs[unclosed.ch]}" before end of file.`,
      location: { file, line: unclosed.line, column: unclosed.col },
    });
  }

  return diagnostics;
}

/**
 * TypeScript / JavaScript Managed Frontend
 */
export function runJsTsFrontend(
  source: string,
  fileName: string,
  language: LanguageDefinition,
  targetId: string,
  optimize: boolean
): FrontendOutput {
  const isTs = language.id === 'typescript';
  const diagnostics: Diagnostic[] = checkBalancedDelimiters(source, fileName);
  const nodes: VuirNode[] = [];
  const dependencies: string[] = [];
  const exports: string[] = [];
  const seenImports = new Set<string>();
  const lineMappings: Array<{ generatedLine: number; sourceLine: number; symbol?: string }> = [];
  const outLines: string[] = [];

  const lines = source.split('\n');
  let nodeSeq = 0;
  const nextId = (prefix: string) => `${prefix}_${++nodeSeq}`;

  let insideInterfaceBlock = false;
  let interfaceBraceDepth = 0;
  let insideTypeContinuation = false;
  let insideBlockComment = false;
  let constantsFolded = 0;
  let deadCodeRemoved = 0;

  const stripStringsAndLineComments = (line: string): string =>
    line
      .replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`/g, '')
      .replace(/\/\*.*?\*\//g, '')
      .replace(/\/\/.*$/, '');

  const advanceBlockComment = (line: string, startInBlock: boolean): { endInBlock: boolean; hasCode: boolean } => {
    let inBlock = startInBlock;
    let inStr: string | null = null;
    let hasCode = false;
    for (let idx = 0; idx < line.length; idx++) {
      const ch = line[idx];
      const next = line[idx + 1];
      if (inBlock) {
        if (ch === '*' && next === '/') {
          inBlock = false;
          idx += 1;
        }
        continue;
      }
      if (inStr) {
        hasCode = true;
        if (ch === '\\') {
          idx += 1;
        } else if (ch === inStr) {
          inStr = null;
        }
        continue;
      }
      if (ch === '/' && next === '*') {
        inBlock = true;
        idx += 1;
        continue;
      }
      if (ch === '/' && next === '/') {
        break;
      }
      if (ch === '"' || ch === "'" || ch === '`') {
        inStr = ch;
        hasCode = true;
        continue;
      }
      if (ch !== ' ' && ch !== '\t' && ch !== '\r') {
        hasCode = true;
      }
    }
    return { endInBlock: inBlock, hasCode };
  };

  const countBraceDelta = (line: string): number => {
    const clean = stripStringsAndLineComments(line);
    return (clean.match(/\{/g)?.length ?? 0) - (clean.match(/\}/g)?.length ?? 0);
  };

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const rawLine = lines[i];
    const trimmed = rawLine.trim();

    const commentState = advanceBlockComment(rawLine, insideBlockComment);
    const wasInBlock = insideBlockComment;
    insideBlockComment = commentState.endInBlock;

    if (trimmed === '' || trimmed.startsWith('//') || ((wasInBlock || trimmed.startsWith('/*')) && !commentState.hasCode)) {
      if (insideTypeContinuation && trimmed === '') {
        insideTypeContinuation = false;
      }
      if (!optimize) {
        outLines.push(rawLine);
      }
      continue;
    }

    // Handle multi-line TypeScript interface/type blocks
    if (isTs && insideInterfaceBlock) {
      interfaceBraceDepth += countBraceDelta(rawLine);
      if (interfaceBraceDepth <= 0) {
        insideInterfaceBlock = false;
        interfaceBraceDepth = 0;
      }
      continue;
    }

    // Handle multi-line TypeScript union/intersection type aliases (e.g. `type X =\n  | 'a'\n  | 'b';`)
    if (isTs && insideTypeContinuation) {
      const cleanCont = stripStringsAndLineComments(trimmed).trim();
      if (cleanCont.startsWith('|') || cleanCont.startsWith('&')) {
        if (cleanCont.endsWith(';')) {
          insideTypeContinuation = false;
        }
        continue;
      }
      insideTypeContinuation = false;
    }

    // Detect TS interface declarations
    const ifaceMatch = isTs && trimmed.match(/^(?:export\s+)?interface\s+([A-Za-z_]\w*)/);
    if (ifaceMatch) {
      nodes.push({
        id: nextId('iface'),
        kind: 'Interface',
        name: ifaceMatch[1],
        location: { file: fileName, line: lineNum, column: 1 },
        meta: { strippedForRuntime: true },
      });
      const delta = countBraceDelta(rawLine);
      if (delta > 0) {
        interfaceBraceDepth = delta;
        insideInterfaceBlock = true;
      }
      continue;
    }

    // Detect TS type alias (single-line, multi-line object, or multi-line union/intersection)
    const typeAliasMatch = isTs && trimmed.match(/^(?:export\s+)?type\s+([A-Za-z_]\w*)\s*=/);
    if (typeAliasMatch) {
      nodes.push({
        id: nextId('type'),
        kind: 'Interface',
        name: typeAliasMatch[1],
        location: { file: fileName, line: lineNum, column: 1 },
        meta: { alias: true, strippedForRuntime: true },
      });
      const delta = countBraceDelta(rawLine);
      if (delta > 0) {
        interfaceBraceDepth = delta;
        insideInterfaceBlock = true;
      } else {
        const cleanType = stripStringsAndLineComments(trimmed).trim();
        const nextTrim = lines[i + 1]?.trim() ?? '';
        if (!cleanType.endsWith(';') && (cleanType.endsWith('=') || nextTrim.startsWith('|') || nextTrim.startsWith('&'))) {
          insideTypeContinuation = true;
        }
      }
      continue;
    }

    // Detect imports
    const importMatch = trimmed.match(/^import\s+(?:type\s+)?(?:[\s\S]*?\s+from\s+)?['"]([^'"]+)['"]/);
    if (importMatch) {
      const spec = importMatch[1];
      if (trimmed.startsWith('import type ')) {
        nodes.push({
          id: nextId('imp'),
          kind: 'Import',
          name: spec,
          location: { file: fileName, line: lineNum, column: 1 },
          meta: { typeOnly: true },
        });
        continue;
      }
      if (seenImports.has(spec)) {
        diagnostics.push({
          code: 'MOD-001',
          severity: 'warning',
          category: 'import',
          message: `Duplicate import specifier "${spec}".`,
          suggestion: 'Merge bindings from the duplicate import statement.',
          location: { file: fileName, line: lineNum, column: 1 },
        });
        if (optimize) {
          deadCodeRemoved += 1;
          continue;
        }
      }
      seenImports.add(spec);
      dependencies.push(spec);
      nodes.push({
        id: nextId('imp'),
        kind: 'Import',
        name: spec,
        location: { file: fileName, line: lineNum, column: 1 },
      });
    }

    // Detect exports
    const exportMatch = trimmed.match(/^export\s+(?:default\s+)?(?:async\s+)?(function|class|const|let|var)\s+([A-Za-z_]\w*)/);
    if (exportMatch) {
      exports.push(exportMatch[2]);
      nodes.push({
        id: nextId('exp'),
        kind: exportMatch[1] === 'function' ? 'Function' : exportMatch[1] === 'class' ? 'Class' : 'Variable',
        name: exportMatch[2],
        location: { file: fileName, line: lineNum, column: 1 },
        meta: { exported: true },
      });
    } else {
      const fnMatch = trimmed.match(/^(?:async\s+)?function\s+([A-Za-z_]\w*)/);
      const clsMatch = trimmed.match(/^class\s+([A-Za-z_]\w*)/);
      const varMatch = trimmed.match(/^(?:const|let|var)\s+([A-Za-z_]\w*)(?:\s*:\s*([^=]+))?\s*=\s*(.+?);?$/);
      if (fnMatch) {
        nodes.push({
          id: nextId('fn'),
          kind: 'Function',
          name: fnMatch[1],
          location: { file: fileName, line: lineNum, column: 1 },
        });
      } else if (clsMatch) {
        nodes.push({
          id: nextId('cls'),
          kind: 'Class',
          name: clsMatch[1],
          location: { file: fileName, line: lineNum, column: 1 },
        });
      } else if (varMatch) {
        nodes.push({
          id: nextId('var'),
          kind: 'Variable',
          name: varMatch[1],
          typeAnnotation: varMatch[2]?.trim(),
          value: varMatch[3]?.trim(),
          location: { file: fileName, line: lineNum, column: 1 },
        });
      }
    }

    const codeOnlyLine = rawLine
      .replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`/g, '')
      .replace(/\/\/.*$/, '');

    // Semantic warning for `any` in TypeScript
    if (isTs && /:\s*any\b/.test(codeOnlyLine)) {
      diagnostics.push({
        code: 'TS-002',
        severity: 'warning',
        category: 'type',
        message: 'Explicit "any" type weakens compile-time type safety.',
        suggestion: 'Replace "any" with a concrete interface, union, or "unknown".',
        location: { file: fileName, line: lineNum, column: Math.max(1, codeOnlyLine.indexOf('any') + 1) },
      });
    }

    // Warn on TypeScript enum declarations (not lowered to runtime JS objects by the zero-dep stripper)
    const enumMatch = isTs && codeOnlyLine.trim().match(/^(?:export\s+)?(?:const\s+)?enum\s+([A-Za-z_]\w*)/);
    if (enumMatch) {
      nodes.push({
        id: nextId('enum'),
        kind: 'Interface',
        name: enumMatch[1],
        location: { file: fileName, line: lineNum, column: 1 },
        meta: { enumDeclaration: true, requiresExternalLowering: true },
      });
      diagnostics.push({
        code: 'TS-003',
        severity: 'warning',
        category: 'type',
        message: `TypeScript enum "${enumMatch[1]}" is not lowered to a runtime object by Valdevra's lightweight stripper.`,
        suggestion: 'Use a union type or "as const" object for zero-dep emission, or run host esbuild/tsc.',
        location: { file: fileName, line: lineNum, column: 1 },
      });
    }

    // Semantic warning for eval() / new Function()
    if (/\beval\s*\(/.test(codeOnlyLine) || /\bnew\s+Function\s*\(/.test(codeOnlyLine)) {
      const colIdx = codeOnlyLine.indexOf('eval') >= 0 ? codeOnlyLine.indexOf('eval') : codeOnlyLine.indexOf('Function');
      diagnostics.push({
        code: 'SEC-001',
        severity: 'warning',
        category: 'security',
        message: 'Dynamic eval() / new Function() blocks static optimization and introduces code-injection risk.',
        location: { file: fileName, line: lineNum, column: Math.max(1, colIdx + 1) },
      });
    }

    // Dead code hint after unconditional return on same block line
    if (/^return\b.*;/.test(trimmed) && i + 1 < lines.length) {
      const nextTrim = lines[i + 1].trim();
      const isControlBoundary =
        !nextTrim ||
        nextTrim.startsWith('}') ||
        nextTrim.startsWith('//') ||
        nextTrim.startsWith('/*') ||
        /^case\b/.test(nextTrim) ||
        /^default\s*:/.test(nextTrim) ||
        /^else\b/.test(nextTrim) ||
        /^catch\b/.test(nextTrim) ||
        /^finally\b/.test(nextTrim);
      if (!isControlBoundary) {
        diagnostics.push({
          code: 'OPT-001',
          severity: 'warning',
          category: 'optimization',
          message: 'Unreachable statement detected after return.',
          suggestion: 'Remove dead code after the return statement.',
          location: { file: fileName, line: i + 2, column: 1 },
        });
        if (optimize) {
          nodes.push({
            id: nextId('dead'),
            kind: 'DeadCode',
            name: nextTrim.slice(0, 40),
            location: { file: fileName, line: i + 2, column: 1 },
          });
          // Skip next line in output
          deadCodeRemoved += 1;
          i += 1;
        }
      }
    }

    // Emit JS line with TS annotations stripped (preserve strings, comments, and ESM alias clauses)
    let emitted = rawLine;
    const isModuleAliasLine = /^import\s+/.test(trimmed) || /^export\s*\{/.test(trimmed) || /^export\s+\*\s+as\s+/.test(trimmed);
    const shouldTransform = (isTs && !isModuleAliasLine) || optimize;
    if (shouldTransform) {
      const strTokens: string[] = [];
      const maskedLine = emitted.replace(
        /"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`/g,
        (m) => {
          const tok = `__VDV_JS_STR_${strTokens.length}__`;
          strTokens.push(m);
          return tok;
        },
      );
      const commentIdx = maskedLine.indexOf('//');
      let codeSeg = commentIdx >= 0 ? maskedLine.slice(0, commentIdx) : maskedLine;
      const commentSeg = commentIdx >= 0 ? maskedLine.slice(commentIdx) : '';

      if (isTs && !isModuleAliasLine) {
        const stripParamTypes = (params: string): string =>
          params
            .replace(/\b([A-Za-z_]\w*)\?\s*:\s*[^,)=}]+/g, '$1')
            .replace(
              /(\b[A-Za-z_]\w*)\s*:\s*(?:string|number|boolean|void|unknown|never|any|object|Record<[^>]+>|Array<[^>]+>|[A-Z][A-Za-z0-9_]*(?:\[\])?)(?=\s*[,)=]|$)/g,
              '$1',
            );
        codeSeg = codeSeg
          .replace(/(\b(?:const|let|var)\s+[A-Za-z_]\w*)\s*:\s*[^=;,)]+(?=\s*=)/g, '$1')
          .replace(
            /\b(?:if|for|while|switch|catch|with)\s*\(|\(([^()]*)\)(?:\s*:\s*[A-Za-z0-9_<>\[\]|&\s.,]+?)?(\s*)(?=\{|=>)/g,
            (full, params?: string, ws?: string) => (params === undefined ? full : `(${stripParamTypes(params)})${ws ?? ''}`),
          )
          .replace(/^\s*\)\s*:\s*[A-Za-z0-9_<>\[\]|&\s.,]+(?=\s*\{)/g, ')')
          .replace(/\bas\s+(?:const|[A-Za-z_][\w.<>\[\]|&\s]*)(?=[;,)\]}])/g, '');
      }

      if (optimize) {
        codeSeg = codeSeg.replace(/=\s*(-?\d+)\s*([+\-*])\s*(-?\d+)(?=\s*[;,)])/g, (_m, a, op, b) => {
          const na = Number(a);
          const nb = Number(b);
          const val = op === '+' ? na + nb : op === '-' ? na - nb : na * nb;
          constantsFolded += 1;
          return `= ${val}`;
        });
      }

      emitted = (codeSeg + commentSeg).replace(
        /__VDV_JS_STR_(\d+)__/g,
        (_all, idx) => strTokens[Number(idx)] ?? '',
      );
      if (optimize) {
        const indent = rawLine.match(/^(\s*)/)?.[1] ?? '';
        emitted = indent + emitted.trim().replace(/\)\s*\{/, ') {');
      }
    }

    const headerOffset = optimize ? 0 : 1;
    outLines.push(emitted);
    lineMappings.push({
      generatedLine: outLines.length + headerOffset,
      sourceLine: lineNum,
      symbol: exportMatch?.[2],
    });
  }

  const outputCode =
    (optimize ? '' : `// Emitted by Valdevra Cross-Platform Compiler (${language.name} -> ${targetId})\n`) +
    outLines.join('\n');

  const vuir: VuirModule = {
    vuirVersion: '1.0.0',
    sourceFile: fileName,
    language: language.id,
    languageVersion: language.versions[0],
    target: targetId,
    strategy: language.strategy,
    backend: language.backend,
    dependencies,
    exports,
    nodes,
    metadata: {
      preserveSemantics: true,
      loweringNote: isTs
        ? 'TypeScript type annotations stripped while preserving runtime ECMAScript semantics.'
        : 'ECMAScript module graph preserved with optional optimization passes.',
      nodeCount: countVuirNodes(nodes),
      optimizedPasses: [],
    },
  };

  return {
    outputCode,
    vuir,
    diagnostics,
    sourceMap: {
      version: 3,
      file: fileName.replace(/\.tsx?$/, '.js'),
      sources: [fileName],
      mappingsCount: lineMappings.length,
      lineMappings,
    },
    constantsFolded,
    deadCodeRemoved,
  };
}

/**
 * HTML5 Frontend: tag balance, accessibility, SEO, asset refs
 */
export function runHtmlFrontend(
  source: string,
  fileName: string,
  language: LanguageDefinition,
  targetId: string,
  optimize: boolean
): FrontendOutput {
  const diagnostics: Diagnostic[] = [];
  const nodes: VuirNode[] = [];
  const dependencies: string[] = [];

  const commentMasked = source.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, ' '));

  if (!/<!doctype\s+html>/i.test(commentMasked)) {
    diagnostics.push({
      code: 'HTML-001',
      severity: 'warning',
      category: 'semantic',
      message: 'Missing <!doctype html> declaration.',
      suggestion: 'Add <!doctype html> on line 1 for standards-mode rendering.',
      location: { file: fileName, line: 1, column: 1 },
    });
  }

  if (/<html\b/i.test(commentMasked) && !/<html[^>]*\blang=/i.test(commentMasked)) {
    diagnostics.push({
      code: 'A11Y-001',
      severity: 'warning',
      category: 'accessibility',
      message: '<html> element is missing a "lang" attribute.',
      suggestion: 'Add lang="en" (or appropriate BCP-47 tag) for screen readers.',
      location: { file: fileName, line: 1, column: 1 },
    });
  }

  const titleMatch = commentMasked.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  if (!titleMatch || !titleMatch[1].trim()) {
    diagnostics.push({
      code: 'SEO-001',
      severity: 'warning',
      category: 'seo',
      message: !titleMatch ? 'Missing <title> element in HTML document.' : '<title> element is empty.',
    });
  }

  if (!/<meta[^>]*name=["']description["']/i.test(commentMasked)) {
    diagnostics.push({
      code: 'SEO-002',
      severity: 'info',
      category: 'seo',
      message: 'No <meta name="description"> tag found.',
    });
  }

  if (/<(?:html|head)\b/i.test(commentMasked) && !/<meta[^>]*name=["']viewport["']/i.test(commentMasked)) {
    diagnostics.push({
      code: 'A11Y-003',
      severity: 'info',
      category: 'accessibility',
      message: 'Missing <meta name="viewport"> tag for responsive mobile rendering.',
      suggestion: 'Add <meta name="viewport" content="width=device-width, initial-scale=1.0"> inside <head>.',
    });
  }

  // Extract assets and check img alt, anchors, buttons, and headings
  const tagRegex = /<(script|link|img|a|h1|main|header|footer|section|nav|button)\b([^>]*)>/gi;
  let match: RegExpExecArray | null;
  let idx = 0;
  let h1Count = 0;
  while ((match = tagRegex.exec(commentMasked)) !== null) {
    const tag = match[1].toLowerCase();
    const attrs = match[2];
    const loc = findLineCol(commentMasked, match.index);
    nodes.push({
      id: `el_${++idx}`,
      kind: 'Element',
      name: tag,
      location: { file: fileName, ...loc },
    });

    if (tag === 'h1') {
      h1Count += 1;
    }

    if (tag === 'img' && !/\balt\s*=/i.test(attrs)) {
      diagnostics.push({
        code: 'A11Y-002',
        severity: 'error',
        category: 'accessibility',
        message: '<img> element is missing an "alt" attribute.',
        suggestion: 'Provide descriptive alt text or alt="" for decorative images.',
        location: { file: fileName, ...loc },
      });
    }

    if (tag === 'a' && /\btarget\s*=\s*["']?_blank["']?/i.test(attrs)) {
      const relMatch = attrs.match(/\brel\s*=\s*["']([^"']*)["']/i);
      const relVal = (relMatch?.[1] ?? '').toLowerCase();
      if (!relVal.includes('noopener') && !relVal.includes('noreferrer')) {
        diagnostics.push({
          code: 'SEC-002',
          severity: 'warning',
          category: 'security',
          message: 'External <a target="_blank"> link is missing rel="noopener noreferrer".',
          suggestion: 'Add rel="noopener noreferrer" to prevent reverse tabnabbing.',
          location: { file: fileName, ...loc },
        });
      }
    }

    if (tag === 'button') {
      const hasAccessibleAttr = /\b(?:aria-label|aria-labelledby|title)\s*=/i.test(attrs);
      if (!hasAccessibleAttr) {
        const afterOpen = commentMasked.slice(match.index + match[0].length);
        const closeIdx = afterOpen.search(/<\/button\s*>/i);
        if (closeIdx >= 0) {
          const innerText = afterOpen.slice(0, closeIdx).replace(/<[^>]+>/g, '').trim();
          const hasAriaImg = /<img[^>]*\balt\s*=\s*["'][^"']+["']/i.test(afterOpen.slice(0, closeIdx));
          if (!innerText && !hasAriaImg) {
            diagnostics.push({
              code: 'A11Y-004',
              severity: 'warning',
              category: 'accessibility',
              message: '<button> element has no accessible text or aria-label.',
              suggestion: 'Add visible label text or an aria-label attribute for screen readers.',
              location: { file: fileName, ...loc },
            });
          }
        }
      }
    }

    const srcMatch = attrs.match(/(?:src|href)=["']([^"']+)["']/i);
    if (srcMatch && (tag === 'script' || tag === 'link' || tag === 'img')) {
      dependencies.push(srcMatch[1]);
    }
  }

  if (/<body\b/i.test(commentMasked) && h1Count === 0) {
    diagnostics.push({
      code: 'SEO-003',
      severity: 'info',
      category: 'seo',
      message: 'HTML document has no <h1> heading inside <body>.',
    });
  } else if (h1Count > 1) {
    diagnostics.push({
      code: 'SEO-004',
      severity: 'warning',
      category: 'seo',
      message: `HTML document contains ${h1Count} <h1> headings (expected a single primary <h1>).`,
    });
  }

  let outputCode = source;
  if (optimize) {
    const preserved: string[] = [];
    outputCode = source
      .replace(/<(pre|textarea|script|style)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, (block) => {
        const token = `__VDV_HTML_KEEP_${preserved.length}__`;
        preserved.push(block);
        return token;
      })
      .replace(/<!--[\s\S]*?-->/g, '')
      .replace(/>\s+</g, '><')
      .trim()
      .replace(/__VDV_HTML_KEEP_(\d+)__/g, (_all, i) => preserved[Number(i)] ?? '');
  }

  return {
    outputCode,
    vuir: {
      vuirVersion: '1.0.0',
      sourceFile: fileName,
      language: language.id,
      languageVersion: 'HTML5',
      target: targetId,
      strategy: 'managed',
      backend: language.backend,
      dependencies,
      exports: [],
      nodes,
      metadata: {
        preserveSemantics: true,
        loweringNote: 'HTML5 document tree with accessibility and SEO diagnostics.',
        nodeCount: countVuirNodes(nodes),
        optimizedPasses: optimize ? ['html-comment-strip', 'whitespace-collapse'] : [],
      },
    },
    diagnostics,
    constantsFolded: 0,
    deadCodeRemoved: 0,
  };
}

/**
 * CSS Frontend: rule parsing, brace balance, duplicate property audit, minification
 */
export function runCssFrontend(
  source: string,
  fileName: string,
  language: LanguageDefinition,
  targetId: string,
  optimize: boolean
): FrontendOutput {
  const diagnostics: Diagnostic[] = checkBalancedDelimiters(source, fileName);
  const nodes: VuirNode[] = [];
  const dependencies: string[] = [];
  let idx = 0;

  // Mask strings first so comment-like sequences inside quoted strings (e.g. content: "/* keep */") are preserved
  const commentMasked = source.replace(
    /"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\*[\s\S]*?\*\//g,
    (m) => (m.startsWith('/*') ? m.replace(/[^\n]/g, ' ') : m)
  );
  const atImportRe = /@import\s+(?:url\(\s*)?['"]?([^'"\s;)]+)['"]?\s*\)?/gi;
  let impMatch: RegExpExecArray | null;
  while ((impMatch = atImportRe.exec(commentMasked)) !== null) {
    const spec = impMatch[1];
    dependencies.push(spec);
    nodes.push({
      id: `imp_${++idx}`,
      kind: 'Import',
      name: spec,
      location: { file: fileName, ...findLineCol(commentMasked, impMatch.index) },
    });
  }
  const parseMasked = commentMasked
    .replace(/@import\s+(?:url\([^)]*\)|['"][^'"]*['"]|[^;\n]+)\s*;/gi, (m) => m.replace(/[^\n]/g, ' '))
    .replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g, (m) => m.replace(/[^\n]/g, ' '));
  const ruleRegex = /([^{}]+)\{([^{}]*)\}/g;
  let match: RegExpExecArray | null;
  while ((match = ruleRegex.exec(parseMasked)) !== null) {
    const selector = match[1].trim();
    const body = match[2].trim();
    const loc = findLineCol(parseMasked, match.index);
    if (!selector) continue;

    nodes.push({
      id: `rule_${++idx}`,
      kind: 'Rule',
      name: selector.slice(0, 80),
      location: { file: fileName, ...loc },
    });

    if (!body) {
      diagnostics.push({
        code: 'CSS-003',
        severity: 'info',
        category: 'optimization',
        message: `Empty CSS ruleset "${selector}".`,
        location: { file: fileName, ...loc },
        suggestion: 'Remove empty rulesets to reduce emitted stylesheet bytes.',
      });
      continue;
    }

    const props = new Set<string>();
    const decls = body.split(';').map((d) => d.trim()).filter(Boolean);
    for (const d of decls) {
      const colon = d.indexOf(':');
      if (colon === -1) {
        diagnostics.push({
          code: 'CSS-001',
          severity: 'error',
          category: 'syntax',
          message: `Malformed CSS declaration "${d}" in selector "${selector}".`,
          location: { file: fileName, ...loc },
        });
        continue;
      }
      const prop = d.slice(0, colon).trim().toLowerCase();
      if (props.has(prop)) {
        diagnostics.push({
          code: 'CSS-002',
          severity: 'warning',
          category: 'optimization',
          message: `Duplicate property "${prop}" in "${selector}".`,
          location: { file: fileName, ...loc },
        });
      }
      props.add(prop);
    }
  }

  let outputCode = source;
  if (optimize) {
    const strings: string[] = [];
    outputCode = source
      .replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\*[\s\S]*?\*\//g, (m) => {
        if (m.startsWith('/*')) return '';
        const token = `__VDV_STR_${strings.length}__`;
        strings.push(m);
        return token;
      })
      .replace(/\s+/g, ' ')
      .replace(/\s*([{};,])\s*/g, '$1')
      .replace(/:\s+/g, ':')
      .replace(/;}/g, '}')
      .trim()
      .replace(/__VDV_STR_(\d+)__/g, (_all, i) => strings[Number(i)] ?? '');
  }

  return {
    outputCode,
    vuir: {
      vuirVersion: '1.0.0',
      sourceFile: fileName,
      language: language.id,
      languageVersion: 'CSS3',
      target: targetId,
      strategy: 'managed',
      backend: language.backend,
      dependencies,
      exports: [],
      nodes,
      metadata: {
        preserveSemantics: true,
        loweringNote: 'CSS stylesheet rule AST validated for brace balance and duplicate properties.',
        nodeCount: countVuirNodes(nodes),
        optimizedPasses: optimize ? ['css-minify'] : [],
      },
    },
    diagnostics,
    constantsFolded: 0,
    deadCodeRemoved: 0,
  };
}

/**
 * JSON Frontend: strict RFC 8259 parsing and minification
 */
export function runJsonFrontend(
  source: string,
  fileName: string,
  language: LanguageDefinition,
  targetId: string,
  optimize: boolean
): FrontendOutput {
  const diagnostics: Diagnostic[] = [];
  const nodes: VuirNode[] = [];
  let outputCode = source;

  try {
    const parsed = JSON.parse(source) as unknown;
    outputCode = optimize ? JSON.stringify(parsed) : JSON.stringify(parsed, null, 2);

    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      Object.keys(parsed as Record<string, unknown>).forEach((key, idx) => {
        nodes.push({
          id: `json_${idx + 1}`,
          kind: 'DataEntry',
          name: key,
          typeAnnotation: typeof (parsed as Record<string, unknown>)[key],
          location: { file: fileName, line: 1, column: 1 },
        });
      });
    }

    // Detect duplicate object keys in raw JSON text (JSON.parse silently keeps the last one)
    const keyStacks: Array<Set<string> | null> = [];
    let expectingKey = false;
    for (let i = 0; i < source.length; i++) {
      const ch = source[i];
      if (ch === '{') {
        keyStacks.push(new Set<string>());
        expectingKey = true;
      } else if (ch === '[') {
        keyStacks.push(null);
        expectingKey = false;
      } else if (ch === '}' || ch === ']') {
        keyStacks.pop();
        expectingKey = false;
      } else if (ch === ',') {
        expectingKey = keyStacks[keyStacks.length - 1] !== null;
      } else if (ch === '"') {
        const start = i;
        i += 1;
        while (i < source.length) {
          if (source[i] === '\\') {
            i += 2;
            continue;
          }
          if (source[i] === '"') break;
          i += 1;
        }
        if (expectingKey) {
          const keyRaw = source.slice(start, i + 1);
          let j = i + 1;
          while (j < source.length && /\s/.test(source[j])) j += 1;
          if (source[j] === ':') {
            const scope = keyStacks[keyStacks.length - 1];
            if (scope) {
              const keyName = JSON.parse(keyRaw) as string;
              if (scope.has(keyName)) {
                const loc = findLineCol(source, start);
                diagnostics.push({
                  code: 'JSON-002',
                  severity: 'warning',
                  category: 'semantic',
                  message: `Duplicate key "${keyName}" in JSON object.`,
                  suggestion: 'Remove duplicate keys; parsers keep only the last value.',
                  location: { file: fileName, ...loc },
                });
              } else {
                scope.add(keyName);
              }
            }
            expectingKey = false;
            i = j;
          }
        }
      }
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const lineColMatch = msg.match(/line\s+(\d+)\s+column\s+(\d+)/i);
    const posMatch = msg.match(/position\s+(\d+)/i);
    const loc = lineColMatch
      ? { line: Number(lineColMatch[1]), column: Number(lineColMatch[2]) }
      : posMatch
      ? findLineCol(source, Number(posMatch[1]))
      : { line: 1, column: 1 };
    diagnostics.push({
      code: 'JSON-001',
      severity: 'error',
      category: 'syntax',
      message: msg,
      suggestion: 'Ensure all keys use double quotes and remove trailing commas.',
      location: { file: fileName, ...loc },
    });
  }

  return {
    outputCode,
    vuir: {
      vuirVersion: '1.0.0',
      sourceFile: fileName,
      language: language.id,
      languageVersion: 'RFC 8259',
      target: targetId,
      strategy: 'managed',
      backend: language.backend,
      dependencies: [],
      exports: [],
      nodes,
      metadata: {
        preserveSemantics: true,
        loweringNote: 'Strict RFC 8259 JSON data module.',
        nodeCount: countVuirNodes(nodes),
        optimizedPasses: optimize ? ['json-minify'] : [],
      },
    },
    diagnostics,
    constantsFolded: 0,
    deadCodeRemoved: 0,
  };
}

/**
 * PHP Hybrid Frontend (preserves real PHP; never disguises JS as PHP)
 */
export function runPhpFrontend(
  source: string,
  fileName: string,
  language: LanguageDefinition,
  targetId: string,
  optimize: boolean
): FrontendOutput {
  const diagnostics: Diagnostic[] = checkBalancedDelimiters(source, fileName, { hashComments: true });
  const nodes: VuirNode[] = [];
  const dependencies: string[] = [];
  const exports: string[] = [];
  let seq = 0;

  if (!/<\?php/i.test(source)) {
    diagnostics.push({
      code: 'PHP-001',
      severity: 'error',
      category: 'syntax',
      message: 'PHP source must begin with an opening "<?php" tag.',
      suggestion: 'Add "<?php" at the top of the file.',
      location: { file: fileName, line: 1, column: 1 },
    });
  }

  // Mask quoted strings and multi-line /* ... */ block comments (preserving newlines for accurate line numbers)
  const phpCodeMasked = source.replace(
    /'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|\/\*[\s\S]*?\*\/|\/\/[^\n]*|#(?![\[])[^\n]*/g,
    (m) => {
      if (m.startsWith('/*') || m.startsWith('//') || m.startsWith('#')) {
        return m.replace(/[^\n]/g, ' ');
      }
      return m;
    }
  );
  const phpNoStringsNoComments = source.replace(
    /'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|\/\*[\s\S]*?\*\/|\/\/[^\n]*|#(?![\[])[^\n]*/g,
    (m) => m.replace(/[^\n]/g, ' ')
  );

  const maskedLines = phpCodeMasked.split('\n');
  maskedLines.forEach((line, idx) => {
    const t = line.trim();
    const ln = idx + 1;
    if (!t) return;

    const ns = t.match(/^namespace\s+([^;]+);/);
    if (ns) {
      nodes.push({ id: `ns_${++seq}`, kind: 'Namespace', name: ns[1], location: { file: fileName, line: ln, column: 1 } });
    }
    const use = t.match(/^use\s+([^;]+);/);
    if (use) {
      dependencies.push(use[1].trim());
      nodes.push({ id: `use_${++seq}`, kind: 'Import', name: use[1].trim(), location: { file: fileName, line: ln, column: 1 } });
    }
    const req = t.match(/^(?:require|require_once|include|include_once)\s*\(?\s*['"]([^'"]+)['"]/);
    if (req) {
      dependencies.push(req[1]);
      nodes.push({ id: `req_${++seq}`, kind: 'Import', name: req[1], location: { file: fileName, line: ln, column: 1 } });
    }
    const cls = t.match(/^(?:final\s+|abstract\s+|readonly\s+)*(class|interface|trait|enum)\s+([A-Za-z_]\w*)/);
    if (cls) {
      exports.push(cls[2]);
      nodes.push({
        id: `php_${++seq}`,
        kind: cls[1] === 'class' ? 'Class' : cls[1] === 'trait' ? 'Trait' : 'Interface',
        name: cls[2],
        location: { file: fileName, line: ln, column: 1 },
      });
    }
    const fn = t.match(/^(?:public\s+|private\s+|protected\s+|static\s+|final\s+)*function\s+([A-Za-z_]\w*)\s*\(/);
    if (fn) {
      nodes.push({ id: `fn_${++seq}`, kind: 'Function', name: fn[1], location: { file: fileName, line: ln, column: 1 } });
    }
  });

  if (!/declare\s*\(\s*strict_types\s*=\s*1\s*\)\s*;/.test(phpNoStringsNoComments)) {
    diagnostics.push({
      code: 'PHP-002',
      severity: 'info',
      category: 'type',
      message: 'declare(strict_types=1); is not enabled.',
      suggestion: 'Add declare(strict_types=1); after <?php for stricter type checking.',
      location: { file: fileName, line: 1, column: 1 },
    });
  }

  diagnostics.push({
    code: 'PHP-ENV',
    severity: 'info',
    category: 'toolchain',
    message: 'Emitted native PHP source. Full runtime execution requires PHP CLI or PHP-FPM 8.2+.',
  });

  const outputCode = optimize
    ? phpCodeMasked
        .split('\n')
        .map((l) => l.trim())
        .filter(Boolean)
        .join('\n')
    : source;

  return {
    outputCode,
    vuir: {
      vuirVersion: '1.0.0',
      sourceFile: fileName,
      language: 'php',
      languageVersion: language.versions[0],
      target: targetId,
      strategy: 'hybrid',
      backend: language.backend,
      dependencies,
      exports,
      nodes,
      metadata: {
        preserveSemantics: true,
        loweringNote: 'Valdevra emits genuine PHP 8.x syntax without JS transpilation.',
        nodeCount: countVuirNodes(nodes),
        optimizedPasses: optimize ? ['strip-comments-and-whitespace'] : [],
      },
    },
    diagnostics,
    constantsFolded: 0,
    deadCodeRemoved: 0,
  };
}

/**
 * Strategy B — Official Toolchain Adapter Frontend Inspector
 * Extracts symbols, imports, and delimiter diagnostics into a valid VUIR envelope
 * while explicitly stating when an external compiler is needed for native output.
 */
export function runAdapterInspectorFrontend(
  source: string,
  fileName: string,
  language: LanguageDefinition,
  targetId: string
): FrontendOutput {
  const diagnostics: Diagnostic[] = ['python', 'ruby', 'elixir', 'lua', 'perl', 'r'].includes(language.id)
    ? []
    : checkBalancedDelimiters(source, fileName, {
        rustLifetimes: language.id === 'rust',
        percentComments: language.id === 'erlang',
      });
  const nodes: VuirNode[] = [];
  const dependencies: string[] = [];
  const exports: string[] = [];
  let seq = 0;

  const supportsBlockComments = !['python', 'ruby', 'elixir', 'erlang', 'lua', 'perl', 'r'].includes(language.id);
  let inBlockComment = false;
  const lines = source.split('\n');
  lines.forEach((raw, idx) => {
    const ln = idx + 1;
    let working = raw;
    if (supportsBlockComments) {
      let cleaned = '';
      let cursor = 0;
      while (cursor < working.length) {
        if (inBlockComment) {
          const endIdx = working.indexOf('*/', cursor);
          if (endIdx === -1) {
            cursor = working.length;
            break;
          }
          inBlockComment = false;
          cursor = endIdx + 2;
        } else {
          const ch = working[cursor];
          if (ch === '"') {
            cleaned += ch;
            cursor += 1;
            while (cursor < working.length) {
              const sc = working[cursor];
              cleaned += sc;
              if (sc === '\\' && cursor + 1 < working.length) {
                cleaned += working[cursor + 1];
                cursor += 2;
                continue;
              }
              cursor += 1;
              if (sc === '"') break;
            }
            continue;
          }
          if (ch === '/' && working[cursor + 1] === '/') {
            break;
          }
          if (ch === '/' && working[cursor + 1] === '*') {
            inBlockComment = true;
            cursor += 2;
            continue;
          }
          cleaned += ch;
          cursor += 1;
        }
      }
      working = cleaned;
    }
    const t = working.trim();
    if (
      !t ||
      t.startsWith('//') ||
      t.startsWith('/*') ||
      t.startsWith('*') ||
      (t.startsWith('#') && !/^#(?:include|define|pragma|ifdef|ifndef|if|endif)\b/.test(t)) ||
      (language.id === 'erlang' && t.startsWith('%')) ||
      (language.id === 'lua' && t.startsWith('--'))
    ) {
      return;
    }

    // Language-aware import extraction
    const impMatch =
      t.match(/^#include\s+[<"]([^>"]+)[>"]/) ||
      t.match(/^use\s+([A-Za-z0-9_:]+);/) ||
      t.match(/^import\s+["']?([A-Za-z0-9_./]+)["']?/) ||
      t.match(/^from\s+([A-Za-z0-9_.]+)\s+import/) ||
      t.match(/^require\s+['"]([^'"]+)['"]/) ||
      t.match(/^library\(([^)]+)\)/) ||
      t.match(/^alias\s+([A-Za-z0-9_.]+)/);

    if (impMatch) {
      dependencies.push(impMatch[1]);
      nodes.push({ id: `imp_${++seq}`, kind: 'Import', name: impMatch[1], location: { file: fileName, line: ln, column: 1 } });
    }

    // Function / Class detection across adapter languages
    const fnMatch =
      t.match(/^(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)/) ||
      t.match(/^(?:async\s+)?defp?\s+([A-Za-z_]\w*)/) ||
      t.match(/^func\s+(?:\([^)]*\)\s+)?([A-Za-z_]\w*)/) ||
      t.match(/^fun\s+([A-Za-z_]\w*)/) ||
      t.match(/^sub\s+([A-Za-z_]\w*)/) ||
      t.match(/^(?:local\s+)?function\s+([A-Za-z_.:]+)/) ||
      t.match(/^(?:(?:public|private|protected|internal|static|final|const|async|inline|virtual|override|extern)\s+)*(?:void|int|long|float|double|bool|char\s*\*?|size_t|auto|string|String|Task(?:<[^>]+>)?|Future<[^>]+>)\s+([A-Za-z_]\w*)\s*\(/) ||
      t.match(/^([A-Za-z_]\w*)\s*<-\s*function\s*\(/);

    if (fnMatch) {
      const name = fnMatch[1];
      exports.push(name);
      nodes.push({ id: `fn_${++seq}`, kind: 'Function', name, location: { file: fileName, line: ln, column: 1 } });
    }

    const clsMatch = t.match(/^(?:pub\s+)?(?:(?:public|private|protected|internal|static|final|abstract|data|sealed|case)\s+)*(?:(?:struct|class|object|trait|protocol|defmodule)\s+|-module\(\s*)([A-Za-z_]\w*)/);
    if (clsMatch) {
      nodes.push({ id: `type_${++seq}`, kind: 'Class', name: clsMatch[1], location: { file: fileName, line: ln, column: 1 } });
    }
  });

  diagnostics.push({
    code: 'ADP-001',
    severity: 'info',
    category: 'toolchain',
    message: `${language.name} uses Strategy B (Official Toolchain Adapter: ${language.toolchain}).`,
    explanation: `Core VUIR inspection succeeded offline. Native artifact generation (${language.outputArtifacts.join(', ')}) delegates to ${language.toolchain} so full language semantics are preserved.`,
  });

  return {
    outputCode:
      `/* Valdevra Toolchain Adapter Dispatch Plan\n` +
      ` * Language: ${language.name} (${language.versions[0]})\n` +
      ` * Target:   ${targetId}\n` +
      ` * Backend:  ${language.backend}\n` +
      ` * Required: ${language.toolchain}\n` +
      ` * Artifact: ${language.outputArtifacts[0]}\n` +
      ` * Symbols:  ${exports.length} detected, ${dependencies.length} imports\n` +
      ` */\n\n${source}`,
    vuir: {
      vuirVersion: '1.0.0',
      sourceFile: fileName,
      language: language.id,
      languageVersion: language.versions[0],
      target: targetId,
      strategy: 'adapter',
      backend: language.backend,
      dependencies,
      exports,
      nodes,
      metadata: {
        preserveSemantics: true,
        loweringNote: `Delegated to ${language.toolchain} to preserve ${language.name} semantics.`,
        nodeCount: countVuirNodes(nodes),
        optimizedPasses: [],
      },
    },
    diagnostics,
    constantsFolded: 0,
    deadCodeRemoved: 0,
  };
}
