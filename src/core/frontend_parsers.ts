/**
 * Valdevra Internal Multi-Language Frontend Parsers (Zero-Dependency).
 *
 * Implements Policy §4: language-specific syntax, comment stripping, parameter
 * typing, sigil/operator rules, and lowering into typed VLIR v1.0 rather than
 * assuming one universal grammar fits every language.
 *
 * Covers all 20 registered Valdevra CPC programming languages for the pure
 * integer function subset (full language type checkers, control flow, memory
 * models, and standard libraries remain honestly tracked in provenance.ts).
 */

import { VLIR_VERSION, countVlirInstructions, type VlirBinaryOp, type VlirFunction, type VlirInstruction, type VlirModule, type VlirParam } from './vlir';

export const SUPPORTED_FRONTEND_LANGUAGES = [
  'typescript',
  'javascript',
  'php',
  'python',
  'java',
  'csharp',
  'go',
  'rust',
  'ruby',
  'kotlin',
  'swift',
  'dart',
  'c',
  'cpp',
  'scala',
  'elixir',
  'erlang',
  'lua',
  'perl',
  'r',
] as const;

export type SupportedFrontendLang = (typeof SUPPORTED_FRONTEND_LANGUAGES)[number];

export interface MultiLangLowerResult {
  ok: boolean;
  language: string;
  vlir: VlirModule;
  loweredCount: number;
  skippedDeclarations: string[];
}

function stripCStyleComments(src: string): string {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, (seg) => seg.replace(/[^\n]/g, ' '))
    .replace(/\/\/[^\n]*/g, '');
}

function stripHashComments(src: string): string {
  return src.replace(/#[^\n]*/g, '');
}

function stripDashComments(src: string): string {
  return src.replace(/--[^\n]*/g, '');
}

function stripPercentComments(src: string): string {
  return src.replace(/%[^\n]*/g, '');
}

function parseArithmeticExpr(
  expr: string,
  params: Map<string, VlirParam>,
  instructions: VlirInstruction[],
  nextId: () => string,
  options?: { intDivOp?: 'div_s' | 'trunc'; stripDollarSigil?: boolean; allowKeywordDivRem?: boolean }
): string | null {
  const intDivOp = options?.intDivOp ?? 'div_s';
  const stripDollarSigil = options?.stripDollarSigil ?? false;
  const allowKeywordDivRem = options?.allowKeywordDivRem ?? false;

  const tokens: Array<{ type: 'num' | 'id' | 'op' | 'lparen' | 'rparen'; value: string }> = [];
  let i = 0;
  while (i < expr.length) {
    const ch = expr[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (/[0-9]/.test(ch)) {
      let j = i;
      while (j < expr.length && /[0-9_]/.test(expr[j])) j++;
      if (expr[j] === '.') return null;
      tokens.push({ type: 'num', value: expr.slice(i, j).replace(/_/g, '') });
      i = j;
      continue;
    }
    if (stripDollarSigil && ch === '$' && /[A-Za-z_]/.test(expr[i + 1] ?? '')) {
      let j = i + 1;
      while (j < expr.length && /[A-Za-z0-9_]/.test(expr[j])) j++;
      tokens.push({ type: 'id', value: expr.slice(i + 1, j) });
      i = j;
      continue;
    }
    if (/[A-Za-z_$]/.test(ch)) {
      let j = i;
      while (j < expr.length && /[A-Za-z0-9_$]/.test(expr[j])) j++;
      const word = expr.slice(i, j);
      if (allowKeywordDivRem && word === 'div') {
        tokens.push({ type: 'op', value: '/' });
      } else if (allowKeywordDivRem && word === 'rem') {
        tokens.push({ type: 'op', value: '%' });
      } else {
        tokens.push({ type: 'id', value: word });
      }
      i = j;
      continue;
    }
    if (intDivOp === 'trunc' && ch === '/' && expr[i + 1] === '/') {
      tokens.push({ type: 'op', value: '/' });
      i += 2;
      continue;
    }
    if (ch === '+' || ch === '-' || ch === '*' || ch === '/' || ch === '%' || ch === '&' || ch === '|' || ch === '^') {
      tokens.push({ type: 'op', value: ch });
      i++;
      continue;
    }
    if (ch === '(') {
      tokens.push({ type: 'lparen', value: ch });
      i++;
      continue;
    }
    if (ch === ')') {
      tokens.push({ type: 'rparen', value: ch });
      i++;
      continue;
    }
    return null;
  }
  if (tokens.length === 0) return null;
  let pos = 0;

  const parseBitwise = (): string | null => {
    let left = parseAddSub();
    if (!left) return null;
    while (pos < tokens.length && tokens[pos].type === 'op' && (tokens[pos].value === '&' || tokens[pos].value === '|' || tokens[pos].value === '^')) {
      const op = tokens[pos++].value;
      const right = parseAddSub();
      if (!right) return null;
      const dest = nextId();
      const kind: VlirBinaryOp = op === '&' ? 'and' : op === '|' ? 'or' : 'xor';
      instructions.push({ op: 'bin', dest, type: 'i32', kind, lhs: left, rhs: right });
      left = dest;
    }
    return left;
  };

  const parseAddSub = (): string | null => {
    let left = parseMulDiv();
    if (!left) return null;
    while (pos < tokens.length && tokens[pos].type === 'op' && (tokens[pos].value === '+' || tokens[pos].value === '-')) {
      const op = tokens[pos++].value;
      const right = parseMulDiv();
      if (!right) return null;
      const dest = nextId();
      instructions.push({ op: 'bin', dest, type: 'i32', kind: op === '+' ? 'add' : 'sub', lhs: left, rhs: right });
      left = dest;
    }
    return left;
  };

  const parseMulDiv = (): string | null => {
    let left = parseUnary();
    if (!left) return null;
    while (pos < tokens.length && tokens[pos].type === 'op' && (tokens[pos].value === '*' || tokens[pos].value === '/' || tokens[pos].value === '%')) {
      const op = tokens[pos++].value;
      const right = parseUnary();
      if (!right) return null;
      const dest = nextId();
      const kind: VlirBinaryOp = op === '*' ? 'mul' : op === '/' ? 'div_s' : 'rem_s';
      instructions.push({ op: 'bin', dest, type: 'i32', kind, lhs: left, rhs: right });
      left = dest;
    }
    return left;
  };

  const parseUnary = (): string | null => {
    if (pos < tokens.length && tokens[pos].type === 'op' && tokens[pos].value === '-') {
      pos++;
      if (pos < tokens.length && tokens[pos].type === 'num') {
        const val = -Number(tokens[pos++].value);
        if (!Number.isSafeInteger(val) || val < -2147483648 || val > 2147483647) return null;
        const dest = nextId();
        instructions.push({ op: 'const', dest, type: 'i32', value: val | 0 });
        return dest;
      }
      const operand = parseUnary();
      if (!operand) return null;
      const dest = nextId();
      instructions.push({ op: 'neg', dest, type: 'i32', operand });
      return dest;
    }
    return parsePrimary();
  };

  const parsePrimary = (): string | null => {
    const tok = tokens[pos];
    if (!tok) return null;
    if (tok.type === 'num') {
      pos++;
      const val = Number(tok.value);
      if (!Number.isSafeInteger(val) || val < -2147483648 || val > 2147483647) return null;
      const dest = nextId();
      instructions.push({ op: 'const', dest, type: 'i32', value: val | 0 });
      return dest;
    }
    if (tok.type === 'id') {
      pos++;
      const p = params.get(tok.value);
      if (!p) return null;
      return `%arg${p.index}`;
    }
    if (tok.type === 'lparen') {
      pos++;
      const inner = parseBitwise();
      if (!inner || !tokens[pos] || tokens[pos].type !== 'rparen') return null;
      pos++;
      return inner;
    }
    return null;
  };

  const out = parseBitwise();
  if (!out || pos !== tokens.length) return null;
  return out;
}

function buildVlirFunction(
  name: string,
  paramNames: string[],
  bodyExpr: string,
  exported: boolean,
  options?: { intDivOp?: 'div_s' | 'trunc'; stripDollarSigil?: boolean; allowKeywordDivRem?: boolean }
): VlirFunction | null {
  const params: VlirParam[] = paramNames.map((p, idx) => ({ name: p, type: 'i32', index: idx }));
  const paramMap = new Map(params.map((p) => [p.name, p]));
  const instructions: VlirInstruction[] = params.map((p) => ({
    op: 'param',
    dest: `%arg${p.index}`,
    type: 'i32',
    index: p.index,
    name: p.name,
  }));
  let temp = 0;
  const res = parseArithmeticExpr(bodyExpr, paramMap, instructions, () => `%t${temp++}`, options);
  if (!res) return null;
  instructions.push({ op: 'ret', value: res });
  return {
    name,
    params,
    returnType: 'i32',
    exported,
    blocks: [{ label: 'entry', instructions }],
  };
}

function splitParams(raw: string): string[] {
  const trimmed = raw.trim();
  return trimmed ? trimmed.split(',') : [];
}

/**
 * Parses language-specific source code directly into typed VLIR v1.0 using
 * dedicated per-language grammar rules (comment syntax, parameter types,
 * sigils, return syntax, and explicit skipped declaration reporting).
 */
export function parseLanguageToVlir(params: {
  languageId: string;
  fileName: string;
  source: string;
}): MultiLangLowerResult {
  const lang = params.languageId.toLowerCase();
  const functions: VlirFunction[] = [];
  const skipped: string[] = [];

  if (lang === 'rust') {
    const clean = stripCStyleComments(params.source);
    const fnRe = /(?:^|\n)\s*(pub\s+)?fn\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*->\s*(?:i32|isize)\s*\{\s*(?:return\s+)?([^;{}]+?)\s*;?\s*\}/g;
    let m: RegExpExecArray | null;
    while ((m = fnRe.exec(clean)) !== null) {
      const pNames: string[] = [];
      let ok = true;
      for (const p of splitParams(m[3])) {
        const pm = p.trim().match(/^(?:mut\s+)?([A-Za-z_]\w*)\s*:\s*(?:i32|isize)$/);
        if (!pm) { ok = false; break; }
        pNames.push(pm[1]);
      }
      const fn = ok ? buildVlirFunction(m[2], pNames, m[4], Boolean(m[1])) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[2]);
    }
  } else if (lang === 'go') {
    const clean = stripCStyleComments(params.source);
    const fnRe = /(?:^|\n)\s*func\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:int32|int)\s*\{\s*return\s+([^;\n{}]+)\s*;?\s*\}/g;
    let m: RegExpExecArray | null;
    while ((m = fnRe.exec(clean)) !== null) {
      const pNames: string[] = [];
      let ok = true;
      for (const p of splitParams(m[2])) {
        const pm = p.trim().match(/^([A-Za-z_]\w*)(?:\s+(?:int32|int))?$/);
        if (!pm) { ok = false; break; }
        pNames.push(pm[1]);
      }
      const fn = ok ? buildVlirFunction(m[1], pNames, m[3], /^[A-Z]/.test(m[1]) || m[1] === 'main') : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
  } else if (lang === 'python') {
    const clean = stripHashComments(params.source);
    const fnRe = /(?:^|\n)def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)(?:\s*->\s*int)?\s*:\s*\n[ \t]+return\s+([^\n]+)/g;
    let m: RegExpExecArray | null;
    while ((m = fnRe.exec(clean)) !== null) {
      const pNames: string[] = [];
      let ok = true;
      for (const p of splitParams(m[2])) {
        const pm = p.trim().match(/^([A-Za-z_]\w*)(?:\s*:\s*int)?$/);
        if (!pm) { ok = false; break; }
        pNames.push(pm[1]);
      }
      const fn = ok ? buildVlirFunction(m[1], pNames, m[3].trim(), !m[1].startsWith('_'), { intDivOp: 'trunc' }) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
  } else if (lang === 'c' || lang === 'cpp') {
    const clean = stripCStyleComments(params.source);
    const fnRe = /(?:^|\n)\s*(?:static\s+)?(?:inline\s+)?(?:int32_t|int)\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*\{\s*return\s+([^;{}]+);\s*\}/g;
    let m: RegExpExecArray | null;
    while ((m = fnRe.exec(clean)) !== null) {
      const raw = m[2].trim();
      const pRaw = !raw || raw === 'void' ? [] : raw.split(',');
      const pNames: string[] = [];
      let ok = true;
      for (const p of pRaw) {
        const pm = p.trim().match(/^(?:const\s+)?(?:int32_t|int)\s+([A-Za-z_]\w*)$/);
        if (!pm) { ok = false; break; }
        pNames.push(pm[1]);
      }
      const fn = ok ? buildVlirFunction(m[1], pNames, m[3], true) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
  } else if (lang === 'csharp') {
    const clean = stripCStyleComments(params.source);
    const fnRe = /(?:public|private|internal)?\s*(?:static\s+)?int\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:\{\s*return\s+([^;{}]+);\s*\}|=>\s*([^;\n]+);)/g;
    let m: RegExpExecArray | null;
    while ((m = fnRe.exec(clean)) !== null) {
      const pNames: string[] = [];
      let ok = true;
      for (const p of splitParams(m[2])) {
        const pm = p.trim().match(/^int\s+([A-Za-z_]\w*)$/);
        if (!pm) { ok = false; break; }
        pNames.push(pm[1]);
      }
      const expr = (m[3] ?? m[4] ?? '').trim();
      const fn = ok ? buildVlirFunction(m[1], pNames, expr, true) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
  } else if (lang === 'java') {
    const clean = stripCStyleComments(params.source);
    const fnRe = /(?:public|private|protected)?\s*(?:static\s+)?int\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*\{\s*return\s+([^;{}]+);\s*\}/g;
    let m: RegExpExecArray | null;
    while ((m = fnRe.exec(clean)) !== null) {
      const pNames: string[] = [];
      let ok = true;
      for (const p of splitParams(m[2])) {
        const pm = p.trim().match(/^(?:final\s+)?int\s+([A-Za-z_]\w*)$/);
        if (!pm) { ok = false; break; }
        pNames.push(pm[1]);
      }
      const fn = ok ? buildVlirFunction(m[1], pNames, m[3].trim(), true) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
  } else if (lang === 'kotlin') {
    const clean = stripCStyleComments(params.source);
    const fnRe = /(?:^|\n)\s*(?:public\s+|private\s+)?fun\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*:\s*Int\s*(?:\{\s*return\s+([^;\n{}]+?)\s*;?\s*\}|=\s*([^\n;{}]+))/g;
    let m: RegExpExecArray | null;
    while ((m = fnRe.exec(clean)) !== null) {
      const pNames: string[] = [];
      let ok = true;
      for (const p of splitParams(m[2])) {
        const pm = p.trim().match(/^([A-Za-z_]\w*)\s*:\s*Int$/);
        if (!pm) { ok = false; break; }
        pNames.push(pm[1]);
      }
      const expr = (m[3] ?? m[4] ?? '').trim();
      const fn = ok ? buildVlirFunction(m[1], pNames, expr, true) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
  } else if (lang === 'swift') {
    const clean = stripCStyleComments(params.source);
    const fnRe = /(?:^|\n)\s*(?:public\s+|private\s+|internal\s+)?func\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*->\s*Int(?:32)?\s*\{\s*(?:return\s+)?([^;\n{}]+?)\s*;?\s*\}/g;
    let m: RegExpExecArray | null;
    while ((m = fnRe.exec(clean)) !== null) {
      const pNames: string[] = [];
      let ok = true;
      for (const p of splitParams(m[2])) {
        const pm = p.trim().match(/^(?:_\s+)?([A-Za-z_]\w*)\s*:\s*Int(?:32)?$/);
        if (!pm) { ok = false; break; }
        pNames.push(pm[1]);
      }
      const fn = ok ? buildVlirFunction(m[1], pNames, m[3].trim(), true) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
  } else if (lang === 'dart') {
    const clean = stripCStyleComments(params.source);
    const fnRe = /(?:^|\n)\s*int\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:\{\s*return\s+([^;{}]+);\s*\}|=>\s*([^;\n]+);)/g;
    let m: RegExpExecArray | null;
    while ((m = fnRe.exec(clean)) !== null) {
      const pNames: string[] = [];
      let ok = true;
      for (const p of splitParams(m[2])) {
        const pm = p.trim().match(/^int\s+([A-Za-z_]\w*)$/);
        if (!pm) { ok = false; break; }
        pNames.push(pm[1]);
      }
      const expr = (m[3] ?? m[4] ?? '').trim();
      const fn = ok ? buildVlirFunction(m[1], pNames, expr, !m[1].startsWith('_')) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
  } else if (lang === 'php') {
    const clean = stripHashComments(stripCStyleComments(params.source.replace(/<\?php\b/gi, '').replace(/\?>/g, '')));
    const fnRe = /(?:public\s+|private\s+|protected\s+)?(?:static\s+)?function\s+([A-Za-z_]\w*)\s*\(([^)]*)\)(?:\s*:\s*int)?\s*\{\s*return\s+([^;{}]+);\s*\}/g;
    let m: RegExpExecArray | null;
    while ((m = fnRe.exec(clean)) !== null) {
      const pNames: string[] = [];
      let ok = true;
      for (const p of splitParams(m[2])) {
        const pm = p.trim().match(/^(?:int\s+)?\$([A-Za-z_]\w*)$/);
        if (!pm) { ok = false; break; }
        pNames.push(pm[1]);
      }
      const fn = ok ? buildVlirFunction(m[1], pNames, m[3].trim(), true, { stripDollarSigil: true }) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
  } else if (lang === 'ruby') {
    const clean = stripHashComments(params.source);
    const fnRe = /(?:^|\n)[ \t]*def\s+([A-Za-z_]\w*)(?:\s*\(([^)]*)\))?[ \t]*\n[ \t]*(?:return\s+)?([^\n]+)\n[ \t]*end\b/g;
    let m: RegExpExecArray | null;
    while ((m = fnRe.exec(clean)) !== null) {
      const pNames: string[] = [];
      let ok = true;
      for (const p of splitParams(m[2] ?? '')) {
        const pm = p.trim().match(/^([A-Za-z_]\w*)$/);
        if (!pm) { ok = false; break; }
        pNames.push(pm[1]);
      }
      const fn = ok ? buildVlirFunction(m[1], pNames, m[3].trim(), true) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
  } else if (lang === 'scala') {
    const clean = stripCStyleComments(params.source);
    const fnRe = /(?:^|\n)\s*def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*:\s*Int\s*=\s*(?:\{\s*(?:return\s+)?([^;\n{}]+?)\s*;?\s*\}|([^\n;{}]+))/g;
    let m: RegExpExecArray | null;
    while ((m = fnRe.exec(clean)) !== null) {
      const pNames: string[] = [];
      let ok = true;
      for (const p of splitParams(m[2])) {
        const pm = p.trim().match(/^([A-Za-z_]\w*)\s*:\s*Int$/);
        if (!pm) { ok = false; break; }
        pNames.push(pm[1]);
      }
      const expr = (m[3] ?? m[4] ?? '').trim();
      const fn = ok ? buildVlirFunction(m[1], pNames, expr, true) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
  } else if (lang === 'elixir') {
    const clean = stripHashComments(params.source);
    const fnRe = /(?:^|\n)[ \t]*def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)(?:\s*,\s*do:\s*([^\n]+)|\s+do[ \t]*\n[ \t]*([^\n]+)\n[ \t]*end\b)/g;
    let m: RegExpExecArray | null;
    while ((m = fnRe.exec(clean)) !== null) {
      const pNames: string[] = [];
      let ok = true;
      for (const p of splitParams(m[2])) {
        const pm = p.trim().match(/^([A-Za-z_]\w*)$/);
        if (!pm) { ok = false; break; }
        pNames.push(pm[1]);
      }
      const expr = (m[3] ?? m[4] ?? '').trim();
      const fn = ok ? buildVlirFunction(m[1], pNames, expr, true) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
  } else if (lang === 'erlang') {
    const clean = stripPercentComments(params.source);
    const fnRe = /(?:^|\n)[ \t]*([a-z][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*->\s*([^.]+)\./g;
    let m: RegExpExecArray | null;
    while ((m = fnRe.exec(clean)) !== null) {
      const pNames: string[] = [];
      let ok = true;
      for (const p of splitParams(m[2])) {
        const pm = p.trim().match(/^([A-Z_][A-Za-z0-9_]*)$/);
        if (!pm) { ok = false; break; }
        pNames.push(pm[1]);
      }
      const fn = ok ? buildVlirFunction(m[1], pNames, m[3].trim(), true, { allowKeywordDivRem: true }) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
  } else if (lang === 'lua') {
    const clean = stripDashComments(params.source);
    const fnRe = /(?:^|\n)[ \t]*(local\s+)?function\s+([A-Za-z_]\w*)\s*\(([^)]*)\)[ \t]*\n[ \t]*return\s+([^\n]+)\n[ \t]*end\b/g;
    let m: RegExpExecArray | null;
    while ((m = fnRe.exec(clean)) !== null) {
      const pNames: string[] = [];
      let ok = true;
      for (const p of splitParams(m[3])) {
        const pm = p.trim().match(/^([A-Za-z_]\w*)$/);
        if (!pm) { ok = false; break; }
        pNames.push(pm[1]);
      }
      const fn = ok ? buildVlirFunction(m[2], pNames, m[4].trim(), !m[1], { intDivOp: 'trunc' }) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[2]);
    }
  } else if (lang === 'perl') {
    const clean = stripHashComments(params.source);
    const fnRe = /(?:^|\n)[ \t]*sub\s+([A-Za-z_]\w*)\s*\{\s*(?:my\s*\(([^)]*)\)\s*=\s*@_\s*;\s*)?return\s+([^;{}]+);\s*\}/g;
    let m: RegExpExecArray | null;
    while ((m = fnRe.exec(clean)) !== null) {
      const pNames: string[] = [];
      let ok = true;
      for (const p of splitParams(m[2] ?? '')) {
        const pm = p.trim().match(/^\$([A-Za-z_]\w*)$/);
        if (!pm) { ok = false; break; }
        pNames.push(pm[1]);
      }
      const fn = ok ? buildVlirFunction(m[1], pNames, m[3].trim(), true, { stripDollarSigil: true }) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
  } else if (lang === 'r') {
    const clean = stripHashComments(params.source);
    const fnRe = /(?:^|\n)[ \t]*([A-Za-z_.][A-Za-z0-9_.]*)\s*(?:<-|=)\s*function\s*\(([^)]*)\)\s*(?:\{\s*(?:return\s*\(([^)]+)\)|([^\n{}]+))\s*\}|([^\n]+))/g;
    let m: RegExpExecArray | null;
    while ((m = fnRe.exec(clean)) !== null) {
      const pNames: string[] = [];
      let ok = true;
      for (const p of splitParams(m[2])) {
        const pm = p.trim().match(/^([A-Za-z_]\w*)$/);
        if (!pm) { ok = false; break; }
        pNames.push(pm[1]);
      }
      const expr = (m[3] ?? m[4] ?? m[5] ?? '').trim();
      const fn = ok ? buildVlirFunction(m[1], pNames, expr, true) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
  } else {
    // TypeScript / JavaScript dedicated parser
    const clean = stripCStyleComments(params.source);
    const fnRe = /(?:^|\n)\s*(export\s+)?function\s+([A-Za-z_$]\w*)\s*\(([^)]*)\)(?:\s*:\s*(?:number|i32))?\s*\{\s*return\s+([^;{}]+);\s*\}/g;
    let m: RegExpExecArray | null;
    while ((m = fnRe.exec(clean)) !== null) {
      const pNames: string[] = [];
      let ok = true;
      for (const p of splitParams(m[3])) {
        const pm = p.trim().match(/^([A-Za-z_$]\w*)(?:\s*:\s*(?:number|i32))?$/);
        if (!pm) { ok = false; break; }
        pNames.push(pm[1]);
      }
      const fn = ok ? buildVlirFunction(m[2], pNames, m[4], Boolean(m[1])) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[2]);
    }
  }

  const vlir: VlirModule = {
    vlirVersion: VLIR_VERSION,
    sourceFile: params.fileName,
    language: lang,
    originVuirVersion: '1.0.0',
    functions,
    skippedDeclarations: skipped,
    optimizationPasses: [],
    metadata: {
      owner: 'Valdevra Studio',
      thirdPartyDependencies: 0,
      functionCount: functions.length,
      instructionCount: 0,
    },
  };
  vlir.metadata.instructionCount = countVlirInstructions(vlir);

  return {
    ok: functions.length > 0,
    language: lang,
    vlir,
    loweredCount: functions.length,
    skippedDeclarations: skipped,
  };
}
