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

import {
  VLIR_VERSION,
  countVlirInstructions,
  type VlirBasicBlock,
  type VlirBinaryOp,
  type VlirFunction,
  type VlirInstruction,
  type VlirModule,
  type VlirParam,
} from './vlir';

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
  let out = '';
  let i = 0;
  let inStr: string | null = null;
  while (i < src.length) {
    const ch = src[i];
    const next = src[i + 1];
    if (inStr) {
      out += ch;
      if (ch === '\\' && i + 1 < src.length) {
        out += src[i + 1];
        i += 2;
        continue;
      }
      if (ch === inStr) inStr = null;
      i++;
      continue;
    }
    if (ch === '"' || ch === "'") {
      inStr = ch;
      out += ch;
      i++;
      continue;
    }
    if (ch === '/' && next === '/') {
      while (i < src.length && src[i] !== '\n') i++;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < src.length && !(src[i] === '*' && src[i + 1] === '/')) {
        if (src[i] === '\n') out += '\n';
        else out += ' ';
        i++;
      }
      i += 2;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function unescapeStringLiteral(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === '\\' && i + 1 < raw.length) {
      const n = raw[++i];
      if (n === 'n') out += '\n';
      else if (n === 't') out += '\t';
      else if (n === 'r') out += '\r';
      else if (n === '0') out += '\0';
      else if (n === '\\') out += '\\';
      else if (n === '"') out += '"';
      else if (n === "'") out += "'";
      else out += n;
    } else {
      out += ch;
    }
  }
  return out;
}

function stripLineComment(src: string, marker: string): string {
  let out = '';
  let i = 0;
  let inStr: string | null = null;
  while (i < src.length) {
    const ch = src[i];
    if (inStr) {
      out += ch;
      if (ch === '\\' && i + 1 < src.length) {
        out += src[i + 1];
        i += 2;
        continue;
      }
      if (ch === inStr) inStr = null;
      i++;
      continue;
    }
    if (ch === '"' || ch === "'") {
      inStr = ch;
      out += ch;
      i++;
      continue;
    }
    if (src.startsWith(marker, i)) {
      while (i < src.length && src[i] !== '\n') i++;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function stripHashComments(src: string): string {
  return stripLineComment(src, '#');
}

function stripDashComments(src: string): string {
  return stripLineComment(src, '--');
}

function stripPercentComments(src: string): string {
  return stripLineComment(src, '%');
}

function parseArithmeticExpr(
  expr: string,
  params: Map<string, VlirParam>,
  instructions: VlirInstruction[],
  nextId: () => string,
  options?: {
    intDivOp?: 'div_s' | 'trunc';
    stripDollarSigil?: boolean;
    allowKeywordDivRem?: boolean;
    locals?: Set<string>;
    arrays?: Set<string>;
    allowParenIndex?: boolean;
    allowLuaNe?: boolean;
    allowRModDiv?: boolean;
    allowDivRemCalls?: boolean;
    indexOffset?: number;
  }
): string | null {
  const intDivOp = options?.intDivOp ?? 'div_s';
  const stripDollarSigil = options?.stripDollarSigil ?? false;
  const allowKeywordDivRem = options?.allowKeywordDivRem ?? false;
  const locals = options?.locals;
  const arrays = options?.arrays;
  const allowLuaNe = options?.allowLuaNe ?? false;
  const allowRModDiv = options?.allowRModDiv ?? false;
  const allowDivRemCalls = options?.allowDivRemCalls ?? false;
  const indexOffset = options?.indexOffset ?? 0;

  const tokens: Array<{ type: 'num' | 'id' | 'op' | 'lparen' | 'rparen' | 'lbracket' | 'rbracket' | 'comma'; value: string }> = [];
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
    const two = expr.slice(i, i + 2);
    const three = expr.slice(i, i + 3);
    if (allowRModDiv && three === '%/%') {
      tokens.push({ type: 'op', value: '/' });
      i += 3;
      continue;
    }
    if (allowRModDiv && two === '%%') {
      tokens.push({ type: 'op', value: '%' });
      i += 2;
      continue;
    }
    if (allowLuaNe && two === '~=') {
      tokens.push({ type: 'op', value: '!=' });
      i += 2;
      continue;
    }
    if (intDivOp === 'trunc' && two === '//') {
      tokens.push({ type: 'op', value: '/' });
      i += 2;
      continue;
    }
    if (two === '<<' || two === '>>' || two === '==' || two === '!=' || two === '<=' || two === '>=') {
      tokens.push({ type: 'op', value: two });
      i += 2;
      continue;
    }
    if (
      ch === '+' || ch === '-' || ch === '*' || ch === '/' || ch === '%' ||
      ch === '&' || ch === '|' || ch === '^' || ch === '<' || ch === '>'
    ) {
      tokens.push({ type: 'op', value: ch });
      i++;
      continue;
    }
    if (ch === ',') {
      tokens.push({ type: 'comma', value: ch });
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
    if (ch === '[') {
      tokens.push({ type: 'lbracket', value: ch });
      i++;
      continue;
    }
    if (ch === ']') {
      tokens.push({ type: 'rbracket', value: ch });
      i++;
      continue;
    }
    return null;
  }
  if (tokens.length === 0) return null;
  let pos = 0;

  const parseBitwise = (): string | null => {
    let left = parseCmp();
    if (!left) return null;
    while (pos < tokens.length && tokens[pos].type === 'op' && (tokens[pos].value === '&' || tokens[pos].value === '|' || tokens[pos].value === '^')) {
      const op = tokens[pos++].value;
      const right = parseCmp();
      if (!right) return null;
      const dest = nextId();
      const kind: VlirBinaryOp = op === '&' ? 'and' : op === '|' ? 'or' : 'xor';
      instructions.push({ op: 'bin', dest, type: 'i32', kind, lhs: left, rhs: right });
      left = dest;
    }
    return left;
  };

  const parseCmp = (): string | null => {
    let left = parseShift();
    if (!left) return null;
    while (
      pos < tokens.length &&
      tokens[pos].type === 'op' &&
      (tokens[pos].value === '==' ||
        tokens[pos].value === '!=' ||
        tokens[pos].value === '<' ||
        tokens[pos].value === '>' ||
        tokens[pos].value === '<=' ||
        tokens[pos].value === '>=')
    ) {
      const op = tokens[pos++].value;
      const right = parseShift();
      if (!right) return null;
      const dest = nextId();
      const kind: VlirBinaryOp =
        op === '==' ? 'eq' : op === '!=' ? 'ne' : op === '<' ? 'lt_s' : op === '>' ? 'gt_s' : op === '<=' ? 'le_s' : 'ge_s';
      instructions.push({ op: 'bin', dest, type: 'i32', kind, lhs: left, rhs: right });
      left = dest;
    }
    return left;
  };

  const parseShift = (): string | null => {
    let left = parseAddSub();
    if (!left) return null;
    while (pos < tokens.length && tokens[pos].type === 'op' && (tokens[pos].value === '<<' || tokens[pos].value === '>>')) {
      const op = tokens[pos++].value;
      const right = parseAddSub();
      if (!right) return null;
      const dest = nextId();
      instructions.push({ op: 'bin', dest, type: 'i32', kind: op === '<<' ? 'shl' : 'shr_s', lhs: left, rhs: right });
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
      // Function call expression: callee(arg1, arg2, ...) or Scala array read: arr(idx)
      if (tokens[pos]?.type === 'lparen') {
        if (options?.allowParenIndex && arrays?.has(tok.value)) {
          pos++;
          const idxReg = parseBitwise();
          if (!idxReg || tokens[pos]?.type !== 'rparen') return null;
          pos++;
          const dest = nextId();
          instructions.push({ op: 'load_elem', dest, type: 'i32', slot: tok.value, index: idxReg });
          return dest;
        }
        pos++;
        const args: string[] = [];
        if (tokens[pos]?.type !== 'rparen') {
          while (true) {
            const arg = parseBitwise();
            if (!arg) return null;
            args.push(arg);
            if (tokens[pos]?.type === 'comma') {
              pos++;
              continue;
            }
            break;
          }
        }
        if (tokens[pos]?.type !== 'rparen') return null;
        pos++;
        if (allowDivRemCalls && args.length === 2 && (tok.value === 'div' || tok.value === 'rem')) {
          const dest = nextId();
          instructions.push({
            op: 'bin',
            dest,
            type: 'i32',
            kind: tok.value === 'div' ? 'div_s' : 'rem_s',
            lhs: args[0],
            rhs: args[1],
          });
          return dest;
        }
        if (tok.value === 'read_i32' && args.length === 0) {
          const dest = nextId();
          instructions.push({ op: 'read_i32', dest });
          return dest;
        }
        const dest = nextId();
        instructions.push({ op: 'call', dest, type: 'i32', callee: tok.value, args });
        return dest;
      }
      // Array index read: arr[expr] (supports 1-based offset for Lua / R)
      if (tokens[pos]?.type === 'lbracket') {
        if (!arrays?.has(tok.value)) return null;
        pos++;
        let idxReg = parseBitwise();
        if (!idxReg || tokens[pos]?.type !== 'rbracket') return null;
        pos++;
        if (indexOffset !== 0) {
          const offReg = nextId();
          instructions.push({ op: 'const', dest: offReg, type: 'i32', value: indexOffset });
          const adjReg = nextId();
          instructions.push({ op: 'bin', dest: adjReg, type: 'i32', kind: 'add', lhs: idxReg, rhs: offReg });
          idxReg = adjReg;
        }
        const dest = nextId();
        instructions.push({ op: 'load_elem', dest, type: 'i32', slot: tok.value, index: idxReg });
        return dest;
      }
      if (locals?.has(tok.value)) {
        const dest = nextId();
        instructions.push({ op: 'load_local', dest, type: 'i32', slot: tok.value });
        return dest;
      }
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
  options?: {
    intDivOp?: 'div_s' | 'trunc';
    stripDollarSigil?: boolean;
    allowKeywordDivRem?: boolean;
    allowLuaNe?: boolean;
    allowRModDiv?: boolean;
    allowDivRemCalls?: boolean;
  }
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

function findMatchingBrace(src: string, openIdx: number): number {
  let depth = 0;
  let inStr: string | null = null;
  for (let i = openIdx; i < src.length; i++) {
    const ch = src[i];
    if (inStr) {
      if (ch === '\\' && i + 1 < src.length) { i++; continue; }
      if (ch === inStr) inStr = null;
      continue;
    }
    if (ch === '"' || ch === "'") { inStr = ch; continue; }
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function findMatchingParen(src: string, openIdx: number): number {
  let depth = 0;
  let inStr: string | null = null;
  for (let i = openIdx; i < src.length; i++) {
    const ch = src[i];
    if (inStr) {
      if (ch === '\\' && i + 1 < src.length) { i++; continue; }
      if (ch === inStr) inStr = null;
      continue;
    }
    if (ch === '"' || ch === "'") { inStr = ch; continue; }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function skipWs(src: string, idx: number): number {
  while (idx < src.length && /\s/.test(src[idx])) idx++;
  return idx;
}

function readConditionAndBlock(src: string, idx: number, allowBareCond: boolean): { cond: string; bodyStart: number; bodyEnd: number; next: number } | null {
  let i = skipWs(src, idx);
  let cond = '';
  if (src[i] === '(') {
    const close = findMatchingParen(src, i);
    if (close === -1) return null;
    cond = src.slice(i + 1, close).trim();
    i = skipWs(src, close + 1);
  } else if (allowBareCond) {
    const braceIdx = src.indexOf('{', i);
    if (braceIdx === -1) return null;
    cond = src.slice(i, braceIdx).trim();
    i = braceIdx;
  } else {
    return null;
  }
  if (!cond || src[i] !== '{') return null;
  const bodyEnd = findMatchingBrace(src, i);
  if (bodyEnd === -1) return null;
  return { cond, bodyStart: i + 1, bodyEnd, next: bodyEnd + 1 };
}

type StructuredDialect =
  | 'c'
  | 'rust'
  | 'go'
  | 'js'
  | 'java'
  | 'csharp'
  | 'kotlin'
  | 'swift'
  | 'dart'
  | 'php'
  | 'scala'
  | 'perl'
  | 'r';

function buildStructuredVlirFunction(
  name: string,
  paramNames: string[],
  body: string,
  exported: boolean,
  dialect: StructuredDialect,
  internString?: (value: string) => string
): VlirFunction | null {
  const params: VlirParam[] = paramNames.map((p, idx) => ({ name: p, type: 'i32', index: idx }));
  const paramMap = new Map(params.map((p) => [p.name, p]));
  const locals = new Set<string>(paramNames);
  const arrays = new Set<string>();
  const loopStack: Array<{ continueLabel: string; breakLabel: string }> = [];
  const blocks: VlirBasicBlock[] = [];
  let temp = 0;
  let blockSeq = 0;
  const nextId = () => `%t${temp++}`;
  const newBlock = (prefix: string): VlirBasicBlock => {
    const b: VlirBasicBlock = { label: `${prefix}_${blockSeq++}`, instructions: [] };
    blocks.push(b);
    return b;
  };
  const isDollar = dialect === 'php' || dialect === 'perl';
  const indexOffset = dialect === 'r' ? -1 : 0;
  const exprOpts = {
    locals,
    arrays,
    stripDollarSigil: isDollar,
    allowParenIndex: dialect === 'scala',
    allowRModDiv: dialect === 'r',
    indexOffset,
  };
  const allowBareCond = dialect === 'rust' || dialect === 'go' || dialect === 'swift';
  const allowImplicitReturn = dialect === 'rust' || dialect === 'kotlin' || dialect === 'swift' || dialect === 'scala' || dialect === 'r';
  const normVar = (raw: string): string => (isDollar && raw.startsWith('$') ? raw.slice(1) : raw);

  const entry: VlirBasicBlock = { label: 'entry', instructions: [] };
  blocks.push(entry);
  for (const p of params) {
    entry.instructions.push({ op: 'param', dest: `%arg${p.index}`, type: 'i32', index: p.index, name: p.name });
    entry.instructions.push({ op: 'store_local', slot: p.name, type: 'i32', value: `%arg${p.index}` });
  }

  let cur: VlirBasicBlock | null = entry;

  const isTerminated = (b: VlirBasicBlock | null): boolean => {
    if (!b || b.instructions.length === 0) return false;
    const op = b.instructions[b.instructions.length - 1].op;
    return op === 'ret' || op === 'br' || op === 'br_if';
  };

  const emitExpr = (raw: string): string | null => {
    if (!cur) return null;
    return parseArithmeticExpr(raw.trim(), paramMap, cur.instructions, nextId, exprOpts);
  };

  const parseSimpleAssignOrDecl = (stmt: string): boolean => {
    if (!cur) return false;

    // Increment / decrement statement: i++, ++i, i--, --i (plus PHP/Perl $i++)
    const incMatch = stmt.match(/^(?:(\+\+|--)(\$?[A-Za-z_]\w*)|(\$?[A-Za-z_]\w*)(\+\+|--))$/);
    if (incMatch) {
      const rawName = incMatch[2] ?? incMatch[3];
      if (isDollar && !rawName.startsWith('$')) return false;
      const varName = normVar(rawName);
      const op = incMatch[1] ?? incMatch[4];
      if (!locals.has(varName)) return false;
      const curReg = nextId();
      const oneReg = nextId();
      const outReg = nextId();
      cur.instructions.push({ op: 'load_local', dest: curReg, type: 'i32', slot: varName });
      cur.instructions.push({ op: 'const', dest: oneReg, type: 'i32', value: 1 });
      cur.instructions.push({ op: 'bin', dest: outReg, type: 'i32', kind: op === '++' ? 'add' : 'sub', lhs: curReg, rhs: oneReg });
      cur.instructions.push({ op: 'store_local', slot: varName, type: 'i32', value: outReg });
      return true;
    }

    // Fixed-size array declarations
    let arrName: string | undefined;
    let arrLen = 0;
    let initItems: string[] | null = null;
    if (dialect === 'c') {
      const mInit = stmt.match(/^(?:const\s+)?(?:int32_t|int)\s+([A-Za-z_]\w*)\s*\[\s*(\d*)\s*\]\s*=\s*\{([^}]*)\}$/);
      const mDecl = stmt.match(/^(?:int32_t|int)\s+([A-Za-z_]\w*)\s*\[\s*(\d+)\s*\]$/);
      if (mInit) {
        arrName = mInit[1];
        initItems = mInit[3].split(',').map((s) => s.trim()).filter(Boolean);
        arrLen = mInit[2] ? Number(mInit[2]) : initItems.length;
      } else if (mDecl) {
        arrName = mDecl[1];
        arrLen = Number(mDecl[2]);
      }
    } else if (dialect === 'rust') {
      const mInit = stmt.match(/^let\s+(?:mut\s+)?([A-Za-z_]\w*)(?:\s*:\s*\[\s*(?:i32|isize)\s*;\s*(\d+)\s*\])?\s*=\s*\[([^\]]*)\]$/);
      if (mInit) {
        arrName = mInit[1];
        initItems = mInit[3].split(',').map((s) => s.trim()).filter(Boolean);
        arrLen = mInit[2] ? Number(mInit[2]) : initItems.length;
      }
    } else if (dialect === 'go') {
      const mInit = stmt.match(/^([A-Za-z_]\w*)\s*:=\s*\[\s*(\d+)\s*\](?:int32|int)\s*\{([^}]*)\}$/);
      const mDecl = stmt.match(/^var\s+([A-Za-z_]\w*)\s*\[\s*(\d+)\s*\](?:int32|int)$/);
      if (mInit) {
        arrName = mInit[1];
        arrLen = Number(mInit[2]);
        initItems = mInit[3].split(',').map((s) => s.trim()).filter(Boolean);
      } else if (mDecl) {
        arrName = mDecl[1];
        arrLen = Number(mDecl[2]);
      }
    } else if (dialect === 'java' || dialect === 'csharp') {
      const mInit =
        stmt.match(/^(?:final\s+)?int\s*\[\s*\]\s*([A-Za-z_]\w*)\s*=\s*(?:new\s+int\s*\[\s*\]\s*)?\{([^}]*)\}$/) ||
        stmt.match(/^(?:final\s+)?int\s+([A-Za-z_]\w*)\s*\[\s*\]\s*=\s*\{([^}]*)\}$/) ||
        (dialect === 'csharp' ? stmt.match(/^(?:int\s*\[\s*\]|var)\s+([A-Za-z_]\w*)\s*=\s*\[([^\]]*)\]$/) : null);
      const mNew = stmt.match(/^(?:final\s+)?(?:int\s*\[\s*\]|var)\s+([A-Za-z_]\w*)\s*=\s*new\s+int\s*\[\s*(\d+)\s*\]$/);
      if (mInit) {
        arrName = mInit[1];
        initItems = mInit[2].split(',').map((s) => s.trim()).filter(Boolean);
        arrLen = initItems.length;
      } else if (mNew) {
        arrName = mNew[1];
        arrLen = Number(mNew[2]);
      }
    } else if (dialect === 'kotlin') {
      const mInit = stmt.match(/^(?:val|var)\s+([A-Za-z_]\w*)(?:\s*:\s*IntArray)?\s*=\s*intArrayOf\s*\(([^)]*)\)$/);
      const mNew = stmt.match(/^(?:val|var)\s+([A-Za-z_]\w*)(?:\s*:\s*IntArray)?\s*=\s*IntArray\s*\(\s*(\d+)\s*\)$/);
      if (mInit) {
        arrName = mInit[1];
        initItems = mInit[2].split(',').map((s) => s.trim()).filter(Boolean);
        arrLen = initItems.length;
      } else if (mNew) {
        arrName = mNew[1];
        arrLen = Number(mNew[2]);
      }
    } else if (dialect === 'swift') {
      const mInit = stmt.match(/^(?:let|var)\s+([A-Za-z_]\w*)(?:\s*:\s*\[\s*Int(?:32)?\s*\])?\s*=\s*\[([^\]]*)\]$/);
      if (mInit) {
        arrName = mInit[1];
        initItems = mInit[2].split(',').map((s) => s.trim()).filter(Boolean);
        arrLen = initItems.length;
      }
    } else if (dialect === 'dart') {
      const mInit = stmt.match(/^(?:final|var|List\s*<\s*int\s*>)\s+([A-Za-z_]\w*)\s*=\s*\[([^\]]*)\]$/);
      if (mInit) {
        arrName = mInit[1];
        initItems = mInit[2].split(',').map((s) => s.trim()).filter(Boolean);
        arrLen = initItems.length;
      }
    } else if (dialect === 'php') {
      const mInit =
        stmt.match(/^\$([A-Za-z_]\w*)\s*=\s*\[([^\]]*)\]$/) ||
        stmt.match(/^\$([A-Za-z_]\w*)\s*=\s*array\s*\(([^)]*)\)$/);
      if (mInit) {
        arrName = mInit[1];
        initItems = mInit[2].split(',').map((s) => s.trim()).filter(Boolean);
        arrLen = initItems.length;
      }
    } else if (dialect === 'perl') {
      const mInit = stmt.match(/^(?:my\s+)?@([A-Za-z_]\w*)\s*=\s*\(([^)]*)\)$/);
      if (mInit) {
        arrName = mInit[1];
        initItems = mInit[2].split(',').map((s) => s.trim()).filter(Boolean);
        arrLen = initItems.length;
      }
    } else if (dialect === 'r') {
      const mInit = stmt.match(/^([A-Za-z_]\w*)\s*(?:<-|=)\s*c\s*\(([^)]*)\)$/);
      if (mInit) {
        arrName = mInit[1];
        initItems = mInit[2].split(',').map((s) => s.trim()).filter(Boolean);
        arrLen = initItems.length;
      }
    } else if (dialect === 'scala') {
      const mInit = stmt.match(/^(?:val|var)\s+([A-Za-z_]\w*)(?:\s*:\s*Array\s*\[\s*Int\s*\])?\s*=\s*Array\s*\(([^)]*)\)$/);
      const mNew = stmt.match(/^(?:val|var)\s+([A-Za-z_]\w*)(?:\s*:\s*Array\s*\[\s*Int\s*\])?\s*=\s*new\s+Array\s*\[\s*Int\s*\]\s*\(\s*(\d+)\s*\)$/);
      if (mInit) {
        arrName = mInit[1];
        initItems = mInit[2].split(',').map((s) => s.trim()).filter(Boolean);
        arrLen = initItems.length;
      } else if (mNew) {
        arrName = mNew[1];
        arrLen = Number(mNew[2]);
      }
    } else {
      const mInit = stmt.match(/^(?:let|const|var)\s+([A-Za-z_$]\w*)(?:\s*:\s*(?:number|i32)\[\])?\s*=\s*\[([^\]]*)\]$/);
      if (mInit) {
        arrName = mInit[1];
        initItems = mInit[2].split(',').map((s) => s.trim()).filter(Boolean);
        arrLen = initItems.length;
      }
    }
    if (arrName !== undefined) {
      if (!Number.isInteger(arrLen) || arrLen < 1 || arrLen > 1024) return false;
      if (initItems && initItems.length > arrLen) return false;
      arrays.add(arrName);
      cur.instructions.push({ op: 'alloca_array', slot: arrName, elemType: 'i32', length: arrLen });
      if (initItems) {
        for (let k = 0; k < initItems.length; k++) {
          const valReg = emitExpr(initItems[k]);
          if (!valReg) return false;
          const idxReg = nextId();
          cur.instructions.push({ op: 'const', dest: idxReg, type: 'i32', value: k });
          cur.instructions.push({ op: 'store_elem', slot: arrName, type: 'i32', index: idxReg, value: valReg });
        }
      }
      return true;
    }

    // Scalar variable declaration
    let declMatch: RegExpMatchArray | null = null;
    if (dialect === 'c') {
      declMatch = stmt.match(/^(?:const\s+)?(?:int32_t|int)\s+([A-Za-z_]\w*)\s*=\s*(.+)$/);
    } else if (dialect === 'rust') {
      declMatch = stmt.match(/^let\s+(?:mut\s+)?([A-Za-z_]\w*)(?:\s*:\s*(?:i32|isize))?\s*=\s*(.+)$/);
    } else if (dialect === 'go') {
      declMatch = stmt.match(/^([A-Za-z_]\w*)\s*:=\s*(.+)$/) || stmt.match(/^var\s+([A-Za-z_]\w*)(?:\s+(?:int32|int))?\s*=\s*(.+)$/);
    } else if (dialect === 'java') {
      declMatch = stmt.match(/^(?:final\s+)?(?:int|var)\s+([A-Za-z_]\w*)\s*=\s*(.+)$/);
    } else if (dialect === 'csharp') {
      declMatch = stmt.match(/^(?:const\s+)?(?:int|var)\s+([A-Za-z_]\w*)\s*=\s*(.+)$/);
    } else if (dialect === 'kotlin' || dialect === 'scala') {
      declMatch = stmt.match(/^(?:val|var)\s+([A-Za-z_]\w*)(?:\s*:\s*Int)?\s*=\s*(.+)$/);
    } else if (dialect === 'swift') {
      declMatch = stmt.match(/^(?:let|var)\s+([A-Za-z_]\w*)(?:\s*:\s*Int(?:32)?)?\s*=\s*(.+)$/);
    } else if (dialect === 'dart') {
      declMatch = stmt.match(/^(?:final|const|var|int)\s+([A-Za-z_]\w*)\s*=\s*(.+)$/);
    } else if (dialect === 'php') {
      // PHP creates or reassigns locals with `$name = expr`
      declMatch = stmt.match(/^\$([A-Za-z_]\w*)\s*=\s*(?!=)(.+)$/);
    } else if (dialect === 'perl') {
      declMatch = stmt.match(/^(?:my\s+)?\$([A-Za-z_]\w*)\s*=\s*(?!=)(.+)$/);
    } else if (dialect === 'r') {
      declMatch = stmt.match(/^([A-Za-z_]\w*)\s*(?:<-|=(?!=))\s*(.+)$/);
    } else {
      declMatch = stmt.match(/^(?:let|const|var)\s+([A-Za-z_$]\w*)(?:\s*:\s*(?:number|i32))?\s*=\s*(.+)$/);
    }
    if (declMatch) {
      const [, varName, rhsExpr] = declMatch;
      const reg = emitExpr(rhsExpr);
      if (!reg) return false;
      locals.add(varName);
      cur.instructions.push({ op: 'store_local', slot: varName, type: 'i32', value: reg });
      return true;
    }

    // Array element compound or simple assignment: arr[idx] (= | += | -= | *= | <-) rhs (Scala `arr(idx)` too)
    const arrAssignMatch =
      stmt.match(/^(\$?[A-Za-z_]\w*)\s*\[([^\]]+)\]\s*(\+=|-=|\*=|<-|=(?!=))\s*(.+)$/) ||
      (dialect === 'scala' ? stmt.match(/^([A-Za-z_]\w*)\s*\(([^)]+)\)\s*(\+=|-=|\*=|=)(?!=)\s*(.+)$/) : null);
    if (arrAssignMatch) {
      const [, rawName, idxExpr, op, rhsExpr] = arrAssignMatch;
      if (isDollar && !rawName.startsWith('$')) return false;
      const name = normVar(rawName);
      if (!arrays.has(name)) return false;
      let idxReg = emitExpr(idxExpr);
      if (!idxReg) return false;
      if (indexOffset !== 0) {
        const offReg = nextId();
        cur.instructions.push({ op: 'const', dest: offReg, type: 'i32', value: indexOffset });
        const adjReg = nextId();
        cur.instructions.push({ op: 'bin', dest: adjReg, type: 'i32', kind: 'add', lhs: idxReg, rhs: offReg });
        idxReg = adjReg;
      }
      const rhsReg = emitExpr(rhsExpr);
      if (!rhsReg) return false;
      if (op === '=' || op === '<-') {
        cur.instructions.push({ op: 'store_elem', slot: name, type: 'i32', index: idxReg, value: rhsReg });
      } else {
        const curReg = nextId();
        cur.instructions.push({ op: 'load_elem', dest: curReg, type: 'i32', slot: name, index: idxReg });
        const outReg = nextId();
        const kind: VlirBinaryOp = op === '+=' ? 'add' : op === '-=' ? 'sub' : 'mul';
        cur.instructions.push({ op: 'bin', dest: outReg, type: 'i32', kind, lhs: curReg, rhs: rhsReg });
        cur.instructions.push({ op: 'store_elem', slot: name, type: 'i32', index: idxReg, value: outReg });
      }
      return true;
    }

    // Scalar compound assignment
    const compMatch = stmt.match(/^(\$?[A-Za-z_]\w*)\s*(\+=|-=|\*=)\s*(.+)$/);
    if (compMatch) {
      const [, rawName, op, rhsExpr] = compMatch;
      if (isDollar && !rawName.startsWith('$')) return false;
      const varName = normVar(rawName);
      if (!locals.has(varName)) return false;
      const rhsReg = emitExpr(rhsExpr);
      if (!rhsReg) return false;
      const curReg = nextId();
      cur.instructions.push({ op: 'load_local', dest: curReg, type: 'i32', slot: varName });
      const outReg = nextId();
      const kind: VlirBinaryOp = op === '+=' ? 'add' : op === '-=' ? 'sub' : 'mul';
      cur.instructions.push({ op: 'bin', dest: outReg, type: 'i32', kind, lhs: curReg, rhs: rhsReg });
      cur.instructions.push({ op: 'store_local', slot: varName, type: 'i32', value: outReg });
      return true;
    }

    // Scalar simple assignment
    const assignMatch = stmt.match(/^(\$?[A-Za-z_]\w*)\s*=\s*(?!=)(.+)$/);
    if (assignMatch) {
      const [, rawName, rhsExpr] = assignMatch;
      if (isDollar && !rawName.startsWith('$')) return false;
      const varName = normVar(rawName);
      if (!locals.has(varName)) return false;
      const reg = emitExpr(rhsExpr);
      if (!reg) return false;
      cur.instructions.push({ op: 'store_local', slot: varName, type: 'i32', value: reg });
      return true;
    }

    return false;
  };

  const parseStmtList = (src: string, allowImplicitTrailingReturn: boolean): boolean => {
    let i = 0;
    while (i < src.length) {
      i = skipWs(src, i);
      if (i >= src.length) break;
      if (src[i] === ';') {
        i++;
        continue;
      }
      if (!cur || isTerminated(cur)) {
        // Ignore dead statements after an unconditional return within the same block
        return true;
      }

      // if / else if / else
      if (/^if\b/.test(src.slice(i)) && !/[A-Za-z0-9_$]/.test(src[i - 1] ?? '')) {
        const parsedIf = readConditionAndBlock(src, i + 2, allowBareCond);
        if (!parsedIf) return false;
        const condReg = emitExpr(parsedIf.cond);
        if (!condReg) return false;

        const thenBlock = newBlock('then');
        const elseBlock = newBlock('else');
        cur.instructions.push({ op: 'br_if', cond: condReg, thenTarget: thenBlock.label, elseTarget: elseBlock.label });

        cur = thenBlock;
        if (!parseStmtList(src.slice(parsedIf.bodyStart, parsedIf.bodyEnd), allowImplicitTrailingReturn)) return false;
        const thenEnd = cur;

        let nextIdx = skipWs(src, parsedIf.next);
        cur = elseBlock;
        if (/^elsif\b/.test(src.slice(nextIdx))) {
          // Perl elsif (...) { ... }
          if (!parseStmtList(`if ${src.slice(nextIdx + 5)}`, allowImplicitTrailingReturn)) return false;
          const elseEnd = cur;
          const needMerge =
            (thenEnd !== null && !isTerminated(thenEnd)) || (elseEnd !== null && !isTerminated(elseEnd));
          if (needMerge) {
            const mergeBlock = newBlock('merge');
            if (thenEnd && !isTerminated(thenEnd)) thenEnd.instructions.push({ op: 'br', target: mergeBlock.label });
            if (elseEnd && !isTerminated(elseEnd)) elseEnd.instructions.push({ op: 'br', target: mergeBlock.label });
            cur = mergeBlock;
          } else {
            cur = null;
          }
          return true;
        }
        if (/^else\b/.test(src.slice(nextIdx))) {
          const afterElse = skipWs(src, nextIdx + 4);
          if (/^if\b/.test(src.slice(afterElse))) {
            // else if (...) { ... } — parse recursively inside elseBlock
            if (!parseStmtList(src.slice(afterElse), allowImplicitTrailingReturn)) return false;
            const elseEnd = cur;
            const needMerge =
              (thenEnd !== null && !isTerminated(thenEnd)) || (elseEnd !== null && !isTerminated(elseEnd));
            if (needMerge) {
              const mergeBlock = newBlock('merge');
              if (thenEnd && !isTerminated(thenEnd)) thenEnd.instructions.push({ op: 'br', target: mergeBlock.label });
              if (elseEnd && !isTerminated(elseEnd)) elseEnd.instructions.push({ op: 'br', target: mergeBlock.label });
              cur = mergeBlock;
            } else {
              cur = null;
            }
            return true;
          }
          if (src[afterElse] !== '{') return false;
          const elseClose = findMatchingBrace(src, afterElse);
          if (elseClose === -1) return false;
          if (!parseStmtList(src.slice(afterElse + 1, elseClose), allowImplicitTrailingReturn)) return false;
          nextIdx = elseClose + 1;
        }
        const elseEnd = cur;
        const needMerge =
          (thenEnd !== null && !isTerminated(thenEnd)) || (elseEnd !== null && !isTerminated(elseEnd));
        if (needMerge) {
          const mergeBlock = newBlock('merge');
          if (thenEnd && !isTerminated(thenEnd)) thenEnd.instructions.push({ op: 'br', target: mergeBlock.label });
          if (elseEnd && !isTerminated(elseEnd)) elseEnd.instructions.push({ op: 'br', target: mergeBlock.label });
          cur = mergeBlock;
        } else {
          cur = null;
        }
        i = nextIdx;
        continue;
      }

      // C-style `for (init; cond; step) { ... }` (and Go `for init; cond; step { ... }`) or `while` / Go `for cond`
      const isWhile = /^while\b/.test(src.slice(i));
      const isFor =
        /^for\b/.test(src.slice(i)) &&
        (dialect === 'c' ||
          dialect === 'js' ||
          dialect === 'go' ||
          dialect === 'java' ||
          dialect === 'csharp' ||
          dialect === 'dart' ||
          dialect === 'php' ||
          dialect === 'perl');
      if (isFor) {
        let j = skipWs(src, i + 3);
        let header = '';
        let afterHeader = j;
        if (src[j] === '(') {
          const closeP = findMatchingParen(src, j);
          if (closeP === -1) return false;
          header = src.slice(j + 1, closeP);
          afterHeader = skipWs(src, closeP + 1);
        } else if (dialect === 'go') {
          const braceIdx = src.indexOf('{', j);
          if (braceIdx === -1) return false;
          header = src.slice(j, braceIdx).trim();
          afterHeader = braceIdx;
        } else {
          return false;
        }
        const parts = header.split(';');
        if (parts.length === 3 && src[afterHeader] === '{') {
          const bodyEnd = findMatchingBrace(src, afterHeader);
          if (bodyEnd === -1) return false;
          const [initStr, condStr, stepStr] = parts.map((p) => p.trim());
          if (initStr && !parseSimpleAssignOrDecl(initStr)) return false;
          const condBlock = newBlock('for_cond');
          const bodyBlock = newBlock('for_body');
          const stepBlock = newBlock('for_step');
          const exitBlock = newBlock('for_exit');
          cur.instructions.push({ op: 'br', target: condBlock.label });

          cur = condBlock;
          if (condStr) {
            const condReg = emitExpr(condStr);
            if (!condReg) return false;
            cur.instructions.push({ op: 'br_if', cond: condReg, thenTarget: bodyBlock.label, elseTarget: exitBlock.label });
          } else {
            cur.instructions.push({ op: 'br', target: bodyBlock.label });
          }

          cur = bodyBlock;
          loopStack.push({ continueLabel: stepBlock.label, breakLabel: exitBlock.label });
          const bodyOk = parseStmtList(src.slice(afterHeader + 1, bodyEnd), false);
          loopStack.pop();
          if (!bodyOk) return false;
          if (cur && !isTerminated(cur)) {
            cur.instructions.push({ op: 'br', target: stepBlock.label });
          }

          cur = stepBlock;
          if (stepStr && !parseSimpleAssignOrDecl(stepStr)) return false;
          cur.instructions.push({ op: 'br', target: condBlock.label });

          cur = exitBlock;
          i = bodyEnd + 1;
          continue;
        }
      }

      if (isWhile || (dialect === 'go' && /^for\b/.test(src.slice(i)))) {
        const kwLen = isWhile ? 5 : 3;
        const parsedLoop = readConditionAndBlock(src, i + kwLen, allowBareCond);
        if (!parsedLoop) return false;
        const condBlock = newBlock('loop_cond');
        const bodyBlock = newBlock('loop_body');
        const exitBlock = newBlock('loop_exit');
        cur.instructions.push({ op: 'br', target: condBlock.label });

        cur = condBlock;
        const condReg = emitExpr(parsedLoop.cond);
        if (!condReg) return false;
        cur.instructions.push({ op: 'br_if', cond: condReg, thenTarget: bodyBlock.label, elseTarget: exitBlock.label });

        cur = bodyBlock;
        loopStack.push({ continueLabel: condBlock.label, breakLabel: exitBlock.label });
        const bodyOk = parseStmtList(src.slice(parsedLoop.bodyStart, parsedLoop.bodyEnd), false);
        loopStack.pop();
        if (!bodyOk) return false;
        if (cur && !isTerminated(cur)) {
          cur.instructions.push({ op: 'br', target: condBlock.label });
        }
        cur = exitBlock;
        i = parsedLoop.next;
        continue;
      }

      // Single statement ending at `;` or `\n` (quote-aware so `;` inside strings is safe)
      let stmtEnd = i;
      let inQuote: string | null = null;
      while (stmtEnd < src.length) {
        const c = src[stmtEnd];
        if (inQuote) {
          if (c === '\\' && stmtEnd + 1 < src.length) {
            stmtEnd += 2;
            continue;
          }
          if (c === inQuote) inQuote = null;
        } else {
          if (c === '"' || (isDollar && c === "'")) inQuote = c;
          else if (c === ';' || c === '\n') break;
        }
        stmtEnd++;
      }
      const delim = src[stmtEnd];
      const stmt = src.slice(i, stmtEnd).trim();
      i = stmtEnd + (stmtEnd < src.length ? 1 : 0);
      if (!stmt) continue;

      // break / continue (Perl `last`/`next`, R `next`)
      if (stmt === 'break' || (dialect === 'perl' && stmt === 'last')) {
        const loop = loopStack[loopStack.length - 1];
        if (!loop) return false;
        cur.instructions.push({ op: 'br', target: loop.breakLabel });
        continue;
      }
      if (stmt === 'continue' || ((dialect === 'perl' || dialect === 'r') && stmt === 'next')) {
        const loop = loopStack[loopStack.length - 1];
        if (!loop) return false;
        cur.instructions.push({ op: 'br', target: loop.continueLabel });
        continue;
      }

      // Stdout output intrinsics (zero-libc SYS_write via .rodata string table)
      if (internString) {
        let strOut: string | null = null;
        let i32Expr: string | null = null;
        let errStrOut: string | null = null;
        if (dialect === 'c') {
          const mEputs = stmt.match(/^eputs\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/);
          const mFprintf = stmt.match(/^fprintf\s*\(\s*stderr\s*,\s*"((?:\\.|[^"\\])*)"\s*\)$/);
          const mPuts = stmt.match(/^puts\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/);
          const mPrintf = stmt.match(/^(?:printf|print_str)\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/);
          const mPrintI = stmt.match(/^print_i32\s*\((.+)\)$/);
          if (mEputs) errStrOut = unescapeStringLiteral(mEputs[1]) + '\n';
          else if (mFprintf) errStrOut = unescapeStringLiteral(mFprintf[1]);
          else if (mPuts) strOut = unescapeStringLiteral(mPuts[1]) + '\n';
          else if (mPrintf) strOut = unescapeStringLiteral(mPrintf[1]);
          else if (mPrintI) i32Expr = mPrintI[1];
        } else if (dialect === 'rust') {
          const mEprintln = stmt.match(/^eprintln!\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/);
          const mEprint = stmt.match(/^eprint!\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/);
          const mPrintln = stmt.match(/^println!\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/);
          const mPrint = stmt.match(/^print!\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/);
          const mPrintlnFmt = stmt.match(/^println!\s*\(\s*"\{\}"\s*,\s*(.+)\)$/);
          if (mEprintln) errStrOut = unescapeStringLiteral(mEprintln[1]) + '\n';
          else if (mEprint) errStrOut = unescapeStringLiteral(mEprint[1]);
          else if (mPrintln) strOut = unescapeStringLiteral(mPrintln[1]) + '\n';
          else if (mPrint) strOut = unescapeStringLiteral(mPrint[1]);
          else if (mPrintlnFmt) i32Expr = mPrintlnFmt[1];
        } else if (dialect === 'go') {
          const mStr = stmt.match(/^(?:fmt\.Println|println)\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/);
          const mExpr = stmt.match(/^(?:fmt\.Println|println)\s*\((.+)\)$/);
          if (mStr) strOut = unescapeStringLiteral(mStr[1]) + '\n';
          else if (mExpr) i32Expr = mExpr[1];
        } else if (dialect === 'java') {
          const mStrLn = stmt.match(/^System\.out\.println\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/);
          const mStr = stmt.match(/^System\.out\.print\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/);
          const mExpr = stmt.match(/^System\.out\.println\s*\((.+)\)$/);
          if (mStrLn) strOut = unescapeStringLiteral(mStrLn[1]) + '\n';
          else if (mStr) strOut = unescapeStringLiteral(mStr[1]);
          else if (mExpr) i32Expr = mExpr[1];
        } else if (dialect === 'csharp') {
          const mStrLn = stmt.match(/^Console\.WriteLine\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/);
          const mStr = stmt.match(/^Console\.Write\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/);
          const mExpr = stmt.match(/^Console\.WriteLine\s*\((.+)\)$/);
          if (mStrLn) strOut = unescapeStringLiteral(mStrLn[1]) + '\n';
          else if (mStr) strOut = unescapeStringLiteral(mStr[1]);
          else if (mExpr) i32Expr = mExpr[1];
        } else if (dialect === 'kotlin' || dialect === 'scala') {
          const mStrLn = stmt.match(/^println\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/);
          const mStr = stmt.match(/^print\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/);
          const mExpr = stmt.match(/^println\s*\((.+)\)$/);
          if (mStrLn) strOut = unescapeStringLiteral(mStrLn[1]) + '\n';
          else if (mStr) strOut = unescapeStringLiteral(mStr[1]);
          else if (mExpr) i32Expr = mExpr[1];
        } else if (dialect === 'swift' || dialect === 'dart') {
          const mStr = stmt.match(/^print\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/);
          const mExpr = stmt.match(/^print\s*\((.+)\)$/);
          if (mStr) strOut = unescapeStringLiteral(mStr[1]) + '\n';
          else if (mExpr) i32Expr = mExpr[1];
        } else if (dialect === 'php' || dialect === 'perl') {
          const kw = dialect === 'php' ? 'echo' : 'print';
          const mDbl = stmt.match(new RegExp(`^${kw}\\s+"((?:\\\\.|[^"\\\\])*)"$`));
          const mSgl = stmt.match(new RegExp(`^${kw}\\s+'((?:\\\\.|[^'\\\\])*)'$`));
          const mExpr = stmt.match(new RegExp(`^${kw}\\s+(.+)$`));
          if (mDbl) strOut = unescapeStringLiteral(mDbl[1]);
          else if (mSgl) strOut = mSgl[1].replace(/\\(['\\])/g, '$1');
          else if (mExpr) i32Expr = mExpr[1];
        } else if (dialect === 'r') {
          const mCat = stmt.match(/^cat\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/);
          const mPrint = stmt.match(/^print\s*\((.+)\)$/);
          if (mCat) strOut = unescapeStringLiteral(mCat[1]);
          else if (mPrint) i32Expr = mPrint[1];
        } else {
          const mErr = stmt.match(/^console\.error\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/);
          const mStr = stmt.match(/^console\.log\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/);
          const mExpr = stmt.match(/^console\.log\s*\((.+)\)$/);
          if (mErr) errStrOut = unescapeStringLiteral(mErr[1]) + '\n';
          else if (mStr) strOut = unescapeStringLiteral(mStr[1]) + '\n';
          else if (mExpr) i32Expr = mExpr[1];
        }
        if (errStrOut !== null) {
          const id = internString(errStrOut);
          cur.instructions.push({ op: 'write_err_str', stringId: id });
          continue;
        }
        if (strOut !== null) {
          const id = internString(strOut);
          cur.instructions.push({ op: 'write_str', stringId: id });
          continue;
        }
        if (i32Expr !== null) {
          const reg = emitExpr(i32Expr);
          if (!reg) return false;
          cur.instructions.push({ op: 'write_i32', value: reg });
          continue;
        }
      }

      // return <expr> (plus R `return(expr)`)
      const retMatch =
        (dialect === 'r' ? stmt.match(/^return\s*\((.+)\)$/) : null) ||
        stmt.match(/^return\s+(.+)$/);
      if (retMatch) {
        const reg = emitExpr(retMatch[1]);
        if (!reg) return false;
        cur.instructions.push({ op: 'ret', value: reg });
        continue;
      }

      // Declaration, array write, ++/--, compound or simple assignment
      if (parseSimpleAssignOrDecl(stmt)) {
        continue;
      }

      // Rust implicit trailing expression return (no semicolon)
      if (allowImplicitTrailingReturn && delim !== ';' && skipWs(src, i) >= src.length) {
        const reg = emitExpr(stmt);
        if (!reg) return false;
        cur.instructions.push({ op: 'ret', value: reg });
        continue;
      }

      return false;
    }
    return true;
  };

  if (!parseStmtList(body, allowImplicitReturn)) return null;
  if (blocks.some((b) => b.instructions.length === 0)) return null;
  if (blocks.some((b) => {
    const last = b.instructions[b.instructions.length - 1];
    return last.op !== 'ret' && last.op !== 'br' && last.op !== 'br_if';
  })) {
    return null;
  }

  return {
    name,
    params,
    returnType: 'i32',
    exported,
    blocks,
  };
}

function scanStructuredBraceFunctions(
  clean: string,
  headerRe: RegExp,
  dialect: StructuredDialect,
  parseParam: (raw: string) => string | null,
  isExported: (m: RegExpExecArray) => boolean,
  seenNames: Set<string>,
  functions: VlirFunction[],
  skipped: string[],
  internString?: (value: string) => string
): void {
  headerRe.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = headerRe.exec(clean)) !== null) {
    const name = m[2];
    if (seenNames.has(name)) continue;
    const openBrace = m.index + m[0].length - 1;
    const closeBrace = findMatchingBrace(clean, openBrace);
    if (closeBrace === -1) continue;
    const body = clean.slice(openBrace + 1, closeBrace);
    const rawParams = m[3].trim();
    const pRaw = dialect === 'c' && (!rawParams || rawParams === 'void') ? [] : splitParams(rawParams);
    const pNames: string[] = [];
    let ok = true;
    for (const p of pRaw) {
      const pn = parseParam(p.trim());
      if (!pn) { ok = false; break; }
      pNames.push(pn);
    }
    seenNames.add(name);
    const fn = ok ? buildStructuredVlirFunction(name, pNames, body, isExported(m), dialect, internString) : null;
    if (fn) functions.push(fn);
    else skipped.push(name);
    headerRe.lastIndex = closeBrace + 1;
  }
}

/**
 * Shared CFG builder for indentation/keyword-block languages (Python, Ruby, Lua,
 * Elixir, Erlang). Keeps each language's grammar parser separate while reusing
 * Valdevra's SSA-lite basic-block construction and array offset handling.
 */
function createCfgEmitter(
  name: string,
  paramNames: string[],
  exported: boolean,
  exprOptsBase: {
    intDivOp?: 'div_s' | 'trunc';
    allowKeywordDivRem?: boolean;
    allowLuaNe?: boolean;
    allowDivRemCalls?: boolean;
    indexOffset?: number;
  }
) {
  const params: VlirParam[] = paramNames.map((p, idx) => ({ name: p, type: 'i32', index: idx }));
  const paramMap = new Map(params.map((p) => [p.name, p]));
  const locals = new Set<string>(paramNames);
  const arrays = new Set<string>();
  const loopStack: Array<{ continueLabel: string; breakLabel: string }> = [];
  const blocks: VlirBasicBlock[] = [];
  let temp = 0;
  let blockSeq = 0;
  const nextId = () => `%t${temp++}`;
  const newBlock = (prefix: string): VlirBasicBlock => {
    const b: VlirBasicBlock = { label: `${prefix}_${blockSeq++}`, instructions: [] };
    blocks.push(b);
    return b;
  };
  const entry: VlirBasicBlock = { label: 'entry', instructions: [] };
  blocks.push(entry);
  for (const p of params) {
    entry.instructions.push({ op: 'param', dest: `%arg${p.index}`, type: 'i32', index: p.index, name: p.name });
    entry.instructions.push({ op: 'store_local', slot: p.name, type: 'i32', value: `%arg${p.index}` });
  }
  const indexOffset = exprOptsBase.indexOffset ?? 0;
  const exprOpts = { ...exprOptsBase, locals, arrays };
  const state: { cur: VlirBasicBlock | null } = { cur: entry };

  const isTerminated = (b: VlirBasicBlock | null): boolean => {
    if (!b || b.instructions.length === 0) return false;
    const op = b.instructions[b.instructions.length - 1].op;
    return op === 'ret' || op === 'br' || op === 'br_if';
  };
  const emitExpr = (raw: string): string | null => {
    if (!state.cur) return null;
    return parseArithmeticExpr(raw.trim(), paramMap, state.cur.instructions, nextId, exprOpts);
  };
  const emitArrayDecl = (arrName: string, items: string[]): boolean => {
    if (!state.cur || items.length < 1 || items.length > 1024) return false;
    arrays.add(arrName);
    state.cur.instructions.push({ op: 'alloca_array', slot: arrName, elemType: 'i32', length: items.length });
    for (let k = 0; k < items.length; k++) {
      const valReg = emitExpr(items[k]);
      if (!valReg) return false;
      const idxReg = nextId();
      state.cur.instructions.push({ op: 'const', dest: idxReg, type: 'i32', value: k });
      state.cur.instructions.push({ op: 'store_elem', slot: arrName, type: 'i32', index: idxReg, value: valReg });
    }
    return true;
  };
  const emitArrayWrite = (arrName: string, idxExpr: string, op: string, rhsExpr: string): boolean => {
    if (!state.cur || !arrays.has(arrName)) return false;
    let idxReg = emitExpr(idxExpr);
    if (!idxReg) return false;
    if (indexOffset !== 0) {
      const offReg = nextId();
      state.cur.instructions.push({ op: 'const', dest: offReg, type: 'i32', value: indexOffset });
      const adjReg = nextId();
      state.cur.instructions.push({ op: 'bin', dest: adjReg, type: 'i32', kind: 'add', lhs: idxReg, rhs: offReg });
      idxReg = adjReg;
    }
    const rhsReg = emitExpr(rhsExpr);
    if (!rhsReg) return false;
    if (op === '=') {
      state.cur.instructions.push({ op: 'store_elem', slot: arrName, type: 'i32', index: idxReg, value: rhsReg });
    } else {
      const curReg = nextId();
      state.cur.instructions.push({ op: 'load_elem', dest: curReg, type: 'i32', slot: arrName, index: idxReg });
      const outReg = nextId();
      const kind: VlirBinaryOp = op === '+=' ? 'add' : op === '-=' ? 'sub' : 'mul';
      state.cur.instructions.push({ op: 'bin', dest: outReg, type: 'i32', kind, lhs: curReg, rhs: rhsReg });
      state.cur.instructions.push({ op: 'store_elem', slot: arrName, type: 'i32', index: idxReg, value: outReg });
    }
    return true;
  };
  const finalize = (): VlirFunction | null => {
    if (blocks.some((b) => b.instructions.length === 0)) return null;
    if (blocks.some((b) => !isTerminated(b))) return null;
    return { name, params, returnType: 'i32', exported, blocks };
  };

  return { locals, arrays, loopStack, blocks, state, nextId, newBlock, isTerminated, emitExpr, emitArrayDecl, emitArrayWrite, finalize };
}

function parsePythonStructuredFunctions(
  clean: string,
  seenNames: Set<string>,
  skipped: string[],
  internString: (value: string) => string
): VlirFunction[] {
  const out: VlirFunction[] = [];
  const lines = clean.split('\n');
  const getIndent = (line: string): number => line.match(/^[ \t]*/)?.[0].replace(/\t/g, '    ').length ?? 0;

  let li = 0;
  while (li < lines.length) {
    const defMatch = lines[li].match(/^([ \t]*)def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)(?:\s*->\s*int)?\s*:[ \t]*$/);
    if (!defMatch) { li++; continue; }
    const baseIndent = getIndent(lines[li]);
    const name = defMatch[2];
    let endLi = li + 1;
    while (endLi < lines.length) {
      const t = lines[endLi].trim();
      if (t !== '' && getIndent(lines[endLi]) <= baseIndent) break;
      endLi++;
    }
    if (seenNames.has(name)) { li = endLi; continue; }
    const pNames: string[] = [];
    let ok = true;
    for (const p of splitParams(defMatch[3])) {
      const pm = p.trim().match(/^([A-Za-z_]\w*)(?:\s*:\s*int)?$/);
      if (!pm) { ok = false; break; }
      pNames.push(pm[1]);
    }
    const bodyLines = lines.slice(li + 1, endLi);
    li = endLi;
    seenNames.add(name);
    if (!ok) { skipped.push(name); continue; }

    const cfg = createCfgEmitter(name, pNames, !name.startsWith('_'), { intDivOp: 'trunc' });
    const parseBlock = (start: number, stop: number): boolean => {
      let idx = start;
      while (idx < stop) {
        if (!bodyLines[idx].trim()) { idx++; continue; }
        if (!cfg.state.cur || cfg.isTerminated(cfg.state.cur)) return true;
        const ind = getIndent(bodyLines[idx]);
        const stmt = bodyLines[idx].trim();

        const collectChild = (): { childStart: number; childEnd: number } => {
          let e = idx + 1;
          while (e < stop) {
            if (bodyLines[e].trim() && getIndent(bodyLines[e]) <= ind) break;
            e++;
          }
          return { childStart: idx + 1, childEnd: e };
        };

        // if / elif / else
        const ifM = stmt.match(/^if\s+(.+):$/);
        if (ifM) {
          const condReg = cfg.emitExpr(ifM[1]);
          if (!condReg) return false;
          const { childStart, childEnd } = collectChild();
          const thenBlock = cfg.newBlock('then');
          const elseBlock = cfg.newBlock('else');
          cfg.state.cur.instructions.push({ op: 'br_if', cond: condReg, thenTarget: thenBlock.label, elseTarget: elseBlock.label });
          cfg.state.cur = thenBlock;
          if (!parseBlock(childStart, childEnd)) return false;
          const thenEnd = cfg.state.cur;
          idx = childEnd;
          while (idx < stop && !bodyLines[idx].trim()) idx++;
          cfg.state.cur = elseBlock;

          const mergeChain = (curElseEnd: VlirBasicBlock | null) => {
            const needMerge =
              (thenEnd !== null && !cfg.isTerminated(thenEnd)) || (curElseEnd !== null && !cfg.isTerminated(curElseEnd));
            if (needMerge) {
              const merge = cfg.newBlock('merge');
              if (thenEnd && !cfg.isTerminated(thenEnd)) thenEnd.instructions.push({ op: 'br', target: merge.label });
              if (curElseEnd && !cfg.isTerminated(curElseEnd)) curElseEnd.instructions.push({ op: 'br', target: merge.label });
              cfg.state.cur = merge;
            } else {
              cfg.state.cur = null;
            }
          };

          if (idx < stop && getIndent(bodyLines[idx]) === ind && /^elif\s+(.+):$/.test(bodyLines[idx].trim())) {
            const origLine = bodyLines[idx];
            bodyLines[idx] = origLine.replace(/elif\s+/, 'if ');
            const okElif = parseBlock(idx, stop);
            bodyLines[idx] = origLine;
            if (!okElif) return false;
            mergeChain(cfg.state.cur);
            return true;
          }
          if (idx < stop && getIndent(bodyLines[idx]) === ind && bodyLines[idx].trim() === 'else:') {
            const elseChild = { childStart: idx + 1, childEnd: idx + 1 };
            let e = idx + 1;
            while (e < stop) {
              if (bodyLines[e].trim() && getIndent(bodyLines[e]) <= ind) break;
              e++;
            }
            elseChild.childEnd = e;
            if (!parseBlock(elseChild.childStart, elseChild.childEnd)) return false;
            idx = elseChild.childEnd;
          }
          mergeChain(cfg.state.cur);
          continue;
        }

        // while cond:
        const whileM = stmt.match(/^while\s+(.+):$/);
        if (whileM) {
          const { childStart, childEnd } = collectChild();
          const condB = cfg.newBlock('loop_cond');
          const bodyB = cfg.newBlock('loop_body');
          const exitB = cfg.newBlock('loop_exit');
          cfg.state.cur.instructions.push({ op: 'br', target: condB.label });
          cfg.state.cur = condB;
          const cReg = cfg.emitExpr(whileM[1]);
          if (!cReg) return false;
          cfg.state.cur.instructions.push({ op: 'br_if', cond: cReg, thenTarget: bodyB.label, elseTarget: exitB.label });
          cfg.state.cur = bodyB;
          cfg.loopStack.push({ continueLabel: condB.label, breakLabel: exitB.label });
          const okBody = parseBlock(childStart, childEnd);
          cfg.loopStack.pop();
          if (!okBody) return false;
          if (cfg.state.cur && !cfg.isTerminated(cfg.state.cur)) cfg.state.cur.instructions.push({ op: 'br', target: condB.label });
          cfg.state.cur = exitB;
          idx = childEnd;
          continue;
        }

        // for i in range(stop) / range(start, stop):
        const forM = stmt.match(/^for\s+([A-Za-z_]\w*)\s+in\s+range\s*\(([^)]+)\)\s*:$/);
        if (forM) {
          const loopVar = forM[1];
          const rangeArgs = forM[2].split(',').map((s) => s.trim()).filter(Boolean);
          if (rangeArgs.length < 1 || rangeArgs.length > 2) return false;
          const startReg = rangeArgs.length === 2 ? cfg.emitExpr(rangeArgs[0]) : (() => {
            const r = cfg.nextId();
            cfg.state.cur!.instructions.push({ op: 'const', dest: r, type: 'i32', value: 0 });
            return r;
          })();
          const stopReg = cfg.emitExpr(rangeArgs.length === 2 ? rangeArgs[1] : rangeArgs[0]);
          if (!startReg || !stopReg) return false;
          cfg.locals.add(loopVar);
          cfg.state.cur.instructions.push({ op: 'store_local', slot: loopVar, type: 'i32', value: startReg });
          const stopSlot = `__py_stop_${cfg.nextId().slice(1)}`;
          cfg.state.cur.instructions.push({ op: 'store_local', slot: stopSlot, type: 'i32', value: stopReg });

          const { childStart, childEnd } = collectChild();
          const condB = cfg.newBlock('for_cond');
          const bodyB = cfg.newBlock('for_body');
          const stepB = cfg.newBlock('for_step');
          const exitB = cfg.newBlock('for_exit');
          cfg.state.cur.instructions.push({ op: 'br', target: condB.label });

          cfg.state.cur = condB;
          const iv = cfg.nextId();
          const sv = cfg.nextId();
          const cmp = cfg.nextId();
          cfg.state.cur.instructions.push({ op: 'load_local', dest: iv, type: 'i32', slot: loopVar });
          cfg.state.cur.instructions.push({ op: 'load_local', dest: sv, type: 'i32', slot: stopSlot });
          cfg.state.cur.instructions.push({ op: 'bin', dest: cmp, type: 'i32', kind: 'lt_s', lhs: iv, rhs: sv });
          cfg.state.cur.instructions.push({ op: 'br_if', cond: cmp, thenTarget: bodyB.label, elseTarget: exitB.label });

          cfg.state.cur = bodyB;
          cfg.loopStack.push({ continueLabel: stepB.label, breakLabel: exitB.label });
          const okBody = parseBlock(childStart, childEnd);
          cfg.loopStack.pop();
          if (!okBody) return false;
          if (cfg.state.cur && !cfg.isTerminated(cfg.state.cur)) cfg.state.cur.instructions.push({ op: 'br', target: stepB.label });

          cfg.state.cur = stepB;
          const curI = cfg.nextId();
          const oneR = cfg.nextId();
          const nxtI = cfg.nextId();
          cfg.state.cur.instructions.push({ op: 'load_local', dest: curI, type: 'i32', slot: loopVar });
          cfg.state.cur.instructions.push({ op: 'const', dest: oneR, type: 'i32', value: 1 });
          cfg.state.cur.instructions.push({ op: 'bin', dest: nxtI, type: 'i32', kind: 'add', lhs: curI, rhs: oneR });
          cfg.state.cur.instructions.push({ op: 'store_local', slot: loopVar, type: 'i32', value: nxtI });
          cfg.state.cur.instructions.push({ op: 'br', target: condB.label });

          cfg.state.cur = exitB;
          idx = childEnd;
          continue;
        }

        idx++;
        if (stmt === 'pass') continue;
        if (stmt === 'break') {
          const loop = cfg.loopStack[cfg.loopStack.length - 1];
          if (!loop) return false;
          cfg.state.cur.instructions.push({ op: 'br', target: loop.breakLabel });
          continue;
        }
        if (stmt === 'continue') {
          const loop = cfg.loopStack[cfg.loopStack.length - 1];
          if (!loop) return false;
          cfg.state.cur.instructions.push({ op: 'br', target: loop.continueLabel });
          continue;
        }
        const printStrM = stmt.match(/^print\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/) || stmt.match(/^print\s*\(\s*'((?:\\.|[^'\\])*)'\s*\)$/);
        if (printStrM) {
          cfg.state.cur.instructions.push({ op: 'write_str', stringId: internString(unescapeStringLiteral(printStrM[1]) + '\n') });
          continue;
        }
        const printExprM = stmt.match(/^print\s*\((.+)\)$/);
        if (printExprM) {
          const reg = cfg.emitExpr(printExprM[1]);
          if (!reg) return false;
          cfg.state.cur.instructions.push({ op: 'write_i32', value: reg });
          continue;
        }
        const retM = stmt.match(/^return\s+(.+)$/);
        if (retM) {
          const reg = cfg.emitExpr(retM[1]);
          if (!reg) return false;
          cfg.state.cur.instructions.push({ op: 'ret', value: reg });
          continue;
        }
        const arrDeclM = stmt.match(/^([A-Za-z_]\w*)\s*=\s*\[([^\]]*)\]$/);
        if (arrDeclM) {
          if (!cfg.emitArrayDecl(arrDeclM[1], arrDeclM[2].split(',').map((s) => s.trim()).filter(Boolean))) return false;
          continue;
        }
        const arrAssignM = stmt.match(/^([A-Za-z_]\w*)\s*\[([^\]]+)\]\s*(\+=|-=|\*=|=(?!=))\s*(.+)$/);
        if (arrAssignM) {
          if (!cfg.emitArrayWrite(arrAssignM[1], arrAssignM[2], arrAssignM[3], arrAssignM[4])) return false;
          continue;
        }
        const compM = stmt.match(/^([A-Za-z_]\w*)\s*(\+=|-=|\*=)\s*(.+)$/);
        if (compM) {
          if (!cfg.locals.has(compM[1])) return false;
          const rhsReg = cfg.emitExpr(compM[3]);
          if (!rhsReg) return false;
          const curR = cfg.nextId();
          const outR = cfg.nextId();
          cfg.state.cur.instructions.push({ op: 'load_local', dest: curR, type: 'i32', slot: compM[1] });
          cfg.state.cur.instructions.push({
            op: 'bin',
            dest: outR,
            type: 'i32',
            kind: compM[2] === '+=' ? 'add' : compM[2] === '-=' ? 'sub' : 'mul',
            lhs: curR,
            rhs: rhsReg,
          });
          cfg.state.cur.instructions.push({ op: 'store_local', slot: compM[1], type: 'i32', value: outR });
          continue;
        }
        const assignM = stmt.match(/^([A-Za-z_]\w*)\s*=\s*(?!=)(.+)$/);
        if (assignM) {
          const reg = cfg.emitExpr(assignM[2]);
          if (!reg) return false;
          cfg.locals.add(assignM[1]);
          cfg.state.cur.instructions.push({ op: 'store_local', slot: assignM[1], type: 'i32', value: reg });
          continue;
        }
        return false;
      }
      return true;
    };

    const fn = parseBlock(0, bodyLines.length) ? cfg.finalize() : null;
    if (fn) out.push(fn);
    else skipped.push(name);
  }
  return out;
}

function parseEndBlockFunctions(
  clean: string,
  dialect: 'ruby' | 'lua' | 'elixir',
  seenNames: Set<string>,
  skipped: string[],
  internString: (value: string) => string
): VlirFunction[] {
  const out: VlirFunction[] = [];
  const lines = clean.split('\n');
  const isBlockOpener = (t: string): boolean => {
    if (dialect === 'ruby') return /^(?:if|unless|while|until|for|def|class|module|do)\b/.test(t) || /\bdo\b(?:\s*\|[^|]*\|)?\s*$/.test(t);
    if (dialect === 'lua') return /^(?:if|while|for|repeat|function|local\s+function)\b/.test(t);
    return /\bdo\s*$/.test(t);
  };

  let li = 0;
  while (li < lines.length) {
    const line = lines[li].trim();
    let name: string | null = null;
    let rawParams = '';
    let exported = true;
    if (dialect === 'ruby' || dialect === 'elixir') {
      const m = line.match(/^def\s+([A-Za-z_]\w*)(?:\s*\(([^)]*)\))?(?:\s+do)?$/);
      if (m && (dialect === 'ruby' || /\bdo\s*$/.test(line))) {
        name = m[1];
        rawParams = m[2] ?? '';
      }
    } else {
      const m = line.match(/^(local\s+)?function\s+([A-Za-z_]\w*)\s*\(([^)]*)\)$/);
      if (m) {
        exported = !m[1];
        name = m[2];
        rawParams = m[3];
      }
    }
    if (!name) { li++; continue; }

    let depth = 1;
    let endLi = li + 1;
    while (endLi < lines.length && depth > 0) {
      const t = lines[endLi].trim();
      if (t === 'end') depth--;
      else if (isBlockOpener(t)) depth++;
      if (depth > 0) endLi++;
    }
    if (depth !== 0) { li++; continue; }
    if (seenNames.has(name)) { li = endLi + 1; continue; }

    const pNames: string[] = [];
    let ok = true;
    for (const p of splitParams(rawParams)) {
      const pm = p.trim().match(/^([A-Za-z_]\w*)$/);
      if (!pm) { ok = false; break; }
      pNames.push(pm[1]);
    }
    const bodyLines = lines.slice(li + 1, endLi);
    li = endLi + 1;
    seenNames.add(name);
    if (!ok) { skipped.push(name); continue; }

    const cfg = createCfgEmitter(name, pNames, exported, {
      intDivOp: dialect === 'lua' ? 'trunc' : 'div_s',
      allowLuaNe: dialect === 'lua',
      allowDivRemCalls: dialect === 'elixir',
      indexOffset: dialect === 'lua' ? -1 : 0, // Authentic 1-based Lua table indexing
    });

    const findMatchingEnd = (startIdx: number, stop: number): number => {
      let d = 1;
      let k = startIdx;
      while (k < stop && d > 0) {
        const t = bodyLines[k].trim();
        if (t === 'end') d--;
        else if (isBlockOpener(t)) d++;
        if (d > 0) k++;
      }
      return d === 0 ? k : -1;
    };

    const parseRange = (start: number, stop: number, allowImplicitRet: boolean): boolean => {
      let idx = start;
      while (idx < stop) {
        const stmt = bodyLines[idx].trim();
        if (!stmt) { idx++; continue; }
        if (!cfg.state.cur || cfg.isTerminated(cfg.state.cur)) return true;

        // if / (elsif|elseif) / else / end
        const ifM =
          dialect === 'lua'
            ? stmt.match(/^if\s+(.+)\s+then$/)
            : dialect === 'elixir'
              ? stmt.match(/^if\s+(.+)\s+do$/)
              : stmt.match(/^if\s+(.+)$/);
        if (ifM) {
          const endIdx = findMatchingEnd(idx + 1, stop);
          if (endIdx === -1) return false;
          const condReg = cfg.emitExpr(ifM[1]);
          if (!condReg) return false;
          const branches: Array<{ kind: 'then' | 'elif' | 'else'; cond?: string; s: number; e: number }> = [];
          let curStart = idx + 1;
          let curKind: 'then' | 'elif' | 'else' = 'then';
          let curCond: string | undefined;
          let depth = 0;
          for (let k = idx + 1; k < endIdx; k++) {
            const t = bodyLines[k].trim();
            if (isBlockOpener(t)) { depth++; continue; }
            if (t === 'end') { depth--; continue; }
            if (depth === 0) {
              const elifM =
                dialect === 'lua'
                  ? t.match(/^elseif\s+(.+)\s+then$/)
                  : dialect === 'ruby'
                    ? t.match(/^elsif\s+(.+)$/)
                    : null;
              if (elifM) {
                branches.push({ kind: curKind, cond: curCond, s: curStart, e: k });
                curKind = 'elif';
                curCond = elifM[1];
                curStart = k + 1;
                continue;
              }
              if (t === 'else') {
                branches.push({ kind: curKind, cond: curCond, s: curStart, e: k });
                curKind = 'else';
                curCond = undefined;
                curStart = k + 1;
              }
            }
          }
          branches.push({ kind: curKind, cond: curCond, s: curStart, e: endIdx });

          const thenB = cfg.newBlock('then');
          const firstElseB = cfg.newBlock('else');
          cfg.state.cur.instructions.push({ op: 'br_if', cond: condReg, thenTarget: thenB.label, elseTarget: firstElseB.label });
          cfg.state.cur = thenB;
          if (!parseRange(branches[0].s, branches[0].e, allowImplicitRet)) return false;
          const ends: Array<VlirBasicBlock | null> = [cfg.state.cur];

          let curElse = firstElseB;
          for (let b = 1; b < branches.length; b++) {
            const br = branches[b];
            cfg.state.cur = curElse;
            if (br.kind === 'elif' && br.cond) {
              const cr = cfg.emitExpr(br.cond);
              if (!cr) return false;
              const ethen = cfg.newBlock('then');
              const enext = cfg.newBlock('else');
              cfg.state.cur.instructions.push({ op: 'br_if', cond: cr, thenTarget: ethen.label, elseTarget: enext.label });
              cfg.state.cur = ethen;
              if (!parseRange(br.s, br.e, allowImplicitRet)) return false;
              ends.push(cfg.state.cur);
              curElse = enext;
            } else {
              if (!parseRange(br.s, br.e, allowImplicitRet)) return false;
              ends.push(cfg.state.cur);
              curElse = null as unknown as VlirBasicBlock;
            }
          }
          if (curElse && !branches.some((br) => br.kind === 'else')) ends.push(curElse);

          const openEnds = ends.filter((e): e is VlirBasicBlock => e !== null && !cfg.isTerminated(e));
          if (openEnds.length > 0) {
            const merge = cfg.newBlock('merge');
            for (const oe of openEnds) oe.instructions.push({ op: 'br', target: merge.label });
            cfg.state.cur = merge;
          } else {
            cfg.state.cur = null;
          }
          idx = endIdx + 1;
          continue;
        }

        // while cond (do) ... end (Ruby / Lua)
        const whileM =
          dialect === 'lua'
            ? stmt.match(/^while\s+(.+)\s+do$/)
            : dialect === 'ruby'
              ? stmt.match(/^while\s+(.+)$/)
              : null;
        if (whileM) {
          const endIdx = findMatchingEnd(idx + 1, stop);
          if (endIdx === -1) return false;
          const condB = cfg.newBlock('loop_cond');
          const bodyB = cfg.newBlock('loop_body');
          const exitB = cfg.newBlock('loop_exit');
          cfg.state.cur.instructions.push({ op: 'br', target: condB.label });
          cfg.state.cur = condB;
          const cr = cfg.emitExpr(whileM[1]);
          if (!cr) return false;
          cfg.state.cur.instructions.push({ op: 'br_if', cond: cr, thenTarget: bodyB.label, elseTarget: exitB.label });
          cfg.state.cur = bodyB;
          cfg.loopStack.push({ continueLabel: condB.label, breakLabel: exitB.label });
          const okBody = parseRange(idx + 1, endIdx, false);
          cfg.loopStack.pop();
          if (!okBody) return false;
          if (cfg.state.cur && !cfg.isTerminated(cfg.state.cur)) cfg.state.cur.instructions.push({ op: 'br', target: condB.label });
          cfg.state.cur = exitB;
          idx = endIdx + 1;
          continue;
        }

        // Lua numeric for: for i = start, stop do ... end (inclusive)
        if (dialect === 'lua') {
          const forM = stmt.match(/^for\s+([A-Za-z_]\w*)\s*=\s*([^,]+),\s*(.+)\s+do$/);
          if (forM) {
            const endIdx = findMatchingEnd(idx + 1, stop);
            if (endIdx === -1) return false;
            const lv = forM[1];
            const startR = cfg.emitExpr(forM[2]);
            const stopR = cfg.emitExpr(forM[3]);
            if (!startR || !stopR) return false;
            cfg.locals.add(lv);
            const stopSlot = `__lua_stop_${cfg.nextId().slice(1)}`;
            cfg.state.cur.instructions.push({ op: 'store_local', slot: lv, type: 'i32', value: startR });
            cfg.state.cur.instructions.push({ op: 'store_local', slot: stopSlot, type: 'i32', value: stopR });

            const condB = cfg.newBlock('for_cond');
            const bodyB = cfg.newBlock('for_body');
            const stepB = cfg.newBlock('for_step');
            const exitB = cfg.newBlock('for_exit');
            cfg.state.cur.instructions.push({ op: 'br', target: condB.label });
            cfg.state.cur = condB;
            const iv = cfg.nextId();
            const sv = cfg.nextId();
            const cmp = cfg.nextId();
            cfg.state.cur.instructions.push({ op: 'load_local', dest: iv, type: 'i32', slot: lv });
            cfg.state.cur.instructions.push({ op: 'load_local', dest: sv, type: 'i32', slot: stopSlot });
            cfg.state.cur.instructions.push({ op: 'bin', dest: cmp, type: 'i32', kind: 'le_s', lhs: iv, rhs: sv });
            cfg.state.cur.instructions.push({ op: 'br_if', cond: cmp, thenTarget: bodyB.label, elseTarget: exitB.label });

            cfg.state.cur = bodyB;
            cfg.loopStack.push({ continueLabel: stepB.label, breakLabel: exitB.label });
            const okBody = parseRange(idx + 1, endIdx, false);
            cfg.loopStack.pop();
            if (!okBody) return false;
            if (cfg.state.cur && !cfg.isTerminated(cfg.state.cur)) cfg.state.cur.instructions.push({ op: 'br', target: stepB.label });

            cfg.state.cur = stepB;
            const curI = cfg.nextId();
            const oneR = cfg.nextId();
            const nxtI = cfg.nextId();
            cfg.state.cur.instructions.push({ op: 'load_local', dest: curI, type: 'i32', slot: lv });
            cfg.state.cur.instructions.push({ op: 'const', dest: oneR, type: 'i32', value: 1 });
            cfg.state.cur.instructions.push({ op: 'bin', dest: nxtI, type: 'i32', kind: 'add', lhs: curI, rhs: oneR });
            cfg.state.cur.instructions.push({ op: 'store_local', slot: lv, type: 'i32', value: nxtI });
            cfg.state.cur.instructions.push({ op: 'br', target: condB.label });

            cfg.state.cur = exitB;
            idx = endIdx + 1;
            continue;
          }
        }

        idx++;
        if (stmt === 'break') {
          const loop = cfg.loopStack[cfg.loopStack.length - 1];
          if (!loop) return false;
          cfg.state.cur.instructions.push({ op: 'br', target: loop.breakLabel });
          continue;
        }
        if (dialect === 'ruby' && stmt === 'next') {
          const loop = cfg.loopStack[cfg.loopStack.length - 1];
          if (!loop) return false;
          cfg.state.cur.instructions.push({ op: 'br', target: loop.continueLabel });
          continue;
        }

        // Stdout calls per language
        let strOut: string | null = null;
        let i32Expr: string | null = null;
        if (dialect === 'ruby') {
          const mPutsStr = stmt.match(/^puts\s*\(?\s*"((?:\\.|[^"\\])*)"\s*\)?$/) || stmt.match(/^puts\s*\(?\s*'((?:\\.|[^'\\])*)'\s*\)?$/);
          const mPrintStr = stmt.match(/^print\s*\(?\s*"((?:\\.|[^"\\])*)"\s*\)?$/) || stmt.match(/^print\s*\(?\s*'((?:\\.|[^'\\])*)'\s*\)?$/);
          const mPutsExpr = stmt.match(/^puts\s*\((.+)\)$/) || stmt.match(/^puts\s+(.+)$/);
          if (mPutsStr) strOut = unescapeStringLiteral(mPutsStr[1]) + '\n';
          else if (mPrintStr) strOut = unescapeStringLiteral(mPrintStr[1]);
          else if (mPutsExpr) i32Expr = mPutsExpr[1];
        } else if (dialect === 'lua') {
          const mStr = stmt.match(/^print\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/) || stmt.match(/^print\s*\(\s*'((?:\\.|[^'\\])*)'\s*\)$/);
          const mExpr = stmt.match(/^print\s*\((.+)\)$/);
          if (mStr) strOut = unescapeStringLiteral(mStr[1]) + '\n';
          else if (mExpr) i32Expr = mExpr[1];
        } else {
          const mStr = stmt.match(/^IO\.puts\s*\(?\s*"((?:\\.|[^"\\])*)"\s*\)?$/);
          const mExpr = stmt.match(/^IO\.puts\s*\((.+)\)$/) || stmt.match(/^IO\.puts\s+(.+)$/);
          if (mStr) strOut = unescapeStringLiteral(mStr[1]) + '\n';
          else if (mExpr) i32Expr = mExpr[1];
        }
        if (strOut !== null) {
          cfg.state.cur.instructions.push({ op: 'write_str', stringId: internString(strOut) });
          continue;
        }
        if (i32Expr !== null) {
          const reg = cfg.emitExpr(i32Expr);
          if (!reg) return false;
          cfg.state.cur.instructions.push({ op: 'write_i32', value: reg });
          continue;
        }

        // return <expr>
        const retM = stmt.match(/^return\s+(.+)$/);
        if (retM) {
          const reg = cfg.emitExpr(retM[1]);
          if (!reg) return false;
          cfg.state.cur.instructions.push({ op: 'ret', value: reg });
          continue;
        }

        // Array decls & writes
        if (dialect === 'ruby') {
          const arrM = stmt.match(/^([A-Za-z_]\w*)\s*=\s*\[([^\]]*)\]$/);
          if (arrM) {
            if (!cfg.emitArrayDecl(arrM[1], arrM[2].split(',').map((s) => s.trim()).filter(Boolean))) return false;
            continue;
          }
          const awM = stmt.match(/^([A-Za-z_]\w*)\s*\[([^\]]+)\]\s*(\+=|-=|\*=|=(?!=))\s*(.+)$/);
          if (awM) {
            if (!cfg.emitArrayWrite(awM[1], awM[2], awM[3], awM[4])) return false;
            continue;
          }
          const compM = stmt.match(/^([A-Za-z_]\w*)\s*(\+=|-=|\*=)\s*(.+)$/);
          if (compM) {
            if (!cfg.locals.has(compM[1])) return false;
            const rhsReg = cfg.emitExpr(compM[3]);
            if (!rhsReg) return false;
            const curR = cfg.nextId();
            const outR = cfg.nextId();
            cfg.state.cur.instructions.push({ op: 'load_local', dest: curR, type: 'i32', slot: compM[1] });
            cfg.state.cur.instructions.push({
              op: 'bin',
              dest: outR,
              type: 'i32',
              kind: compM[2] === '+=' ? 'add' : compM[2] === '-=' ? 'sub' : 'mul',
              lhs: curR,
              rhs: rhsReg,
            });
            cfg.state.cur.instructions.push({ op: 'store_local', slot: compM[1], type: 'i32', value: outR });
            continue;
          }
        } else if (dialect === 'lua') {
          const arrM = stmt.match(/^(?:local\s+)?([A-Za-z_]\w*)\s*=\s*\{([^}]*)\}$/);
          if (arrM) {
            if (!cfg.emitArrayDecl(arrM[1], arrM[2].split(',').map((s) => s.trim()).filter(Boolean))) return false;
            continue;
          }
          const awM = stmt.match(/^([A-Za-z_]\w*)\s*\[([^\]]+)\]\s*=\s*(?!=)(.+)$/);
          if (awM) {
            if (!cfg.emitArrayWrite(awM[1], awM[2], '=', awM[3])) return false;
            continue;
          }
        }

        // Scalar decl / assignment
        const assignM =
          dialect === 'lua'
            ? stmt.match(/^(?:local\s+)?([A-Za-z_]\w*)\s*=\s*(?!=)(.+)$/)
            : stmt.match(/^([A-Za-z_]\w*)\s*=\s*(?!=)(.+)$/);
        if (assignM) {
          const reg = cfg.emitExpr(assignM[2]);
          if (!reg) return false;
          cfg.locals.add(assignM[1]);
          cfg.state.cur.instructions.push({ op: 'store_local', slot: assignM[1], type: 'i32', value: reg });
          continue;
        }

        // Implicit trailing expression return for Ruby and Elixir
        const hasMore = bodyLines.slice(idx, stop).some((l) => l.trim() !== '');
        if (allowImplicitRet && !hasMore) {
          const reg = cfg.emitExpr(stmt);
          if (!reg) return false;
          cfg.state.cur.instructions.push({ op: 'ret', value: reg });
          continue;
        }
        return false;
      }
      return true;
    };

    const fn = parseRange(0, bodyLines.length, dialect === 'ruby' || dialect === 'elixir') ? cfg.finalize() : null;
    if (fn) out.push(fn);
    else skipped.push(name);
  }
  return out;
}

function splitErlangTopLevel(src: string, sep: string): string[] {
  const parts: string[] = [];
  let start = 0;
  let paren = 0;
  let brack = 0;
  let inStr = false;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (inStr) {
      if (ch === '\\' && i + 1 < src.length) { i++; continue; }
      if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') { inStr = true; continue; }
    if (ch === '(') paren++;
    else if (ch === ')') paren--;
    else if (ch === '[') brack++;
    else if (ch === ']') brack--;
    else if (ch === sep && paren === 0 && brack === 0) {
      parts.push(src.slice(start, i).trim());
      start = i + 1;
    }
  }
  const tail = src.slice(start).trim();
  if (tail) parts.push(tail);
  return parts;
}

function parseErlangFunctionsToVlir(
  clean: string,
  skipped: string[],
  internString: (value: string) => string
): VlirFunction[] {
  const out: VlirFunction[] = [];
  // Split top-level Erlang forms terminated by '.' outside strings
  const forms: string[] = [];
  let start = 0;
  let inStr = false;
  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i];
    if (inStr) {
      if (ch === '\\' && i + 1 < clean.length) { i++; continue; }
      if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') { inStr = true; continue; }
    if (ch === '.') {
      forms.push(clean.slice(start, i).trim());
      start = i + 1;
    }
  }

  for (const form of forms) {
    if (!form || form.startsWith('-')) continue;
    const clausesRaw = splitErlangTopLevel(form, ';');
    const parsedClauses: Array<{ name: string; args: string[]; body: string }> = [];
    let ok = true;
    for (const raw of clausesRaw) {
      const m = raw.match(/^([a-z][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*->\s*([\s\S]+)$/);
      if (!m) { ok = false; break; }
      parsedClauses.push({ name: m[1], args: splitParams(m[2]).map((s) => s.trim()), body: m[3].trim() });
    }
    if (!ok || parsedClauses.length === 0) continue;

    const fnName = parsedClauses[0].name;
    const arity = parsedClauses[0].args.length;
    if (parsedClauses.some((c) => c.name !== fnName || c.args.length !== arity)) {
      skipped.push(fnName);
      continue;
    }

    // Derive canonical parameter names from the last (typically general) clause
    const paramNames: string[] = [];
    let badParam = false;
    for (let i = 0; i < arity; i++) {
      const lastArg = parsedClauses[parsedClauses.length - 1].args[i];
      if (/^[A-Z_][A-Za-z0-9_]*$/.test(lastArg)) paramNames.push(lastArg);
      else if (/^-?\d+$/.test(lastArg)) paramNames.push(`_Arg${i}`);
      else { badParam = true; break; }
    }
    if (badParam) { skipped.push(fnName); continue; }

    const cfg = createCfgEmitter(fnName, paramNames, true, { allowKeywordDivRem: true });
    const emitClauseBody = (body: string, clauseArgs: string[]): boolean => {
      if (!cfg.state.cur) return false;
      // Alias any clause-local variable names to the canonical parameter slots
      for (let i = 0; i < arity; i++) {
        if (/^[A-Z_][A-Za-z0-9_]*$/.test(clauseArgs[i]) && clauseArgs[i] !== paramNames[i] && clauseArgs[i] !== '_') {
          const pr = cfg.nextId();
          cfg.state.cur.instructions.push({ op: 'load_local', dest: pr, type: 'i32', slot: paramNames[i] });
          cfg.locals.add(clauseArgs[i]);
          cfg.state.cur.instructions.push({ op: 'store_local', slot: clauseArgs[i], type: 'i32', value: pr });
        }
      }
      const stmts = splitErlangTopLevel(body, ',');
      for (let si = 0; si < stmts.length; si++) {
        const s = stmts[si];
        const isLast = si === stmts.length - 1;
        const mFmtStr = s.match(/^io:format\s*\(\s*"((?:\\.|[^"\\])*)"\s*\)$/);
        if (mFmtStr) {
          const txt = unescapeStringLiteral(mFmtStr[1]).replace(/~n/g, '\n');
          cfg.state.cur.instructions.push({ op: 'write_str', stringId: internString(txt) });
          continue;
        }
        const mFmtInt = s.match(/^io:format\s*\(\s*"~[pBw]~n"\s*,\s*\[\s*(.+)\s*\]\s*\)$/);
        if (mFmtInt) {
          const reg = cfg.emitExpr(mFmtInt[1]);
          if (!reg) return false;
          cfg.state.cur.instructions.push({ op: 'write_i32', value: reg });
          continue;
        }
        const mBind = s.match(/^([A-Z][A-Za-z0-9_]*)\s*=\s*(.+)$/);
        if (mBind && !isLast) {
          const reg = cfg.emitExpr(mBind[2]);
          if (!reg) return false;
          cfg.locals.add(mBind[1]);
          cfg.state.cur.instructions.push({ op: 'store_local', slot: mBind[1], type: 'i32', value: reg });
          continue;
        }
        if (isLast) {
          const reg = cfg.emitExpr(s);
          if (!reg) return false;
          cfg.state.cur.instructions.push({ op: 'ret', value: reg });
          return true;
        }
        return false;
      }
      return cfg.isTerminated(cfg.state.cur);
    };

    let buildOk = true;
    for (let ci = 0; ci < parsedClauses.length; ci++) {
      const cl = parsedClauses[ci];
      const litChecks: Array<{ idx: number; val: number }> = [];
      for (let i = 0; i < arity; i++) {
        if (/^-?\d+$/.test(cl.args[i])) litChecks.push({ idx: i, val: Number(cl.args[i]) | 0 });
      }
      if (litChecks.length === 0 || ci === parsedClauses.length - 1) {
        if (!emitClauseBody(cl.body, cl.args)) { buildOk = false; break; }
      } else {
        if (!cfg.state.cur) { buildOk = false; break; }
        let condReg: string | null = null;
        for (const chk of litChecks) {
          const lv = cfg.nextId();
          const rv = cfg.nextId();
          const eq = cfg.nextId();
          cfg.state.cur.instructions.push({ op: 'load_local', dest: lv, type: 'i32', slot: paramNames[chk.idx] });
          cfg.state.cur.instructions.push({ op: 'const', dest: rv, type: 'i32', value: chk.val });
          cfg.state.cur.instructions.push({ op: 'bin', dest: eq, type: 'i32', kind: 'eq', lhs: lv, rhs: rv });
          if (!condReg) condReg = eq;
          else {
            const andR = cfg.nextId();
            cfg.state.cur.instructions.push({ op: 'bin', dest: andR, type: 'i32', kind: 'and', lhs: condReg, rhs: eq });
            condReg = andR;
          }
        }
        const matchB = cfg.newBlock('clause_match');
        const nextB = cfg.newBlock('clause_next');
        cfg.state.cur.instructions.push({ op: 'br_if', cond: condReg!, thenTarget: matchB.label, elseTarget: nextB.label });
        cfg.state.cur = matchB;
        if (!emitClauseBody(cl.body, cl.args)) { buildOk = false; break; }
        cfg.state.cur = nextB;
      }
    }

    const fn = buildOk ? cfg.finalize() : null;
    if (fn) out.push(fn);
    else skipped.push(fnName);
  }
  return out;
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
  const strings: Array<{ id: string; value: string }> = [];
  const stringIdByValue = new Map<string, string>();
  const internString = (value: string): string => {
    const existing = stringIdByValue.get(value);
    if (existing) return existing;
    const id = `str_${strings.length}`;
    strings.push({ id, value });
    stringIdByValue.set(value, id);
    return id;
  };

  if (lang === 'rust') {
    const clean = stripCStyleComments(params.source);
    const seenNames = new Set<string>();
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
      if (fn) {
        seenNames.add(m[2]);
        functions.push(fn);
      } else {
        seenNames.add(m[2]);
        skipped.push(m[2]);
      }
    }
    scanStructuredBraceFunctions(
      clean,
      /(?:^|\n)\s*(pub\s+)?fn\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*->\s*(?:i32|isize)\s*\{/g,
      'rust',
      (p) => p.match(/^(?:mut\s+)?([A-Za-z_]\w*)\s*:\s*(?:i32|isize)$/)?.[1] ?? null,
      (match) => Boolean(match[1]),
      seenNames,
      functions,
      skipped,
      internString
    );
  } else if (lang === 'go') {
    const clean = stripCStyleComments(params.source);
    const seenNames = new Set<string>();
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
      seenNames.add(m[1]);
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
    scanStructuredBraceFunctions(
      clean,
      /(?:^|\n)\s*(func\s+)([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:int32|int)\s*\{/g,
      'go',
      (p) => p.match(/^([A-Za-z_]\w*)(?:\s+(?:int32|int))?$/)?.[1] ?? null,
      (match) => /^[A-Z]/.test(match[2]) || match[2] === 'main',
      seenNames,
      functions,
      skipped,
      internString
    );
  } else if (lang === 'python') {
    const clean = stripHashComments(params.source);
    const seenNames = new Set<string>();
    const fnRe = /(?:^|\n)def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)(?:\s*->\s*int)?\s*:\s*\n[ \t]+return\s+([^\n]+)/g;
    let m: RegExpExecArray | null;
    while ((m = fnRe.exec(clean)) !== null) {
      // Skip single-return fast path if the function body actually spans multiple statements
      const afterLine = clean.slice(m.index + m[0].length);
      if (/^\n[ \t]+\S/.test(afterLine)) continue;
      const pNames: string[] = [];
      let ok = true;
      for (const p of splitParams(m[2])) {
        const pm = p.trim().match(/^([A-Za-z_]\w*)(?:\s*:\s*int)?$/);
        if (!pm) { ok = false; break; }
        pNames.push(pm[1]);
      }
      const fn = ok ? buildVlirFunction(m[1], pNames, m[3].trim(), !m[1].startsWith('_'), { intDivOp: 'trunc' }) : null;
      if (fn) {
        seenNames.add(m[1]);
        functions.push(fn);
      }
    }
    for (const fn of parsePythonStructuredFunctions(clean, seenNames, skipped, internString)) {
      functions.push(fn);
    }
  } else if (lang === 'c' || lang === 'cpp') {
    const clean = stripCStyleComments(params.source);
    const seenNames = new Set<string>();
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
      seenNames.add(m[1]);
      const fn = ok ? buildVlirFunction(m[1], pNames, m[3], true) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
    scanStructuredBraceFunctions(
      clean,
      /(?:^|\n)\s*((?:static\s+)?(?:inline\s+)?(?:int32_t|int)\s+)([A-Za-z_]\w*)\s*\(([^)]*)\)\s*\{/g,
      'c',
      (p) => p.match(/^(?:const\s+)?(?:int32_t|int)\s+([A-Za-z_]\w*)$/)?.[1] ?? null,
      () => true,
      seenNames,
      functions,
      skipped,
      internString
    );
  } else if (lang === 'csharp') {
    const clean = stripCStyleComments(params.source);
    const seenNames = new Set<string>();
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
      seenNames.add(m[1]);
      const fn = ok ? buildVlirFunction(m[1], pNames, expr, true) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
    scanStructuredBraceFunctions(
      clean,
      /(?:^|\n)\s*((?:(?:public|private|internal|static)\s+)*int\s+)([A-Za-z_]\w*)\s*\(([^)]*)\)\s*\{/g,
      'csharp',
      (p) => p.match(/^int\s+([A-Za-z_]\w*)$/)?.[1] ?? null,
      () => true,
      seenNames,
      functions,
      skipped,
      internString
    );
  } else if (lang === 'java') {
    const clean = stripCStyleComments(params.source);
    const seenNames = new Set<string>();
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
      seenNames.add(m[1]);
      const fn = ok ? buildVlirFunction(m[1], pNames, m[3].trim(), true) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
    scanStructuredBraceFunctions(
      clean,
      /(?:^|\n)\s*((?:(?:public|private|protected|static|final)\s+)*int\s+)([A-Za-z_]\w*)\s*\(([^)]*)\)\s*\{/g,
      'java',
      (p) => p.match(/^(?:final\s+)?int\s+([A-Za-z_]\w*)$/)?.[1] ?? null,
      () => true,
      seenNames,
      functions,
      skipped,
      internString
    );
  } else if (lang === 'kotlin') {
    const clean = stripCStyleComments(params.source);
    const seenNames = new Set<string>();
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
      seenNames.add(m[1]);
      const fn = ok ? buildVlirFunction(m[1], pNames, expr, true) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
    scanStructuredBraceFunctions(
      clean,
      /(?:^|\n)\s*((?:(?:public|private|internal)\s+)?fun\s+)([A-Za-z_]\w*)\s*\(([^)]*)\)\s*:\s*Int\s*\{/g,
      'kotlin',
      (p) => p.match(/^([A-Za-z_]\w*)\s*:\s*Int$/)?.[1] ?? null,
      () => true,
      seenNames,
      functions,
      skipped,
      internString
    );
  } else if (lang === 'swift') {
    const clean = stripCStyleComments(params.source);
    const seenNames = new Set<string>();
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
      seenNames.add(m[1]);
      const fn = ok ? buildVlirFunction(m[1], pNames, m[3].trim(), true) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
    scanStructuredBraceFunctions(
      clean,
      /(?:^|\n)\s*((?:(?:public|private|internal)\s+)?func\s+)([A-Za-z_]\w*)\s*\(([^)]*)\)\s*->\s*Int(?:32)?\s*\{/g,
      'swift',
      (p) => p.match(/^(?:_\s+)?([A-Za-z_]\w*)\s*:\s*Int(?:32)?$/)?.[1] ?? null,
      () => true,
      seenNames,
      functions,
      skipped,
      internString
    );
  } else if (lang === 'dart') {
    const clean = stripCStyleComments(params.source);
    const seenNames = new Set<string>();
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
      seenNames.add(m[1]);
      const fn = ok ? buildVlirFunction(m[1], pNames, expr, !m[1].startsWith('_')) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
    scanStructuredBraceFunctions(
      clean,
      /(?:^|\n)\s*(int\s+)([A-Za-z_]\w*)\s*\(([^)]*)\)\s*\{/g,
      'dart',
      (p) => p.match(/^int\s+([A-Za-z_]\w*)$/)?.[1] ?? null,
      (match) => !match[2].startsWith('_'),
      seenNames,
      functions,
      skipped,
      internString
    );
  } else if (lang === 'php') {
    const clean = stripHashComments(stripCStyleComments(params.source.replace(/<\?php\b/gi, '').replace(/\?>/g, '')));
    const seenNames = new Set<string>();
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
      seenNames.add(m[1]);
      const fn = ok ? buildVlirFunction(m[1], pNames, m[3].trim(), true, { stripDollarSigil: true }) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[1]);
    }
    scanStructuredBraceFunctions(
      clean,
      /(?:^|\n)\s*((?:(?:public|private|protected|static)\s+)*function\s+)([A-Za-z_]\w*)\s*\(([^)]*)\)(?:\s*:\s*int)?\s*\{/g,
      'php',
      (p) => p.match(/^(?:int\s+)?\$([A-Za-z_]\w*)$/)?.[1] ?? null,
      () => true,
      seenNames,
      functions,
      skipped,
      internString
    );
  } else if (lang === 'ruby') {
    const clean = stripHashComments(params.source);
    const seenNames = new Set<string>();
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
      if (fn) {
        seenNames.add(m[1]);
        functions.push(fn);
      }
    }
    for (const fn of parseEndBlockFunctions(clean, 'ruby', seenNames, skipped, internString)) {
      functions.push(fn);
    }
  } else if (lang === 'scala') {
    const clean = stripCStyleComments(params.source);
    const seenNames = new Set<string>();
    const fnRe = /(?:^|\n)\s*def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*:\s*Int\s*=[ \t]*(?:\{\s*(?:return\s+)?([^;\n{}]+?)\s*;?\s*\}|([^\s\n;{}][^\n;{}]*))/g;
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
      if (fn) {
        seenNames.add(m[1]);
        functions.push(fn);
      }
    }
    scanStructuredBraceFunctions(
      clean,
      /(?:^|\n)\s*((?:(?:private|protected)\s+)?def\s+)([A-Za-z_]\w*)\s*\(([^)]*)\)\s*:\s*Int\s*=\s*\{/g,
      'scala',
      (p) => p.match(/^([A-Za-z_]\w*)\s*:\s*Int$/)?.[1] ?? null,
      () => true,
      seenNames,
      functions,
      skipped,
      internString
    );
  } else if (lang === 'elixir') {
    const clean = stripHashComments(params.source);
    const seenNames = new Set<string>();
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
      const fn = ok ? buildVlirFunction(m[1], pNames, expr, true, { allowDivRemCalls: true }) : null;
      if (fn) {
        seenNames.add(m[1]);
        functions.push(fn);
      }
    }
    for (const fn of parseEndBlockFunctions(clean, 'elixir', seenNames, skipped, internString)) {
      functions.push(fn);
    }
  } else if (lang === 'erlang') {
    const clean = stripPercentComments(params.source);
    for (const fn of parseErlangFunctionsToVlir(clean, skipped, internString)) {
      functions.push(fn);
    }
  } else if (lang === 'lua') {
    const clean = stripDashComments(params.source);
    const seenNames = new Set<string>();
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
      const fn = ok ? buildVlirFunction(m[2], pNames, m[4].trim(), !m[1], { intDivOp: 'trunc', allowLuaNe: true }) : null;
      if (fn) {
        seenNames.add(m[2]);
        functions.push(fn);
      }
    }
    for (const fn of parseEndBlockFunctions(clean, 'lua', seenNames, skipped, internString)) {
      functions.push(fn);
    }
  } else if (lang === 'perl') {
    const clean = stripHashComments(params.source);
    const seenNames = new Set<string>();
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
      if (fn) {
        seenNames.add(m[1]);
        functions.push(fn);
      }
    }
    const subRe = /(?:^|\n)[ \t]*sub\s+([A-Za-z_]\w*)\s*\{/g;
    while ((m = subRe.exec(clean)) !== null) {
      const name = m[1];
      if (seenNames.has(name)) continue;
      const openBrace = m.index + m[0].length - 1;
      const closeBrace = findMatchingBrace(clean, openBrace);
      if (closeBrace === -1) continue;
      let body = clean.slice(openBrace + 1, closeBrace);
      const pNames: string[] = [];
      let ok = true;
      const paramHdr = body.match(/^\s*my\s*\(([^)]*)\)\s*=\s*@_\s*;/);
      if (paramHdr) {
        for (const p of splitParams(paramHdr[1])) {
          const pm = p.trim().match(/^\$([A-Za-z_]\w*)$/);
          if (!pm) { ok = false; break; }
          pNames.push(pm[1]);
        }
        body = body.slice(paramHdr[0].length);
      }
      seenNames.add(name);
      const fn = ok ? buildStructuredVlirFunction(name, pNames, body, true, 'perl', internString) : null;
      if (fn) functions.push(fn);
      else skipped.push(name);
      subRe.lastIndex = closeBrace + 1;
    }
  } else if (lang === 'r') {
    const clean = stripHashComments(params.source);
    const seenNames = new Set<string>();
    const fnRe = /(?:^|\n)[ \t]*([A-Za-z_.][A-Za-z0-9_.]*)\s*(?:<-|=)\s*function\s*\(([^)]*)\)[ \t]*(?:\{\s*(?:return\s*\(([^)]+)\)|([^\n{}]+))\s*\}|([^\s\n{}][^\n{}]*))/g;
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
      const fn = ok ? buildVlirFunction(m[1], pNames, expr, true, { allowRModDiv: true }) : null;
      if (fn) {
        seenNames.add(m[1]);
        functions.push(fn);
      }
    }
    scanStructuredBraceFunctions(
      clean,
      /(?:^|\n)[ \t]*()(?:([A-Za-z_.][A-Za-z0-9_.]*))\s*(?:<-|=)\s*function\s*\(([^)]*)\)\s*\{/g,
      'r',
      (p) => p.match(/^([A-Za-z_]\w*)$/)?.[1] ?? null,
      () => true,
      seenNames,
      functions,
      skipped,
      internString
    );
  } else {
    // TypeScript / JavaScript dedicated parser
    const clean = stripCStyleComments(params.source);
    const seenNames = new Set<string>();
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
      seenNames.add(m[2]);
      const fn = ok ? buildVlirFunction(m[2], pNames, m[4], Boolean(m[1])) : null;
      if (fn) functions.push(fn);
      else skipped.push(m[2]);
    }
    scanStructuredBraceFunctions(
      clean,
      /(?:^|\n)\s*(export\s+)?function\s+([A-Za-z_$]\w*)\s*\(([^)]*)\)(?:\s*:\s*(?:number|i32))?\s*\{/g,
      'js',
      (p) => p.match(/^([A-Za-z_$]\w*)(?:\s*:\s*(?:number|i32))?$/)?.[1] ?? null,
      (match) => Boolean(match[1]),
      seenNames,
      functions,
      skipped,
      internString
    );
  }

  const vlir: VlirModule = {
    vlirVersion: VLIR_VERSION,
    sourceFile: params.fileName,
    language: lang,
    originVuirVersion: '1.0.0',
    functions,
    ...(strings.length > 0 ? { strings } : {}),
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
