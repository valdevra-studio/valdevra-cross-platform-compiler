/**
 * Valdevra Zero-Dependency WebAssembly (wasm32) Binary Encoder & Inspector.
 *
 * Lowers a safe, verified numeric i32 subset of VUIR v1.0 / ECMAScript-style
 * exported functions and constants directly into valid WebAssembly v1 binary
 * bytes (Type, Function, Export, and Code sections) with LEB128 encoding.
 *
 * Security & Honesty Rules:
 * - Zero third-party dependencies; runs identically in Node.js and browsers.
 * - Zero host WebAssembly.validate / WebAssembly.instantiate delegation.
 * - Explicitly reports lowered vs. skipped declarations (no silent loss).
 */

import type { Diagnostic, VuirModule } from './types';

export interface WasmSectionInfo {
  id: number;
  name: string;
  size: number;
  offset: number;
}

export interface WasmExportInfo {
  name: string;
  kind: 'function' | 'table' | 'memory' | 'global' | 'unknown';
  index: number;
}

export interface WasmInspection {
  validHeader: boolean;
  version: number;
  byteLength: number;
  sections: WasmSectionInfo[];
  exports: WasmExportInfo[];
  runtimeValidated: boolean | null;
  error?: string;
}

export interface WasmLoweredFunction {
  name: string;
  params: string[];
  signature: string;
  kind: 'function' | 'const-getter';
}

export interface WasmCompileResult {
  ok: boolean;
  bytes: Uint8Array;
  byteLength: number;
  valid: boolean;
  loweredFunctions: WasmLoweredFunction[];
  skippedDeclarations: string[];
  sections: WasmSectionInfo[];
  diagnostics: Diagnostic[];
  note: string;
}

const WASM_MAGIC = [0x00, 0x61, 0x73, 0x6d];
const WASM_VERSION = [0x01, 0x00, 0x00, 0x00];
const VALTYPE_I32 = 0x7f;
const VALTYPE_I64 = 0x7e;
const VALTYPE_F32 = 0x7d;
const VALTYPE_F64 = 0x7c;
const FUNCREF_TYPE = 0x70;
const FUNC_TYPE = 0x60;
const EXPORT_FUNC = 0x00;

const OP_BLOCK = 0x02;
const OP_LOOP = 0x03;
const OP_IF = 0x04;
const OP_ELSE = 0x05;
const OP_BR = 0x0c;
const OP_BR_IF = 0x0d;
const OP_LOCAL_GET = 0x20;
const OP_LOCAL_SET = 0x21;
const OP_LOCAL_TEE = 0x22;
const OP_GLOBAL_GET = 0x23;
const OP_GLOBAL_SET = 0x24;
const OP_I32_LOAD = 0x28;
const OP_I64_LOAD = 0x29;
const OP_F32_LOAD = 0x2a;
const OP_F64_LOAD = 0x2b;
const OP_I32_LOAD8_S = 0x2c;
const OP_I32_LOAD8_U = 0x2d;
const OP_I32_LOAD16_S = 0x2e;
const OP_I32_LOAD16_U = 0x2f;
const OP_I64_LOAD8_S = 0x30;
const OP_I64_LOAD8_U = 0x31;
const OP_I64_LOAD16_S = 0x32;
const OP_I64_LOAD16_U = 0x33;
const OP_I64_LOAD32_S = 0x34;
const OP_I64_LOAD32_U = 0x35;
const OP_I32_STORE = 0x36;
const OP_I64_STORE = 0x37;
const OP_F32_STORE = 0x38;
const OP_F64_STORE = 0x39;
const OP_I32_STORE8 = 0x3a;
const OP_I32_STORE16 = 0x3b;
const OP_I64_STORE8 = 0x3c;
const OP_I64_STORE16 = 0x3d;
const OP_I64_STORE32 = 0x3e;
const OP_MEMORY_SIZE = 0x3f;
const OP_MEMORY_GROW = 0x40;
const OP_I32_CONST = 0x41;
const OP_I64_CONST = 0x42;
const OP_F32_CONST = 0x43;
const OP_F64_CONST = 0x44;
const OP_I32_EQZ = 0x45;
const OP_I32_EQ = 0x46;
const OP_I32_NE = 0x47;
const OP_I32_LT_S = 0x48;
const OP_I32_LT_U = 0x49;
const OP_I32_GT_S = 0x4a;
const OP_I32_GT_U = 0x4b;
const OP_I32_LE_S = 0x4c;
const OP_I32_LE_U = 0x4d;
const OP_I32_GE_S = 0x4e;
const OP_I32_GE_U = 0x4f;
const OP_I64_EQZ = 0x50;
const OP_I64_EQ = 0x51;
const OP_I64_NE = 0x52;
const OP_I64_LT_S = 0x53;
const OP_I64_LT_U = 0x54;
const OP_I64_GT_S = 0x55;
const OP_I64_GT_U = 0x56;
const OP_I64_LE_S = 0x57;
const OP_I64_LE_U = 0x58;
const OP_I64_GE_S = 0x59;
const OP_I64_GE_U = 0x5a;
const OP_F32_EQ = 0x5b;
const OP_F32_NE = 0x5c;
const OP_F32_LT = 0x5d;
const OP_F32_GT = 0x5e;
const OP_F32_LE = 0x5f;
const OP_F32_GE = 0x60;
const OP_F64_EQ = 0x61;
const OP_F64_NE = 0x62;
const OP_F64_LT = 0x63;
const OP_F64_GT = 0x64;
const OP_F64_LE = 0x65;
const OP_F64_GE = 0x66;
const OP_I32_CLZ = 0x67;
const OP_I32_CTZ = 0x68;
const OP_I32_POPCNT = 0x69;
const OP_I32_ADD = 0x6a;
const OP_I32_SUB = 0x6b;
const OP_I32_MUL = 0x6c;
const OP_I32_DIV_S = 0x6d;
const OP_I32_DIV_U = 0x6e;
const OP_I32_REM_S = 0x6f;
const OP_I32_REM_U = 0x70;
const OP_I32_AND = 0x71;
const OP_I32_OR = 0x72;
const OP_I32_XOR = 0x73;
const OP_I32_SHL = 0x74;
const OP_I32_SHR_S = 0x75;
const OP_I32_SHR_U = 0x76;
const OP_I32_ROTL = 0x77;
const OP_I32_ROTR = 0x78;
const OP_I64_CLZ = 0x79;
const OP_I64_CTZ = 0x7a;
const OP_I64_POPCNT = 0x7b;
const OP_I64_ADD = 0x7c;
const OP_I64_SUB = 0x7d;
const OP_I64_MUL = 0x7e;
const OP_I64_DIV_S = 0x7f;
const OP_I64_DIV_U = 0x80;
const OP_I64_REM_S = 0x81;
const OP_I64_REM_U = 0x82;
const OP_I64_AND = 0x83;
const OP_I64_OR = 0x84;
const OP_I64_XOR = 0x85;
const OP_I64_SHL = 0x86;
const OP_I64_SHR_S = 0x87;
const OP_I64_SHR_U = 0x88;
const OP_I64_ROTL = 0x89;
const OP_I64_ROTR = 0x8a;

function ctz32(x: number): number {
  let u = x >>> 0;
  if (u === 0) return 32;
  let n = 0;
  while ((u & 1) === 0) {
    u >>>= 1;
    n++;
  }
  return n;
}

function popcnt32(x: number): number {
  let u = x >>> 0;
  let n = 0;
  while (u !== 0) {
    u &= u - 1;
    n++;
  }
  return n;
}

function clz64(x: bigint): bigint {
  let u = BigInt.asUintN(64, x);
  if (u === 0n) return 64n;
  const hi = Number((u >> 32n) & 0xffffffffn) >>> 0;
  if (hi !== 0) return BigInt(Math.clz32(hi));
  const lo = Number(u & 0xffffffffn) >>> 0;
  return BigInt(32 + Math.clz32(lo));
}

function ctz64(x: bigint): bigint {
  const u = BigInt.asUintN(64, x);
  if (u === 0n) return 64n;
  const lo = Number(u & 0xffffffffn) >>> 0;
  if (lo !== 0) return BigInt(ctz32(lo));
  const hi = Number((u >> 32n) & 0xffffffffn) >>> 0;
  return BigInt(32 + ctz32(hi));
}

function popcnt64(x: bigint): bigint {
  const u = BigInt.asUintN(64, x);
  const lo = Number(u & 0xffffffffn) >>> 0;
  const hi = Number((u >> 32n) & 0xffffffffn) >>> 0;
  return BigInt(popcnt32(lo) + popcnt32(hi));
}
const OP_F32_ABS = 0x8b;
const OP_F32_NEG = 0x8c;
const OP_F32_SQRT = 0x91;
const OP_F32_ADD = 0x92;
const OP_F32_SUB = 0x93;
const OP_F32_MUL = 0x94;
const OP_F32_DIV = 0x95;
const OP_F64_ABS = 0x99;
const OP_F64_NEG = 0x9a;
const OP_F64_SQRT = 0x9f;
const OP_F64_ADD = 0xa0;
const OP_F64_SUB = 0xa1;
const OP_F64_MUL = 0xa2;
const OP_F64_DIV = 0xa3;
const OP_I32_WRAP_I64 = 0xa7;
const OP_I32_TRUNC_F32_S = 0xa8;
const OP_I32_TRUNC_F64_S = 0xaa;
const OP_I64_EXTEND_I32_S = 0xac;
const OP_I64_EXTEND_I32_U = 0xad;
const OP_F32_CONVERT_I32_S = 0xb2;
const OP_F32_DEMOTE_F64 = 0xb6;
const OP_F64_CONVERT_I32_S = 0xb7;
const OP_F64_PROMOTE_F32 = 0xbb;
const OP_DROP = 0x1a;
const OP_SELECT = 0x1b;
const OP_RETURN = 0x0f;
const OP_CALL = 0x10;
const OP_CALL_INDIRECT = 0x11;
const OP_PREFIX_MISC = 0xfc;
const OP_MISC_MEMORY_INIT = 0x08;
const OP_MISC_DATA_DROP = 0x09;
const OP_MISC_MEMORY_COPY = 0x0a;
const OP_MISC_MEMORY_FILL = 0x0b;
const OP_END = 0x0b;
const BLOCKTYPE_EMPTY = 0x40;
const WASM_PAGE_BYTES = 65536;

function encodeF32Le(value: number): number[] {
  const buf = new ArrayBuffer(4);
  new DataView(buf).setFloat32(0, value, true);
  return Array.from(new Uint8Array(buf));
}

function readF32Le(bytes: Uint8Array, pos: number): number {
  const view = new DataView(bytes.buffer, bytes.byteOffset + pos, 4);
  return view.getFloat32(0, true);
}

function encodeF64Le(value: number): number[] {
  const buf = new ArrayBuffer(8);
  new DataView(buf).setFloat64(0, value, true);
  return Array.from(new Uint8Array(buf));
}

function readF64Le(bytes: Uint8Array, pos: number): number {
  const view = new DataView(bytes.buffer, bytes.byteOffset + pos, 8);
  return view.getFloat64(0, true);
}

const I64_MIN = -(1n << 63n);

function asNum(v: number | bigint): number {
  return typeof v === 'bigint' ? Number(v) : v;
}

function asI64(v: number | bigint): bigint {
  return typeof v === 'bigint' ? BigInt.asIntN(64, v) : BigInt.asIntN(64, BigInt(Math.trunc(v)));
}

function coerceWasmVal(valType: number, value: number | bigint): number | bigint {
  if (valType === VALTYPE_I64) return asI64(value);
  if (valType === VALTYPE_F64) return asNum(value);
  if (valType === VALTYPE_F32) return Math.fround(asNum(value));
  return (typeof value === 'bigint' ? Number(BigInt.asIntN(32, value)) : value) | 0;
}

function encodeSignedLeb128_64(value: bigint): number[] {
  let n = BigInt.asIntN(64, value);
  const out: number[] = [];
  let more = true;
  while (more) {
    const byte = Number(n & 0x7fn);
    n >>= 7n;
    const signBit = (byte & 0x40) !== 0;
    if ((n === 0n && !signBit) || (n === -1n && signBit)) {
      more = false;
      out.push(byte);
    } else {
      out.push(byte | 0x80);
    }
  }
  return out;
}

function readSleb128_64(bytes: Uint8Array, start: number): { value: bigint; next: number } | null {
  let result = 0n;
  let shift = 0n;
  let pos = start;
  let byte = 0;
  while (pos < bytes.length && shift < 70n) {
    byte = bytes[pos++];
    result |= BigInt(byte & 0x7f) << shift;
    shift += 7n;
    if ((byte & 0x80) === 0) {
      if (shift < 64n && (byte & 0x40) !== 0) {
        result |= -1n << shift;
      }
      return { value: BigInt.asIntN(64, result), next: pos };
    }
  }
  return null;
}

const SECTION_NAMES: Record<number, string> = {
  0: 'custom',
  1: 'type',
  2: 'import',
  3: 'function',
  4: 'table',
  5: 'memory',
  6: 'global',
  7: 'export',
  8: 'start',
  9: 'element',
  10: 'code',
  11: 'data',
  12: 'data-count',
};

export function encodeUnsignedLeb128(value: number): number[] {
  let n = Math.max(0, Math.floor(value)) >>> 0;
  const out: number[] = [];
  do {
    let byte = n & 0x7f;
    n >>>= 7;
    if (n !== 0) byte |= 0x80;
    out.push(byte);
  } while (n !== 0);
  return out;
}

export function encodeSignedLeb128(value: number): number[] {
  // Clamp to signed 32-bit integer range (i32)
  let n = value | 0;
  const out: number[] = [];
  let more = true;
  while (more) {
    const byte = n & 0x7f;
    n >>= 7;
    const signBit = (byte & 0x40) !== 0;
    if ((n === 0 && !signBit) || (n === -1 && signBit)) {
      more = false;
      out.push(byte);
    } else {
      out.push(byte | 0x80);
    }
  }
  return out;
}

function encodeUtf8(str: string): number[] {
  if (typeof TextEncoder !== 'undefined') {
    return Array.from(new TextEncoder().encode(str));
  }
  const bytes: number[] = [];
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code < 0x80) bytes.push(code);
    else if (code < 0x800) bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    else bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
  }
  return bytes;
}

function decodeUtf8(bytes: Uint8Array): string {
  if (typeof TextDecoder !== 'undefined') {
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  }
  return Array.from(bytes)
    .map((b) => String.fromCharCode(b))
    .join('');
}

function makeVector(items: number[][]): number[] {
  const out = [...encodeUnsignedLeb128(items.length)];
  for (const item of items) out.push(...item);
  return out;
}

function makeSection(id: number, payload: number[]): number[] {
  return [id, ...encodeUnsignedLeb128(payload.length), ...payload];
}

function readUleb128(bytes: Uint8Array, start: number): { value: number; next: number } | null {
  let result = 0;
  let shift = 0;
  let pos = start;
  while (pos < bytes.length && shift <= 35) {
    const byte = bytes[pos++];
    result += (byte & 0x7f) * 2 ** shift;
    if ((byte & 0x80) === 0) return { value: result, next: pos };
    shift += 7;
  }
  return null;
}

/**
 * Safe recursive-descent parser & stack-machine emitter for i32 expressions:
 * supports integer literals, parameter references, parentheses, unary minus,
 * and binary +, -, * operators. Never uses eval().
 */
function compileI32Expression(expr: string, paramIndex: Map<string, number>): number[] | null {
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
      while (j < expr.length && /[0-9]/.test(expr[j])) j++;
      if (expr[j] === '.') return null; // Reject floats in strict i32 subset
      tokens.push({ type: 'num', value: expr.slice(i, j) });
      i = j;
      continue;
    }
    if (/[A-Za-z_$]/.test(ch)) {
      let j = i;
      while (j < expr.length && /[A-Za-z0-9_$]/.test(expr[j])) j++;
      tokens.push({ type: 'id', value: expr.slice(i, j) });
      i = j;
      continue;
    }
    if (ch === '+' || ch === '-' || ch === '*' || ch === '/' || ch === '%') {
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

  const parseExpr = (): number[] | null => {
    let left = parseTerm();
    if (!left) return null;
    while (pos < tokens.length && tokens[pos].type === 'op' && (tokens[pos].value === '+' || tokens[pos].value === '-')) {
      const op = tokens[pos++].value;
      const right = parseTerm();
      if (!right) return null;
      left = [...left, ...right, op === '+' ? OP_I32_ADD : OP_I32_SUB];
    }
    return left;
  };

  const parseTerm = (): number[] | null => {
    let left = parseUnary();
    if (!left) return null;
    while (
      pos < tokens.length &&
      tokens[pos].type === 'op' &&
      (tokens[pos].value === '*' || tokens[pos].value === '/' || tokens[pos].value === '%')
    ) {
      const op = tokens[pos++].value;
      const right = parseUnary();
      if (!right) return null;
      const opcode = op === '*' ? OP_I32_MUL : op === '/' ? OP_I32_DIV_S : OP_I32_REM_S;
      left = [...left, ...right, opcode];
    }
    return left;
  };

  const parseUnary = (): number[] | null => {
    if (pos < tokens.length && tokens[pos].type === 'op' && tokens[pos].value === '-') {
      pos++;
      if (pos < tokens.length && tokens[pos].type === 'num') {
        const val = -Number(tokens[pos++].value);
        if (!Number.isSafeInteger(val) || val < -2147483648 || val > 2147483647) return null;
        return [OP_I32_CONST, ...encodeSignedLeb128(val)];
      }
      const operand = parseUnary();
      if (!operand) return null;
      return [OP_I32_CONST, ...encodeSignedLeb128(0), ...operand, OP_I32_SUB];
    }
    return parsePrimary();
  };

  const parsePrimary = (): number[] | null => {
    const tok = tokens[pos];
    if (!tok) return null;
    if (tok.type === 'num') {
      pos++;
      const val = Number(tok.value);
      if (!Number.isSafeInteger(val) || val < -2147483648 || val > 2147483647) return null;
      return [OP_I32_CONST, ...encodeSignedLeb128(val)];
    }
    if (tok.type === 'id') {
      pos++;
      const idx = paramIndex.get(tok.value);
      if (idx === undefined) return null;
      return [OP_LOCAL_GET, ...encodeUnsignedLeb128(idx)];
    }
    if (tok.type === 'lparen') {
      pos++;
      const inner = parseExpr();
      if (!inner || !tokens[pos] || tokens[pos].type !== 'rparen') return null;
      pos++;
      return inner;
    }
    return null;
  };

  const code = parseExpr();
  if (!code || pos !== tokens.length) return null;
  return code;
}

interface LowerableEntry {
  name: string;
  params: string[];
  body: number[];
  kind: 'function' | 'const-getter';
}

function stripParamName(rawParam: string): string | null {
  const cleaned = rawParam.trim();
  if (!cleaned) return null;
  // Accepts TS/JS `a`, `a: number`, `a: i32` or C `int a`, `int32_t a`
  const tsMatch = cleaned.match(/^([A-Za-z_$]\w*)(?:\s*:\s*(?:number|i32|int))?$/);
  if (tsMatch) return tsMatch[1];
  const cMatch = cleaned.match(/^(?:const\s+)?(?:int|int32_t|i32)\s+([A-Za-z_$]\w*)$/);
  if (cMatch) return cMatch[1];
  return null;
}

function extractLowerableFromSource(source: string): {
  entries: LowerableEntry[];
  skipped: string[];
} {
  const entries: LowerableEntry[] = [];
  const skipped: string[] = [];
  const seen = new Set<string>();

  const masked = source
    .replace(/\/\*[\s\S]*?\*\//g, (seg) => seg.replace(/[^\n]/g, ' '))
    .replace(/\/\/[^\n]*/g, '');

  // Match simple exported TS/JS functions: `export function add(a: number, b: number): number { return a + b; }`
  const fnRe =
    /(?:^|\n)\s*(?:export\s+)?(?:(?:function|fn)\s+|(?:int|int32_t)\s+)([A-Za-z_$]\w*)\s*\(([^)]*)\)(?:\s*(?::\s*(?:number|i32|int)|->\s*i32))?\s*\{\s*return\s+([^;{}]+);\s*\}/g;
  let m: RegExpExecArray | null;
  while ((m = fnRe.exec(masked)) !== null) {
    const name = m[1];
    if (seen.has(name)) continue;
    const rawParams = m[2].trim() ? m[2].split(',') : [];
    const params: string[] = [];
    let paramsOk = true;
    for (const rp of rawParams) {
      const p = stripParamName(rp);
      if (!p) {
        paramsOk = false;
        break;
      }
      params.push(p);
    }
    if (!paramsOk) {
      skipped.push(name);
      continue;
    }
    const paramIndex = new Map(params.map((p, idx) => [p, idx]));
    const exprCode = compileI32Expression(m[3], paramIndex);
    if (!exprCode) {
      skipped.push(name);
      continue;
    }
    seen.add(name);
    entries.push({ name, params, body: exprCode, kind: 'function' });
  }

  // Match arrow functions returning numeric expression: `export const mul = (a: number, b: number) => a * b;`
  const arrowRe =
    /(?:^|\n)\s*(?:export\s+)?const\s+([A-Za-z_$]\w*)\s*=\s*\(([^)]*)\)(?:\s*:\s*(?:number|i32))?\s*=>\s*([^;\n{}]+);?/g;
  while ((m = arrowRe.exec(masked)) !== null) {
    const name = m[1];
    if (seen.has(name)) continue;
    const rawParams = m[2].trim() ? m[2].split(',') : [];
    const params: string[] = [];
    let paramsOk = true;
    for (const rp of rawParams) {
      const p = stripParamName(rp);
      if (!p) {
        paramsOk = false;
        break;
      }
      params.push(p);
    }
    if (!paramsOk) {
      skipped.push(name);
      continue;
    }
    const paramIndex = new Map(params.map((p, idx) => [p, idx]));
    const exprCode = compileI32Expression(m[3], paramIndex);
    if (!exprCode) {
      skipped.push(name);
      continue;
    }
    seen.add(name);
    entries.push({ name, params, body: exprCode, kind: 'function' });
  }

  // Match exported integer constant declarations: `export const answer = 42;`
  const constRe = /(?:^|\n)\s*export\s+const\s+([A-Za-z_$]\w*)(?:\s*:\s*(?:number|i32))?\s*=\s*(-?\d+(?:\s*[+\-*/%]\s*-?\d+)*)\s*;/g;
  while ((m = constRe.exec(masked)) !== null) {
    const name = m[1];
    if (seen.has(name)) continue;
    const exprCode = compileI32Expression(m[2], new Map());
    if (!exprCode) {
      skipped.push(name);
      continue;
    }
    seen.add(name);
    entries.push({ name, params: [], body: exprCode, kind: 'const-getter' });
  }

  return { entries, skipped };
}

/**
 * Inspects a WebAssembly binary buffer purely by structural parsing without
 * instantiating or executing any guest code.
 */
export function inspectWasmBinary(bytes: Uint8Array): WasmInspection {
  if (bytes.length < 8) {
    return {
      validHeader: false,
      version: 0,
      byteLength: bytes.length,
      sections: [],
      exports: [],
      runtimeValidated: null,
      error: 'Binary shorter than 8-byte WebAssembly header.',
    };
  }
  const magicOk = WASM_MAGIC.every((b, idx) => bytes[idx] === b);
  if (!magicOk) {
    return {
      validHeader: false,
      version: 0,
      byteLength: bytes.length,
      sections: [],
      exports: [],
      runtimeValidated: null,
      error: 'Invalid WebAssembly magic header (expected \\0asm).',
    };
  }
  const version = bytes[4] | (bytes[5] << 8) | (bytes[6] << 16) | (bytes[7] << 24);
  const sections: WasmSectionInfo[] = [];
  const exports: WasmExportInfo[] = [];
  let pos = 8;

  while (pos < bytes.length) {
    const id = bytes[pos++];
    const sizeInfo = readUleb128(bytes, pos);
    if (!sizeInfo) {
      return {
        validHeader: true,
        version,
        byteLength: bytes.length,
        sections,
        exports,
        runtimeValidated: null,
        error: `Malformed section size LEB128 at offset ${pos}.`,
      };
    }
    pos = sizeInfo.next;
    const sectionStart = pos;
    const sectionEnd = pos + sizeInfo.value;
    if (sectionEnd > bytes.length) {
      return {
        validHeader: true,
        version,
        byteLength: bytes.length,
        sections,
        exports,
        runtimeValidated: null,
        error: `Truncated section ${id} at offset ${sectionStart}.`,
      };
    }
    sections.push({
      id,
      name: SECTION_NAMES[id] ?? `unknown-${id}`,
      size: sizeInfo.value,
      offset: sectionStart,
    });

    if (id === 7) {
      const countInfo = readUleb128(bytes, sectionStart);
      if (countInfo) {
        let ep = countInfo.next;
        for (let k = 0; k < countInfo.value && ep < sectionEnd; k++) {
          const nameLenInfo = readUleb128(bytes, ep);
          if (!nameLenInfo) break;
          ep = nameLenInfo.next;
          const nameEnd = ep + nameLenInfo.value;
          if (nameEnd > sectionEnd) break;
          const name = decodeUtf8(bytes.subarray(ep, nameEnd));
          ep = nameEnd;
          if (ep >= sectionEnd) break;
          const kindByte = bytes[ep++];
          const idxInfo = readUleb128(bytes, ep);
          if (!idxInfo) break;
          ep = idxInfo.next;
          const kind: WasmExportInfo['kind'] =
            kindByte === 0
              ? 'function'
              : kindByte === 1
              ? 'table'
              : kindByte === 2
              ? 'memory'
              : kindByte === 3
              ? 'global'
              : 'unknown';
          exports.push({ name, kind, index: idxInfo.value });
        }
      }
    }

    pos = sectionEnd;
  }

  const internalCheck = validateWasmInternal(bytes);
  const runtimeValidated = internalCheck.valid;

  return {
    validHeader: true,
    version,
    byteLength: bytes.length,
    sections,
    exports,
    runtimeValidated,
  };
}

/**
 * Compiles a safe, verified i32 subset of VUIR v1.0 / source text directly into
 * a real WebAssembly v1 binary module (.wasm). Unsupported declarations are
 * explicitly reported via WASM-001/WASM-002 rather than silently dropped.
 */
export function compileVuirToWasm(module: VuirModule, source?: string): WasmCompileResult {
  const diagnostics: Diagnostic[] = [];
  const entries: LowerableEntry[] = [];
  const skipped = new Set<string>();
  const loweredNames = new Set<string>();

  if (source) {
    const extracted = extractLowerableFromSource(source);
    for (const e of extracted.entries) {
      entries.push(e);
      loweredNames.add(e.name);
    }
    for (const s of extracted.skipped) {
      skipped.add(s);
    }
  }

  // Fallback: lower pure integer Variable nodes directly from VUIR when source text wasn't matched
  for (const node of module.nodes) {
    if (loweredNames.has(node.name)) continue;
    if (node.kind === 'Variable' && typeof node.value === 'string') {
      const exprCode = compileI32Expression(node.value.trim(), new Map());
      if (exprCode) {
        entries.push({ name: node.name, params: [], body: exprCode, kind: 'const-getter' });
        loweredNames.add(node.name);
      } else if (node.meta?.exported) {
        skipped.add(node.name);
      }
    } else if (node.kind === 'Function' && node.meta?.exported) {
      skipped.add(node.name);
    }
  }

  if (entries.length === 0) {
    diagnostics.push({
      code: 'WASM-002',
      severity: 'error',
      category: 'compatibility',
      message: `No declarations in "${module.sourceFile}" matched Valdevra's direct i32 WebAssembly subset.`,
      explanation: 'Direct managed WASM emission supports pure i32 functions and integer constants (+, -, *).',
      suggestion: 'For full language lowering to wasm32-wasi, install Clang/WASI SDK or Rust (wasm32-wasip1).',
      location: { file: module.sourceFile, line: 1, column: 1 },
    });
    return {
      ok: false,
      bytes: new Uint8Array(0),
      byteLength: 0,
      valid: false,
      loweredFunctions: [],
      skippedDeclarations: Array.from(skipped),
      sections: [],
      diagnostics,
      note: 'Direct WASM lowering skipped: no supported i32 exports found.',
    };
  }

  if (skipped.size > 0) {
    diagnostics.push({
      code: 'WASM-001',
      severity: 'warning',
      category: 'compatibility',
      message: `Skipped ${skipped.size} declaration(s) outside the direct i32 WASM subset: ${Array.from(skipped).join(', ')}.`,
      suggestion: 'Use an external WASI toolchain adapter (Clang/WASI SDK, Rust, or TinyGo) for full module lowering.',
      location: { file: module.sourceFile, line: 1, column: 1 },
    });
  }

  // Build deduplicated Type section entries
  const typeIndexByArity = new Map<number, number>();
  const typePayloads: number[][] = [];
  const funcTypeIndices: number[] = [];

  for (const entry of entries) {
    const arity = entry.params.length;
    let tIdx = typeIndexByArity.get(arity);
    if (tIdx === undefined) {
      tIdx = typePayloads.length;
      typeIndexByArity.set(arity, tIdx);
      const paramTypes = Array(arity).fill(VALTYPE_I32);
      typePayloads.push([
        FUNC_TYPE,
        ...encodeUnsignedLeb128(paramTypes.length),
        ...paramTypes,
        1,
        VALTYPE_I32,
      ]);
    }
    funcTypeIndices.push(tIdx);
  }

  const typeSection = makeSection(1, makeVector(typePayloads));
  const funcSection = makeSection(3, makeVector(funcTypeIndices.map((idx) => encodeUnsignedLeb128(idx))));
  const exportSection = makeSection(
    7,
    makeVector(
      entries.map((entry, idx) => {
        const nameBytes = encodeUtf8(entry.name);
        return [...encodeUnsignedLeb128(nameBytes.length), ...nameBytes, EXPORT_FUNC, ...encodeUnsignedLeb128(idx)];
      })
    )
  );
  const codeSection = makeSection(
    10,
    makeVector(
      entries.map((entry) => {
        // 0 local declaration groups + expression bytecode + END
        const body = [0x00, ...entry.body, OP_END];
        return [...encodeUnsignedLeb128(body.length), ...body];
      })
    )
  );

  const raw = [...WASM_MAGIC, ...WASM_VERSION, ...typeSection, ...funcSection, ...exportSection, ...codeSection];
  const bytes = Uint8Array.from(raw);
  const inspection = inspectWasmBinary(bytes);
  const valid = inspection.validHeader && !inspection.error && inspection.runtimeValidated !== false;

  return {
    ok: valid,
    bytes,
    byteLength: bytes.byteLength,
    valid,
    loweredFunctions: entries.map((e) => ({
      name: e.name,
      params: e.params,
      signature: `(${e.params.map(() => 'i32').join(', ')}) -> i32`,
      kind: e.kind,
    })),
    skippedDeclarations: Array.from(skipped),
    sections: inspection.sections,
    diagnostics,
    note: `Emitted WebAssembly v1 binary (${bytes.byteLength} bytes, ${entries.length} exported i32 function(s); runtimeValidated=${String(inspection.runtimeValidated)}).`,
  };
}

// =============================================================================
// Independent Valdevra WebAssembly Decoder, Validator, Interpreter & WAT Parser
// Zero host WebAssembly.validate / WebAssembly.instantiate delegation.
// =============================================================================

function readSleb128_32(bytes: Uint8Array, start: number): { value: number; next: number } | null {
  let result = 0;
  let shift = 0;
  let pos = start;
  let byte = 0;
  while (pos < bytes.length && shift < 35) {
    byte = bytes[pos++];
    result |= (byte & 0x7f) << shift;
    shift += 7;
    if ((byte & 0x80) === 0) {
      if (shift < 32 && (byte & 0x40) !== 0) {
        result |= ~0 << shift;
      }
      return { value: result | 0, next: pos };
    }
  }
  return null;
}

interface DecodedFuncType {
  params: number[];
  results: number[];
}

interface DecodedFuncBody {
  locals: number[];
  code: Uint8Array;
}

interface DecodedGlobal {
  valType: number;
  mutable: boolean;
  initValue: number | bigint;
}

interface DecodedDataSegment {
  mode: 'active' | 'passive';
  offset: number;
  bytes: Uint8Array;
}

interface DecodedImport {
  module: string;
  name: string;
  kind: 'function' | 'table' | 'memory' | 'global' | 'unknown';
  typeIndex?: number;
}

interface DecodedTable {
  elemType: number;
  min: number;
  max?: number;
}

interface DecodedElementSegment {
  tableIndex: number;
  offset: number;
  funcIndices: number[];
}

interface DecodedWasmModule {
  types: DecodedFuncType[];
  imports: DecodedImport[];
  importedFuncCount: number;
  funcTypeIndices: number[];
  tables: DecodedTable[];
  memories: Array<{ min: number; max?: number }>;
  globals: DecodedGlobal[];
  exports: WasmExportInfo[];
  elements: DecodedElementSegment[];
  dataCount?: number;
  bodies: DecodedFuncBody[];
  dataSegments: DecodedDataSegment[];
}

function decodeWasmModuleInternal(bytes: Uint8Array): { module?: DecodedWasmModule; error?: string } {
  if (bytes.length < 8) return { error: 'Binary shorter than 8-byte WebAssembly header.' };
  if (!WASM_MAGIC.every((b, idx) => bytes[idx] === b)) return { error: 'Invalid WebAssembly magic header.' };
  const version = bytes[4] | (bytes[5] << 8) | (bytes[6] << 16) | (bytes[7] << 24);
  if (version !== 1) return { error: `Unsupported WebAssembly binary version ${version}.` };

  const types: DecodedFuncType[] = [];
  const imports: DecodedImport[] = [];
  let importedFuncCount = 0;
  const funcTypeIndices: number[] = [];
  const tables: DecodedTable[] = [];
  const memories: Array<{ min: number; max?: number }> = [];
  const globals: DecodedGlobal[] = [];
  const exports: WasmExportInfo[] = [];
  const elements: DecodedElementSegment[] = [];
  let dataCount: number | undefined;
  const bodies: DecodedFuncBody[] = [];
  const dataSegments: DecodedDataSegment[] = [];

  // W3C WebAssembly 2.0 section order places DataCount (12) between Element (9) and Code (10)
  const sectionOrder = (id: number) => (id === 12 ? 9.5 : id);
  let lastOrder = 0;
  let pos = 8;
  while (pos < bytes.length) {
    const id = bytes[pos++];
    const sizeInfo = readUleb128(bytes, pos);
    if (!sizeInfo) return { error: `Malformed section size at offset ${pos}.` };
    pos = sizeInfo.next;
    const end = pos + sizeInfo.value;
    if (end > bytes.length) return { error: `Truncated section ${id} at offset ${pos}.` };
    if (id !== 0) {
      const ord = sectionOrder(id);
      if (ord <= lastOrder) return { error: `Out-of-order or duplicate section id ${id}.` };
      lastOrder = ord;
    }

    if (id === 1) {
      const count = readUleb128(bytes, pos);
      if (!count) return { error: 'Malformed type section count.' };
      let p = count.next;
      for (let i = 0; i < count.value; i++) {
        if (bytes[p++] !== FUNC_TYPE) return { error: `Invalid type tag in type entry ${i}.` };
        const pCount = readUleb128(bytes, p);
        if (!pCount) return { error: `Malformed param count in type entry ${i}.` };
        p = pCount.next;
        const params: number[] = [];
        for (let k = 0; k < pCount.value; k++) {
          if (p >= end) return { error: 'Truncated param type vector.' };
          params.push(bytes[p++]);
        }
        const rCount = readUleb128(bytes, p);
        if (!rCount) return { error: `Malformed result count in type entry ${i}.` };
        p = rCount.next;
        const results: number[] = [];
        for (let k = 0; k < rCount.value; k++) {
          if (p >= end) return { error: 'Truncated result type vector.' };
          results.push(bytes[p++]);
        }
        types.push({ params, results });
      }
      if (p !== end) return { error: 'Trailing bytes in type section.' };
    } else if (id === 2) {
      const count = readUleb128(bytes, pos);
      if (!count) return { error: 'Malformed import section count.' };
      let p = count.next;
      for (let i = 0; i < count.value; i++) {
        const modLen = readUleb128(bytes, p);
        if (!modLen) return { error: `Malformed import module length at index ${i}.` };
        p = modLen.next;
        if (p + modLen.value > end) return { error: 'Truncated import module name.' };
        const modName = decodeUtf8(bytes.subarray(p, p + modLen.value));
        p += modLen.value;
        const fieldLen = readUleb128(bytes, p);
        if (!fieldLen) return { error: `Malformed import field length at index ${i}.` };
        p = fieldLen.next;
        if (p + fieldLen.value >= end) return { error: 'Truncated import field name.' };
        const fieldName = decodeUtf8(bytes.subarray(p, p + fieldLen.value));
        p += fieldLen.value;
        const kindByte = bytes[p++];
        if (kindByte === 0) {
          const ti = readUleb128(bytes, p);
          if (!ti) return { error: `Malformed function import type index for "${modName}.${fieldName}".` };
          p = ti.next;
          imports.push({ module: modName, name: fieldName, kind: 'function', typeIndex: ti.value });
          importedFuncCount += 1;
        } else {
          return { error: `Unsupported import kind ${kindByte} for "${modName}.${fieldName}".` };
        }
      }
      if (p !== end) return { error: 'Trailing bytes in import section.' };
    } else if (id === 3) {
      const count = readUleb128(bytes, pos);
      if (!count) return { error: 'Malformed function section count.' };
      let p = count.next;
      for (let i = 0; i < count.value; i++) {
        const ti = readUleb128(bytes, p);
        if (!ti) return { error: `Malformed type index for function ${i}.` };
        funcTypeIndices.push(ti.value);
        p = ti.next;
      }
      if (p !== end) return { error: 'Trailing bytes in function section.' };
    } else if (id === 4) {
      const count = readUleb128(bytes, pos);
      if (!count) return { error: 'Malformed table section count.' };
      let p = count.next;
      for (let i = 0; i < count.value; i++) {
        if (p >= end) return { error: 'Truncated table entry.' };
        const elemType = bytes[p++];
        if (elemType !== FUNCREF_TYPE) return { error: `Table ${i}: only funcref (0x70) element type supported.` };
        if (p >= end) return { error: 'Truncated table limits flag.' };
        const flags = bytes[p++];
        if (flags !== 0 && flags !== 1) return { error: `Table ${i}: invalid limits flag ${flags}.` };
        const min = readUleb128(bytes, p);
        if (!min) return { error: 'Malformed table min size.' };
        p = min.next;
        let max: number | undefined;
        if (flags === 1) {
          const maxInfo = readUleb128(bytes, p);
          if (!maxInfo) return { error: 'Malformed table max size.' };
          max = maxInfo.value;
          p = maxInfo.next;
          if (max < min.value) return { error: `Table ${i}: max (${max}) is less than min (${min.value}).` };
        }
        tables.push({ elemType, min: min.value, max });
      }
      if (p !== end) return { error: 'Trailing bytes in table section.' };
    } else if (id === 5) {
      const count = readUleb128(bytes, pos);
      if (!count) return { error: 'Malformed memory section count.' };
      let p = count.next;
      for (let i = 0; i < count.value; i++) {
        const flags = bytes[p++];
        const min = readUleb128(bytes, p);
        if (!min) return { error: 'Malformed memory min pages.' };
        p = min.next;
        let max: number | undefined;
        if (flags === 1) {
          const maxInfo = readUleb128(bytes, p);
          if (!maxInfo) return { error: 'Malformed memory max pages.' };
          max = maxInfo.value;
          p = maxInfo.next;
        }
        memories.push({ min: min.value, max });
      }
      if (p !== end) return { error: 'Trailing bytes in memory section.' };
    } else if (id === 6) {
      const count = readUleb128(bytes, pos);
      if (!count) return { error: 'Malformed global section count.' };
      let p = count.next;
      for (let i = 0; i < count.value; i++) {
        const valType = bytes[p++];
        const mutable = bytes[p++] === 1;
        const initOp = bytes[p++];
        let initValue: number | bigint = 0;
        if (initOp === OP_I32_CONST) {
          const init = readSleb128_32(bytes, p);
          if (!init) return { error: `Global ${i}: malformed init constant.` };
          initValue = init.value;
          p = init.next;
        } else if (initOp === OP_I64_CONST) {
          const init = readSleb128_64(bytes, p);
          if (!init) return { error: `Global ${i}: malformed i64.const init constant.` };
          initValue = init.value;
          p = init.next;
        } else if (initOp === OP_F32_CONST) {
          if (p + 4 > end) return { error: `Global ${i}: truncated f32.const init constant.` };
          initValue = readF32Le(bytes, p);
          p += 4;
        } else if (initOp === OP_F64_CONST) {
          if (p + 8 > end) return { error: `Global ${i}: truncated f64.const init constant.` };
          initValue = readF64Le(bytes, p);
          p += 8;
        } else {
          return { error: `Global ${i}: only i32.const/i64.const/f32.const/f64.const init supported.` };
        }
        if (bytes[p++] !== OP_END) return { error: `Global ${i}: missing END after init expr.` };
        globals.push({ valType, mutable, initValue });
      }
      if (p !== end) return { error: 'Trailing bytes in global section.' };
    } else if (id === 7) {
      const count = readUleb128(bytes, pos);
      if (!count) return { error: 'Malformed export section count.' };
      let p = count.next;
      for (let i = 0; i < count.value; i++) {
        const nLen = readUleb128(bytes, p);
        if (!nLen) return { error: `Malformed export name length at index ${i}.` };
        p = nLen.next;
        if (p + nLen.value >= end) return { error: 'Truncated export entry.' };
        const name = decodeUtf8(bytes.subarray(p, p + nLen.value));
        p += nLen.value;
        const kindByte = bytes[p++];
        const idxInfo = readUleb128(bytes, p);
        if (!idxInfo) return { error: `Malformed export index for "${name}".` };
        p = idxInfo.next;
        const kind: WasmExportInfo['kind'] =
          kindByte === 0 ? 'function' : kindByte === 1 ? 'table' : kindByte === 2 ? 'memory' : kindByte === 3 ? 'global' : 'unknown';
        exports.push({ name, kind, index: idxInfo.value });
      }
      if (p !== end) return { error: 'Trailing bytes in export section.' };
    } else if (id === 9) {
      const count = readUleb128(bytes, pos);
      if (!count) return { error: 'Malformed element section count.' };
      let p = count.next;
      for (let i = 0; i < count.value; i++) {
        if (p >= end) return { error: `Element segment ${i}: truncated mode.` };
        const mode = bytes[p++];
        if (mode !== 0) return { error: `Element segment ${i}: only active table 0 supported.` };
        if (bytes[p++] !== OP_I32_CONST) return { error: `Element segment ${i}: only i32.const offset supported.` };
        const off = readSleb128_32(bytes, p);
        if (!off) return { error: `Element segment ${i}: malformed offset.` };
        p = off.next;
        if (bytes[p++] !== OP_END) return { error: `Element segment ${i}: missing END after offset expr.` };
        const fCount = readUleb128(bytes, p);
        if (!fCount) return { error: `Element segment ${i}: malformed function count.` };
        p = fCount.next;
        const funcIndices: number[] = [];
        for (let k = 0; k < fCount.value; k++) {
          const fi = readUleb128(bytes, p);
          if (!fi) return { error: `Element segment ${i}: malformed function index ${k}.` };
          funcIndices.push(fi.value);
          p = fi.next;
        }
        elements.push({ tableIndex: 0, offset: off.value, funcIndices });
      }
      if (p !== end) return { error: 'Trailing bytes in element section.' };
    } else if (id === 10) {
      const count = readUleb128(bytes, pos);
      if (!count) return { error: 'Malformed code section count.' };
      let p = count.next;
      for (let i = 0; i < count.value; i++) {
        const bSize = readUleb128(bytes, p);
        if (!bSize) return { error: `Malformed body size for function ${i}.` };
        p = bSize.next;
        const bEnd = p + bSize.value;
        if (bEnd > end) return { error: `Truncated function body ${i}.` };
        const lGroupCount = readUleb128(bytes, p);
        if (!lGroupCount) return { error: `Malformed local decl count for function ${i}.` };
        let bp = lGroupCount.next;
        const locals: number[] = [];
        for (let g = 0; g < lGroupCount.value; g++) {
          const lCount = readUleb128(bytes, bp);
          if (!lCount) return { error: `Malformed local count in function ${i}.` };
          bp = lCount.next;
          if (bp >= bEnd) return { error: `Truncated local type in function ${i}.` };
          const lType = bytes[bp++];
          for (let c = 0; c < lCount.value; c++) locals.push(lType);
        }
        bodies.push({ locals, code: bytes.subarray(bp, bEnd) });
        p = bEnd;
      }
      if (p !== end) return { error: 'Trailing bytes in code section.' };
    } else if (id === 12) {
      const count = readUleb128(bytes, pos);
      if (!count || count.next !== end) return { error: 'Malformed data-count section.' };
      dataCount = count.value;
    } else if (id === 11) {
      const count = readUleb128(bytes, pos);
      if (!count) return { error: 'Malformed data section count.' };
      let p = count.next;
      for (let i = 0; i < count.value; i++) {
        if (p >= end) return { error: `Data segment ${i}: truncated mode.` };
        const mode = bytes[p++];
        if (mode === 0) {
          if (bytes[p++] !== OP_I32_CONST) return { error: `Data segment ${i}: only i32.const offset supported.` };
          const off = readSleb128_32(bytes, p);
          if (!off) return { error: `Data segment ${i}: malformed offset.` };
          p = off.next;
          if (bytes[p++] !== OP_END) return { error: `Data segment ${i}: missing END after offset expr.` };
          const len = readUleb128(bytes, p);
          if (!len || len.next + len.value > end) return { error: `Data segment ${i}: truncated payload.` };
          p = len.next;
          dataSegments.push({ mode: 'active', offset: off.value, bytes: bytes.subarray(p, p + len.value) });
          p += len.value;
        } else if (mode === 1) {
          const len = readUleb128(bytes, p);
          if (!len || len.next + len.value > end) return { error: `Data segment ${i}: truncated passive payload.` };
          p = len.next;
          dataSegments.push({ mode: 'passive', offset: 0, bytes: bytes.subarray(p, p + len.value) });
          p += len.value;
        } else {
          return { error: `Data segment ${i}: unsupported mode ${mode} (expected active 0 or passive 1).` };
        }
      }
      if (p !== end) return { error: 'Trailing bytes in data section.' };
    }
    pos = end;
  }

  return { module: { types, imports, importedFuncCount, funcTypeIndices, tables, memories, globals, exports, elements, dataCount, bodies, dataSegments } };
}

export interface WasmValidationReport {
  valid: boolean;
  engine: 'valdevra-internal-wasm-validator';
  errors: string[];
  functionCount: number;
  exportCount: number;
  tableCount: number;
  elementCount: number;
  memoryCount: number;
  globalCount: number;
}

type WasmStackType = 'i32' | 'i64' | 'f32' | 'f64' | 'unknown';

function stackTypeOf(vt: number): WasmStackType {
  if (vt === VALTYPE_F64) return 'f64';
  if (vt === VALTYPE_F32) return 'f32';
  if (vt === VALTYPE_I64) return 'i64';
  return 'i32';
}

interface ValidatorCtrlFrame {
  kind: 'block' | 'loop' | 'if' | 'func';
  startHeight: number;
  resultTypes: WasmStackType[];
  labelTypes: WasmStackType[];
  unreachable: boolean;
  hasElse: boolean;
}

/**
 * 100% Valdevra-owned WebAssembly structural & operand-stack type validator.
 * Validates headers, sections, tables, elements, memories, globals, structured
 * control flow (block/loop/if/else/br/br_if), polymorphic unreachable stacks,
 * call/call_indirect signatures, and instruction bounds without host delegation.
 */
export function validateWasmInternal(bytes: Uint8Array): WasmValidationReport {
  const decoded = decodeWasmModuleInternal(bytes);
  if (!decoded.module) {
    return {
      valid: false,
      engine: 'valdevra-internal-wasm-validator',
      errors: [decoded.error ?? 'Unknown decode error.'],
      functionCount: 0,
      exportCount: 0,
      tableCount: 0,
      elementCount: 0,
      memoryCount: 0,
      globalCount: 0,
    };
  }
  const mod = decoded.module;
  const errors: string[] = [];

  if (mod.funcTypeIndices.length !== mod.bodies.length) {
    errors.push(`Function section count (${mod.funcTypeIndices.length}) does not match code section count (${mod.bodies.length}).`);
  }
  if (mod.dataCount !== undefined && mod.dataCount !== mod.dataSegments.length) {
    errors.push(`DataCount section (${mod.dataCount}) does not match data section count (${mod.dataSegments.length}).`);
  }

  const funcImports = mod.imports.filter((imp) => imp.kind === 'function');
  const totalFunctions = mod.importedFuncCount + mod.funcTypeIndices.length;
  for (const imp of mod.imports) {
    if (imp.kind === 'function' && (imp.typeIndex === undefined || !mod.types[imp.typeIndex])) {
      errors.push(`Import "${imp.module}.${imp.name}" references invalid type index ${imp.typeIndex}.`);
    }
  }

  const getFuncSig = (funcIdx: number): DecodedFuncType | undefined => {
    if (funcIdx < funcImports.length) {
      const ti = funcImports[funcIdx].typeIndex;
      return ti !== undefined ? mod.types[ti] : undefined;
    }
    const ti = mod.funcTypeIndices[funcIdx - funcImports.length];
    return ti !== undefined ? mod.types[ti] : undefined;
  };

  for (let ei = 0; ei < mod.elements.length; ei++) {
    const elem = mod.elements[ei];
    if (elem.tableIndex >= mod.tables.length) {
      errors.push(`Element segment ${ei} references out-of-range table index ${elem.tableIndex}.`);
    }
    for (const fi of elem.funcIndices) {
      if (fi >= totalFunctions) {
        errors.push(`Element segment ${ei} references out-of-range function index ${fi}.`);
      }
    }
  }

  const seenExports = new Set<string>();
  for (const exp of mod.exports) {
    if (seenExports.has(exp.name)) errors.push(`Duplicate export name "${exp.name}".`);
    seenExports.add(exp.name);
    if (exp.kind === 'function' && exp.index >= totalFunctions) {
      errors.push(`Export "${exp.name}" references out-of-range function index ${exp.index}.`);
    }
    if (exp.kind === 'table' && exp.index >= mod.tables.length) {
      errors.push(`Export "${exp.name}" references out-of-range table index ${exp.index}.`);
    }
    if (exp.kind === 'memory' && exp.index >= mod.memories.length) {
      errors.push(`Export "${exp.name}" references out-of-range memory index ${exp.index}.`);
    }
    if (exp.kind === 'global' && exp.index >= mod.globals.length) {
      errors.push(`Export "${exp.name}" references out-of-range global index ${exp.index}.`);
    }
  }

  for (let fi = 0; fi < mod.funcTypeIndices.length && fi < mod.bodies.length; fi++) {
    const tIdx = mod.funcTypeIndices[fi];
    const sig = mod.types[tIdx];
    if (!sig) {
      errors.push(`Function ${fi} references invalid type index ${tIdx}.`);
      continue;
    }
    const body = mod.bodies[fi];
    const localTypes: number[] = [...sig.params, ...body.locals];
    const totalLocals = localTypes.length;
    const fnResultTypes: WasmStackType[] = sig.results.map(stackTypeOf);
    const stack: WasmStackType[] = [];
    const ctrlStack: ValidatorCtrlFrame[] = [{
      kind: 'func',
      startHeight: 0,
      resultTypes: fnResultTypes,
      labelTypes: fnResultTypes,
      unreachable: false,
      hasElse: false,
    }];

    const popOne = (expected: WasmStackType | 'any', ctx: string): WasmStackType | null => {
      const frame = ctrlStack[ctrlStack.length - 1];
      if (!frame) return null;
      if (stack.length === frame.startHeight) {
        if (frame.unreachable) return expected === 'any' ? 'unknown' : expected;
        errors.push(`Function ${fi}: operand stack underflow at ${ctx}.`);
        return null;
      }
      const actual = stack.pop()!;
      if (expected !== 'any' && actual !== 'unknown' && actual !== expected) {
        errors.push(`Function ${fi}: type mismatch at ${ctx} (expected ${expected}, got ${actual}).`);
        return null;
      }
      return actual;
    };

    const popTypes = (types: WasmStackType[], ctx: string): boolean => {
      for (let i = types.length - 1; i >= 0; i--) {
        if (popOne(types[i], ctx) === null) return false;
      }
      return true;
    };

    const pushTypes = (types: WasmStackType[]) => {
      for (const t of types) stack.push(t);
    };

    const parseBlockResults = (bt: number): WasmStackType[] | null => {
      if (bt === BLOCKTYPE_EMPTY) return [];
      if (bt === VALTYPE_I32) return ['i32'];
      if (bt === VALTYPE_I64) return ['i64'];
      if (bt === VALTYPE_F32) return ['f32'];
      if (bt === VALTYPE_F64) return ['f64'];
      errors.push(`Function ${fi}: unsupported block type 0x${bt.toString(16)}.`);
      return null;
    };

    let p = 0;
    let failed = false;
    while (p < body.code.length && !failed) {
      const op = body.code[p++];
      if (op === OP_BLOCK || op === OP_LOOP || op === OP_IF) {
        if (p >= body.code.length) {
          errors.push(`Function ${fi}: truncated block type.`);
          failed = true;
          break;
        }
        const bt = body.code[p++];
        const resultTypes = parseBlockResults(bt);
        if (!resultTypes) { failed = true; break; }
        if (op === OP_IF) {
          if (popOne('i32', 'if condition') === null) { failed = true; break; }
        }
        ctrlStack.push({
          kind: op === OP_BLOCK ? 'block' : op === OP_LOOP ? 'loop' : 'if',
          startHeight: stack.length,
          resultTypes,
          labelTypes: op === OP_LOOP ? [] : resultTypes,
          unreachable: false,
          hasElse: false,
        });
      } else if (op === OP_ELSE) {
        const top = ctrlStack[ctrlStack.length - 1];
        if (!top || top.kind !== 'if') {
          errors.push(`Function ${fi}: unexpected ELSE outside IF block.`);
          failed = true;
          break;
        }
        if (top.hasElse) {
          errors.push(`Function ${fi}: duplicate ELSE in IF block.`);
          failed = true;
          break;
        }
        if (!popTypes(top.resultTypes, 'else branch')) { failed = true; break; }
        if (stack.length !== top.startHeight && !top.unreachable) {
          errors.push(`Function ${fi}: leftover operand(s) at ELSE branch.`);
          failed = true;
          break;
        }
        stack.length = top.startHeight;
        top.unreachable = false;
        top.hasElse = true;
      } else if (op === OP_END) {
        const top = ctrlStack[ctrlStack.length - 1];
        if (!top) {
          errors.push(`Function ${fi}: unmatched END.`);
          failed = true;
          break;
        }
        if (top.kind === 'if' && !top.hasElse && top.resultTypes.length > 0) {
          errors.push(`Function ${fi}: IF block with result type requires an ELSE branch.`);
          failed = true;
          break;
        }
        if (!popTypes(top.resultTypes, 'end')) { failed = true; break; }
        if (stack.length !== top.startHeight && !top.unreachable) {
          errors.push(`Function ${fi}: operand stack height mismatch at END (extra ${stack.length - top.startHeight} value(s)).`);
          failed = true;
          break;
        }
        ctrlStack.pop();
        stack.length = top.startHeight;
        pushTypes(top.resultTypes);
      } else if (op === OP_BR || op === OP_BR_IF) {
        const depth = readUleb128(body.code, p);
        if (!depth || depth.value >= ctrlStack.length) {
          errors.push(`Function ${fi}: branch depth out of range.`);
          failed = true;
          break;
        }
        p = depth.next;
        const target = ctrlStack[ctrlStack.length - 1 - depth.value];
        if (op === OP_BR_IF) {
          if (popOne('i32', 'br_if condition') === null) { failed = true; break; }
          if (!popTypes(target.labelTypes, 'br_if')) { failed = true; break; }
          pushTypes(target.labelTypes);
        } else {
          if (!popTypes(target.labelTypes, 'br')) { failed = true; break; }
          const cur = ctrlStack[ctrlStack.length - 1];
          stack.length = cur.startHeight;
          cur.unreachable = true;
        }
      } else if (op === OP_RETURN) {
        if (!popTypes(fnResultTypes, 'return')) { failed = true; break; }
        const cur = ctrlStack[ctrlStack.length - 1];
        stack.length = cur.startHeight;
        cur.unreachable = true;
      } else if (op === OP_LOCAL_GET) {
        const idx = readUleb128(body.code, p);
        if (!idx || idx.value >= totalLocals) {
          errors.push(`Function ${fi}: invalid local index.`);
          failed = true;
          break;
        }
        p = idx.next;
        stack.push(stackTypeOf(localTypes[idx.value]));
      } else if (op === OP_LOCAL_SET) {
        const idx = readUleb128(body.code, p);
        if (!idx || idx.value >= totalLocals) {
          errors.push(`Function ${fi}: invalid local index.`);
          failed = true;
          break;
        }
        p = idx.next;
        if (popOne(stackTypeOf(localTypes[idx.value]), 'local.set') === null) { failed = true; break; }
      } else if (op === OP_LOCAL_TEE) {
        const idx = readUleb128(body.code, p);
        if (!idx || idx.value >= totalLocals) {
          errors.push(`Function ${fi}: invalid local index.`);
          failed = true;
          break;
        }
        p = idx.next;
        const lt = stackTypeOf(localTypes[idx.value]);
        if (popOne(lt, 'local.tee') === null) { failed = true; break; }
        stack.push(lt);
      } else if (op === OP_GLOBAL_GET || op === OP_GLOBAL_SET) {
        const idx = readUleb128(body.code, p);
        if (!idx || idx.value >= mod.globals.length) {
          errors.push(`Function ${fi}: invalid global index.`);
          failed = true;
          break;
        }
        if (op === OP_GLOBAL_SET && !mod.globals[idx.value].mutable) {
          errors.push(`Function ${fi}: global.set targets immutable global ${idx.value}.`);
          failed = true;
          break;
        }
        p = idx.next;
        const gt = stackTypeOf(mod.globals[idx.value].valType);
        if (op === OP_GLOBAL_GET) {
          stack.push(gt);
        } else if (popOne(gt, 'global.set') === null) {
          failed = true;
          break;
        }
      } else if (op >= OP_I32_LOAD && op <= OP_I64_STORE32) {
        if (mod.memories.length === 0) {
          errors.push(`Function ${fi}: memory instruction used with no declared memory.`);
          failed = true;
          break;
        }
        const align = readUleb128(body.code, p);
        if (!align) { errors.push(`Function ${fi}: malformed memarg align.`); failed = true; break; }
        p = align.next;
        const offset = readUleb128(body.code, p);
        if (!offset) { errors.push(`Function ${fi}: malformed memarg offset.`); failed = true; break; }
        p = offset.next;
        if (
          op === OP_I32_LOAD || op === OP_I32_LOAD8_S || op === OP_I32_LOAD8_U ||
          op === OP_I32_LOAD16_S || op === OP_I32_LOAD16_U
        ) {
          if (popOne('i32', 'load address') === null) { failed = true; break; }
          stack.push('i32');
        } else if (
          op === OP_I64_LOAD || op === OP_I64_LOAD8_S || op === OP_I64_LOAD8_U ||
          op === OP_I64_LOAD16_S || op === OP_I64_LOAD16_U ||
          op === OP_I64_LOAD32_S || op === OP_I64_LOAD32_U
        ) {
          if (popOne('i32', 'i64 load address') === null) { failed = true; break; }
          stack.push('i64');
        } else if (op === OP_I64_STORE || op === OP_I64_STORE8 || op === OP_I64_STORE16 || op === OP_I64_STORE32) {
          if (popOne('i64', 'i64 store value') === null) { failed = true; break; }
          if (popOne('i32', 'i64 store address') === null) { failed = true; break; }
        } else if (op === OP_F32_LOAD) {
          if (popOne('i32', 'f32.load address') === null) { failed = true; break; }
          stack.push('f32');
        } else if (op === OP_F32_STORE) {
          if (popOne('f32', 'f32.store value') === null) { failed = true; break; }
          if (popOne('i32', 'f32.store address') === null) { failed = true; break; }
        } else if (op === OP_F64_LOAD) {
          if (popOne('i32', 'f64.load address') === null) { failed = true; break; }
          stack.push('f64');
        } else if (op === OP_F64_STORE) {
          if (popOne('f64', 'f64.store value') === null) { failed = true; break; }
          if (popOne('i32', 'f64.store address') === null) { failed = true; break; }
        } else {
          if (popOne('i32', 'store value') === null) { failed = true; break; }
          if (popOne('i32', 'store address') === null) { failed = true; break; }
        }
      } else if (op === OP_MEMORY_SIZE || op === OP_MEMORY_GROW) {
        if (mod.memories.length === 0) {
          errors.push(`Function ${fi}: memory op used with no declared memory.`);
          failed = true;
          break;
        }
        p++; // reserved 0x00 byte
        if (op === OP_MEMORY_GROW) {
          if (popOne('i32', 'memory.grow') === null) { failed = true; break; }
        }
        stack.push('i32');
      } else if (op === OP_I32_CONST) {
        const imm = readSleb128_32(body.code, p);
        if (!imm) {
          errors.push(`Function ${fi}: malformed i32.const immediate.`);
          failed = true;
          break;
        }
        p = imm.next;
        stack.push('i32');
      } else if (op === OP_I64_CONST) {
        const imm = readSleb128_64(body.code, p);
        if (!imm) {
          errors.push(`Function ${fi}: malformed i64.const immediate.`);
          failed = true;
          break;
        }
        p = imm.next;
        stack.push('i64');
      } else if (op === OP_I64_EQZ) {
        if (popOne('i64', 'i64.eqz') === null) { failed = true; break; }
        stack.push('i32');
      } else if (op === OP_I64_CLZ || op === OP_I64_CTZ || op === OP_I64_POPCNT) {
        if (popOne('i64', 'i64 unary') === null) { failed = true; break; }
        stack.push('i64');
      } else if (op >= OP_I64_ADD && op <= OP_I64_ROTR) {
        if (popOne('i64', 'i64 binary rhs') === null || popOne('i64', 'i64 binary lhs') === null) { failed = true; break; }
        stack.push('i64');
      } else if (op >= OP_I64_EQ && op <= OP_I64_GE_U) {
        if (popOne('i64', 'i64 cmp rhs') === null || popOne('i64', 'i64 cmp lhs') === null) { failed = true; break; }
        stack.push('i32');
      } else if (op === OP_I32_WRAP_I64) {
        if (popOne('i64', 'i32.wrap_i64') === null) { failed = true; break; }
        stack.push('i32');
      } else if (op === OP_I64_EXTEND_I32_S || op === OP_I64_EXTEND_I32_U) {
        if (popOne('i32', 'i64.extend_i32') === null) { failed = true; break; }
        stack.push('i64');
      } else if (op === OP_F32_CONST) {
        if (p + 4 > body.code.length) {
          errors.push(`Function ${fi}: truncated f32.const immediate.`);
          failed = true;
          break;
        }
        p += 4;
        stack.push('f32');
      } else if (op === OP_F64_CONST) {
        if (p + 8 > body.code.length) {
          errors.push(`Function ${fi}: truncated f64.const immediate.`);
          failed = true;
          break;
        }
        p += 8;
        stack.push('f64');
      } else if (op === OP_F32_ABS || op === OP_F32_NEG || op === OP_F32_SQRT) {
        if (popOne('f32', 'f32 unary') === null) { failed = true; break; }
        stack.push('f32');
      } else if (op === OP_F32_ADD || op === OP_F32_SUB || op === OP_F32_MUL || op === OP_F32_DIV) {
        if (popOne('f32', 'f32 binary rhs') === null || popOne('f32', 'f32 binary lhs') === null) { failed = true; break; }
        stack.push('f32');
      } else if (op === OP_F32_EQ || op === OP_F32_NE || op === OP_F32_LT || op === OP_F32_GT || op === OP_F32_LE || op === OP_F32_GE) {
        if (popOne('f32', 'f32 cmp rhs') === null || popOne('f32', 'f32 cmp lhs') === null) { failed = true; break; }
        stack.push('i32');
      } else if (op === OP_F32_CONVERT_I32_S) {
        if (popOne('i32', 'f32.convert_i32_s') === null) { failed = true; break; }
        stack.push('f32');
      } else if (op === OP_I32_TRUNC_F32_S) {
        if (popOne('f32', 'i32.trunc_f32_s') === null) { failed = true; break; }
        stack.push('i32');
      } else if (op === OP_F32_DEMOTE_F64) {
        if (popOne('f64', 'f32.demote_f64') === null) { failed = true; break; }
        stack.push('f32');
      } else if (op === OP_F64_PROMOTE_F32) {
        if (popOne('f32', 'f64.promote_f32') === null) { failed = true; break; }
        stack.push('f64');
      } else if (op === OP_F64_ABS || op === OP_F64_NEG || op === OP_F64_SQRT) {
        if (popOne('f64', 'f64 unary') === null) { failed = true; break; }
        stack.push('f64');
      } else if (op === OP_F64_ADD || op === OP_F64_SUB || op === OP_F64_MUL || op === OP_F64_DIV) {
        if (popOne('f64', 'f64 binary rhs') === null || popOne('f64', 'f64 binary lhs') === null) { failed = true; break; }
        stack.push('f64');
      } else if (op === OP_F64_EQ || op === OP_F64_NE || op === OP_F64_LT || op === OP_F64_GT || op === OP_F64_LE || op === OP_F64_GE) {
        if (popOne('f64', 'f64 cmp rhs') === null || popOne('f64', 'f64 cmp lhs') === null) { failed = true; break; }
        stack.push('i32');
      } else if (op === OP_F64_CONVERT_I32_S) {
        if (popOne('i32', 'f64.convert_i32_s') === null) { failed = true; break; }
        stack.push('f64');
      } else if (op === OP_I32_TRUNC_F64_S) {
        if (popOne('f64', 'i32.trunc_f64_s') === null) { failed = true; break; }
        stack.push('i32');
      } else if (op === OP_CALL) {
        const idx = readUleb128(body.code, p);
        if (!idx || idx.value >= totalFunctions) {
          errors.push(`Function ${fi}: invalid call target index.`);
          failed = true;
          break;
        }
        p = idx.next;
        const calleeSig = getFuncSig(idx.value);
        if (!calleeSig) { errors.push(`Function ${fi}: missing signature for call target ${idx.value}.`); failed = true; break; }
        if (!popTypes(calleeSig.params.map(stackTypeOf), `call ${idx.value}`)) { failed = true; break; }
        pushTypes(calleeSig.results.map(stackTypeOf));
      } else if (op === OP_CALL_INDIRECT) {
        const typeIdx = readUleb128(body.code, p);
        if (!typeIdx || !mod.types[typeIdx.value]) {
          errors.push(`Function ${fi}: invalid type index in call_indirect.`);
          failed = true;
          break;
        }
        p = typeIdx.next;
        const tableIdx = readUleb128(body.code, p);
        if (!tableIdx || tableIdx.value >= mod.tables.length) {
          errors.push(`Function ${fi}: invalid table index in call_indirect (no matching table declared).`);
          failed = true;
          break;
        }
        p = tableIdx.next;
        const calleeSig = mod.types[typeIdx.value];
        if (popOne('i32', 'call_indirect index') === null) { failed = true; break; }
        if (!popTypes(calleeSig.params.map(stackTypeOf), `call_indirect type ${typeIdx.value}`)) { failed = true; break; }
        pushTypes(calleeSig.results.map(stackTypeOf));
      } else if (op === OP_I32_EQZ) {
        if (popOne('i32', 'i32.eqz') === null) { failed = true; break; }
        stack.push('i32');
      } else if (op === OP_I32_CLZ || op === OP_I32_CTZ || op === OP_I32_POPCNT) {
        if (popOne('i32', 'i32 unary') === null) { failed = true; break; }
        stack.push('i32');
      } else if (
        (op >= OP_I32_ADD && op <= OP_I32_ROTR) ||
        (op >= OP_I32_EQ && op <= OP_I32_GE_U)
      ) {
        if (popOne('i32', 'i32 binary rhs') === null) { failed = true; break; }
        if (popOne('i32', 'i32 binary lhs') === null) { failed = true; break; }
        stack.push('i32');
      } else if (op === OP_DROP) {
        if (popOne('any', 'drop') === null) { failed = true; break; }
      } else if (op === OP_SELECT) {
        if (popOne('i32', 'select condition') === null) { failed = true; break; }
        const t2 = popOne('any', 'select val2');
        const t1 = popOne('any', 'select val1');
        if (t1 === null || t2 === null) { failed = true; break; }
        if (t1 !== 'unknown' && t2 !== 'unknown' && t1 !== t2) {
          errors.push(`Function ${fi}: select operand type mismatch (${t1} vs ${t2}).`);
          failed = true;
          break;
        }
        stack.push(t1 === 'unknown' ? t2 : t1);
      } else if (op === OP_PREFIX_MISC) {
        const sub = readUleb128(body.code, p);
        if (!sub) { errors.push(`Function ${fi}: malformed 0xfc sub-opcode.`); failed = true; break; }
        p = sub.next;
        if (sub.value === OP_MISC_MEMORY_INIT) {
          const dataIdx = readUleb128(body.code, p);
          if (!dataIdx) { errors.push(`Function ${fi}: malformed data index in memory.init.`); failed = true; break; }
          p = dataIdx.next;
          const memIdx = body.code[p++];
          if (mod.dataCount === undefined) {
            errors.push(`Function ${fi}: memory.init requires a data-count section.`); failed = true; break;
          }
          if (dataIdx.value >= mod.dataCount) {
            errors.push(`Function ${fi}: memory.init data index ${dataIdx.value} out of bounds (data count ${mod.dataCount}).`); failed = true; break;
          }
          if (mod.memories.length === 0 || memIdx !== 0) {
            errors.push(`Function ${fi}: memory.init references invalid memory index ${memIdx}.`); failed = true; break;
          }
          if (popOne('i32', 'memory.init len') === null || popOne('i32', 'memory.init src') === null || popOne('i32', 'memory.init dst') === null) {
            failed = true; break;
          }
        } else if (sub.value === OP_MISC_DATA_DROP) {
          const dataIdx = readUleb128(body.code, p);
          if (!dataIdx) { errors.push(`Function ${fi}: malformed data index in data.drop.`); failed = true; break; }
          p = dataIdx.next;
          if (mod.dataCount === undefined) {
            errors.push(`Function ${fi}: data.drop requires a data-count section.`); failed = true; break;
          }
          if (dataIdx.value >= mod.dataCount) {
            errors.push(`Function ${fi}: data.drop data index ${dataIdx.value} out of bounds (data count ${mod.dataCount}).`); failed = true; break;
          }
        } else if (sub.value === OP_MISC_MEMORY_COPY) {
          const dstMem = body.code[p++];
          const srcMem = body.code[p++];
          if (mod.memories.length === 0 || dstMem !== 0 || srcMem !== 0) {
            errors.push(`Function ${fi}: memory.copy references invalid memory index.`); failed = true; break;
          }
          if (popOne('i32', 'memory.copy len') === null || popOne('i32', 'memory.copy src') === null || popOne('i32', 'memory.copy dst') === null) {
            failed = true; break;
          }
        } else if (sub.value === OP_MISC_MEMORY_FILL) {
          const memIdx = body.code[p++];
          if (mod.memories.length === 0 || memIdx !== 0) {
            errors.push(`Function ${fi}: memory.fill references invalid memory index ${memIdx}.`); failed = true; break;
          }
          if (popOne('i32', 'memory.fill len') === null || popOne('i32', 'memory.fill val') === null || popOne('i32', 'memory.fill dst') === null) {
            failed = true; break;
          }
        } else {
          errors.push(`Function ${fi}: unsupported 0xfc sub-opcode 0x${sub.value.toString(16)} in internal validator.`);
          failed = true;
          break;
        }
      } else {
        errors.push(`Function ${fi}: unsupported or invalid opcode 0x${op.toString(16)} in internal validator.`);
        failed = true;
        break;
      }
    }
    if (!failed && ctrlStack.length !== 0) {
      errors.push(`Function ${fi}: unclosed block/loop/if/function (missing END opcode).`);
    }
  }

  return {
    valid: errors.length === 0,
    engine: 'valdevra-internal-wasm-validator',
    errors,
    functionCount: mod.funcTypeIndices.length,
    exportCount: mod.exports.length,
    tableCount: mod.tables.length,
    elementCount: mod.elements.length,
    memoryCount: mod.memories.length,
    globalCount: mod.globals.length,
  };
}

export interface WasmExecResult {
  ok: boolean;
  engine: 'valdevra-internal-wasm-interpreter';
  value?: number;
  valueI64?: bigint;
  steps: number;
  memoryBytes?: number;
  stdout?: string;
  exitCode?: number;
  error?: string;
}

interface ControlFrame {
  kind: 'func' | 'block' | 'loop' | 'if';
  startPc: number;
  elsePc: number;
  endPc: number;
}

function buildControlMap(code: Uint8Array): Map<number, ControlFrame> {
  const map = new Map<number, ControlFrame>();
  const stack: ControlFrame[] = [{ kind: 'func', startPc: 0, elsePc: -1, endPc: code.length - 1 }];
  let p = 0;
  while (p < code.length) {
    const pc = p;
    const op = code[p++];
    if (op === OP_BLOCK || op === OP_LOOP || op === OP_IF) {
      p++; // skip blocktype
      const frame: ControlFrame = {
        kind: op === OP_BLOCK ? 'block' : op === OP_LOOP ? 'loop' : 'if',
        startPc: p,
        elsePc: -1,
        endPc: -1,
      };
      map.set(pc, frame);
      stack.push(frame);
    } else if (op === OP_ELSE) {
      const top = stack[stack.length - 1];
      if (top) {
        top.elsePc = p;
        map.set(pc, top);
      }
    } else if (op === OP_END) {
      const top = stack.pop();
      if (top) {
        top.endPc = pc;
        map.set(pc, top);
      }
    } else if (op === OP_LOCAL_GET || op === OP_LOCAL_SET || op === OP_LOCAL_TEE || op === OP_GLOBAL_GET || op === OP_GLOBAL_SET || op === OP_CALL || op === OP_BR || op === OP_BR_IF) {
      const imm = readUleb128(code, p);
      if (!imm) break;
      p = imm.next;
    } else if (op === OP_I32_CONST) {
      const imm = readSleb128_32(code, p);
      if (!imm) break;
      p = imm.next;
    } else if (op === OP_I64_CONST) {
      const imm = readSleb128_64(code, p);
      if (!imm) break;
      p = imm.next;
    } else if (op === OP_F32_CONST) {
      p += 4;
    } else if (op === OP_F64_CONST) {
      p += 8;
    } else if (op >= OP_I32_LOAD && op <= OP_I64_STORE32) {
      const a = readUleb128(code, p);
      if (!a) break;
      const o = readUleb128(code, a.next);
      if (!o) break;
      p = o.next;
    } else if (op === OP_MEMORY_SIZE || op === OP_MEMORY_GROW) {
      p++;
    } else if (op === OP_CALL_INDIRECT) {
      const t = readUleb128(code, p);
      if (!t) break;
      const tbl = readUleb128(code, t.next);
      if (!tbl) break;
      p = tbl.next;
    } else if (op === OP_PREFIX_MISC) {
      const sub = readUleb128(code, p);
      if (!sub) break;
      p = sub.next;
      if (sub.value === OP_MISC_MEMORY_INIT) {
        const d = readUleb128(code, p);
        if (!d) break;
        p = d.next + 1; // + memidx
      } else if (sub.value === OP_MISC_DATA_DROP) {
        const d = readUleb128(code, p);
        if (!d) break;
        p = d.next;
      } else if (sub.value === OP_MISC_MEMORY_COPY) {
        p += 2; // dstmem + srcmem
      } else if (sub.value === OP_MISC_MEMORY_FILL) {
        p += 1; // memidx
      }
    }
  }
  return map;
}

/**
 * 100% Valdevra-owned pure-TypeScript WebAssembly stack-machine interpreter.
 * Supports linear memory, data segments, globals, structured control flow
 * (block/loop/if/else/br/br_if), and strict resource limits (step budget,
 * call depth, max memory pages). Zero host WebAssembly.instantiate delegation.
 */
export function executeWasmInternal(
  bytes: Uint8Array,
  exportName: string,
  args: Array<number | bigint> = [],
  options?: {
    maxSteps?: number;
    maxCallDepth?: number;
    maxMemoryPages?: number;
    wasiHost?: ReturnType<typeof createWasiMemoryHost>;
  }
): WasmExecResult {
  const maxSteps = options?.maxSteps ?? 100_000;
  const maxCallDepth = options?.maxCallDepth ?? 64;
  const maxMemoryPages = options?.maxMemoryPages ?? 16;
  const wasiHost = options?.wasiHost;
  const validation = validateWasmInternal(bytes);
  if (!validation.valid) {
    return {
      ok: false,
      engine: 'valdevra-internal-wasm-interpreter',
      steps: 0,
      error: `Validation failed: ${validation.errors.join(' ')}`,
    };
  }
  const mod = decodeWasmModuleInternal(bytes).module!;
  const exp = mod.exports.find((e) => e.name === exportName && e.kind === 'function');
  if (!exp) {
    return {
      ok: false,
      engine: 'valdevra-internal-wasm-interpreter',
      steps: 0,
      error: `Exported function "${exportName}" not found.`,
    };
  }

  // Initialize isolated linear memory & data segments (active copied & dropped; passive retained)
  let memPages = mod.memories[0]?.min ?? 0;
  let memory = new Uint8Array(Math.min(memPages, maxMemoryPages) * WASM_PAGE_BYTES);
  let memView = new DataView(memory.buffer);
  const runtimeDataSegments: Uint8Array[] = mod.dataSegments.map((seg) =>
    seg.mode === 'passive' ? seg.bytes.slice() : new Uint8Array(0)
  );
  for (const seg of mod.dataSegments) {
    if (seg.mode !== 'active') continue;
    if (seg.offset < 0 || seg.offset + seg.bytes.length > memory.length) {
      return {
        ok: false,
        engine: 'valdevra-internal-wasm-interpreter',
        steps: 0,
        error: 'Data segment out of bounds of initial linear memory.',
      };
    }
    memory.set(seg.bytes, seg.offset);
  }

  // Initialize isolated funcref tables & active element segments
  const tables: Array<Array<number | null>> = mod.tables.map((t) => new Array<number | null>(t.min).fill(null));
  for (const elem of mod.elements) {
    const tbl = tables[elem.tableIndex];
    if (!tbl || elem.offset < 0 || elem.offset + elem.funcIndices.length > tbl.length) {
      return {
        ok: false,
        engine: 'valdevra-internal-wasm-interpreter',
        steps: 0,
        error: 'Element segment out of bounds of table.',
      };
    }
    for (let i = 0; i < elem.funcIndices.length; i++) {
      tbl[elem.offset + i] = elem.funcIndices[i];
    }
  }

  const globals: Array<number | bigint> = mod.globals.map((g) => coerceWasmVal(g.valType, g.initValue));
  const ctrlMaps = mod.bodies.map((b) => buildControlMap(b.code));
  const funcImports = mod.imports.filter((imp) => imp.kind === 'function');
  let steps = 0;
  let haltedByExit = false;

  const getFuncSig = (funcIdx: number): DecodedFuncType => {
    if (funcIdx < funcImports.length) {
      return mod.types[funcImports[funcIdx].typeIndex!];
    }
    return mod.types[mod.funcTypeIndices[funcIdx - funcImports.length]];
  };

  const invoke = (funcIdx: number, callArgs: Array<number | bigint>, depth: number): { ok: true; value?: number | bigint } | { ok: false; error: string } => {
    if (depth > maxCallDepth) return { ok: false, error: `Call stack depth limit (${maxCallDepth}) exceeded.` };
    if (funcIdx < funcImports.length) {
      const imp = funcImports[funcIdx];
      if (!wasiHost || imp.module !== 'wasi_snapshot_preview1') {
        return { ok: false, error: `Unbound host import "${imp.module}.${imp.name}".` };
      }
      if (imp.name === 'fd_write') {
        const fd = asNum(callArgs[0] ?? 1);
        const iovsPtr = asNum(callArgs[1] ?? 0);
        const iovsLen = asNum(callArgs[2] ?? 0);
        const nwrittenPtr = asNum(callArgs[3] ?? 0);
        const res = wasiHost.fd_write(fd, memory, iovsPtr >>> 0, iovsLen >>> 0);
        if (res.errno === 0 && (nwrittenPtr >>> 0) + 4 <= memory.length) {
          memView.setUint32(nwrittenPtr >>> 0, res.nwritten >>> 0, true);
        }
        return { ok: true, value: res.errno };
      }
      if (imp.name === 'proc_exit') {
        wasiHost.proc_exit(asNum(callArgs[0] ?? 0));
        haltedByExit = true;
        return { ok: true };
      }
      return { ok: false, error: `Unsupported WASI import "${imp.module}.${imp.name}".` };
    }
    const localFuncIdx = funcIdx - funcImports.length;
    const sig = mod.types[mod.funcTypeIndices[localFuncIdx]];
    const body = mod.bodies[localFuncIdx];
    const ctrlMap = ctrlMaps[localFuncIdx];
    if (callArgs.length !== sig.params.length) {
      return { ok: false, error: `Arity mismatch: expected ${sig.params.length} arg(s), got ${callArgs.length}.` };
    }
    const localTypes = [...sig.params, ...body.locals];
    const locals: Array<number | bigint> = localTypes.map((vt) => (vt === VALTYPE_I64 ? 0n : 0));
    for (let i = 0; i < callArgs.length; i++) {
      locals[i] = coerceWasmVal(localTypes[i], callArgs[i]);
    }
    const formatReturn = (v: number | bigint | undefined): number | bigint | undefined => {
      if (sig.results.length === 0) return undefined;
      return coerceWasmVal(sig.results[0], v ?? (sig.results[0] === VALTYPE_I64 ? 0n : 0));
    };
    const stack: Array<number | bigint> = [];
    const frames: ControlFrame[] = [{ kind: 'func', startPc: 0, elsePc: -1, endPc: body.code.length - 1 }];
    let p = 0;

    const doBranch = (labelDepth: number): boolean => {
      const targetIdx = frames.length - 1 - labelDepth;
      if (targetIdx < 0) return false;
      const target = frames[targetIdx];
      if (target.kind === 'func') {
        p = body.code.length;
        frames.length = 0;
        return true;
      }
      if (target.kind === 'loop') {
        frames.length = targetIdx + 1;
        p = target.startPc;
      } else {
        frames.length = targetIdx;
        p = target.endPc + 1;
      }
      return true;
    };

    while (p < body.code.length) {
      if (++steps > maxSteps) {
        return { ok: false, error: `Execution step budget (${maxSteps}) exceeded.` };
      }
      const pc = p;
      const op = body.code[p++];
      if (op === OP_BLOCK || op === OP_LOOP) {
        p++; // blocktype
        frames.push(ctrlMap.get(pc)!);
      } else if (op === OP_IF) {
        p++; // blocktype
        const frame = ctrlMap.get(pc)!;
        const cond = asNum(stack.pop() ?? 0) | 0;
        if (cond !== 0) {
          frames.push(frame);
        } else {
          if (frame.elsePc >= 0) {
            frames.push(frame);
            p = frame.elsePc;
          } else {
            p = frame.endPc + 1;
          }
        }
      } else if (op === OP_ELSE) {
        const top = frames.pop();
        if (top) p = top.endPc + 1;
      } else if (op === OP_END) {
        frames.pop();
        if (frames.length === 0) {
          return { ok: true, value: formatReturn(stack.pop()) };
        }
      } else if (op === OP_RETURN) {
        return { ok: true, value: formatReturn(stack.pop()) };
      } else if (op === OP_BR) {
        const depthImm = readUleb128(body.code, p)!;
        p = depthImm.next;
        if (!doBranch(depthImm.value)) return { ok: false, error: 'Invalid branch target.' };
      } else if (op === OP_BR_IF) {
        const depthImm = readUleb128(body.code, p)!;
        p = depthImm.next;
        const cond = asNum(stack.pop() ?? 0) | 0;
        if (cond !== 0 && !doBranch(depthImm.value)) return { ok: false, error: 'Invalid branch target.' };
      } else if (op === OP_LOCAL_GET) {
        const idx = readUleb128(body.code, p)!;
        p = idx.next;
        stack.push(coerceWasmVal(localTypes[idx.value], locals[idx.value]));
      } else if (op === OP_LOCAL_SET) {
        const idx = readUleb128(body.code, p)!;
        p = idx.next;
        locals[idx.value] = coerceWasmVal(localTypes[idx.value], stack.pop() ?? 0);
      } else if (op === OP_LOCAL_TEE) {
        const idx = readUleb128(body.code, p)!;
        p = idx.next;
        locals[idx.value] = coerceWasmVal(localTypes[idx.value], stack[stack.length - 1] ?? 0);
      } else if (op === OP_GLOBAL_GET) {
        const idx = readUleb128(body.code, p)!;
        p = idx.next;
        stack.push(coerceWasmVal(mod.globals[idx.value].valType, globals[idx.value]));
      } else if (op === OP_GLOBAL_SET) {
        const idx = readUleb128(body.code, p)!;
        p = idx.next;
        globals[idx.value] = coerceWasmVal(mod.globals[idx.value].valType, stack.pop() ?? 0);
      } else if (op === OP_I32_LOAD) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 4 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (i32.load).' };
        stack.push(memView.getInt32(addr, true));
      } else if (op === OP_I64_LOAD) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 8 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (i64.load).' };
        stack.push(memView.getBigInt64(addr, true));
      } else if (op === OP_F32_LOAD) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 4 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (f32.load).' };
        stack.push(memView.getFloat32(addr, true));
      } else if (op === OP_F64_LOAD) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 8 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (f64.load).' };
        stack.push(memView.getFloat64(addr, true));
      } else if (op === OP_I32_LOAD8_S) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 1 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (i32.load8_s).' };
        stack.push(memView.getInt8(addr) | 0);
      } else if (op === OP_I32_LOAD8_U) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 1 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (i32.load8_u).' };
        stack.push(memory[addr]);
      } else if (op === OP_I32_LOAD16_S) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 2 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (i32.load16_s).' };
        stack.push(memView.getInt16(addr, true) | 0);
      } else if (op === OP_I32_LOAD16_U) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 2 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (i32.load16_u).' };
        stack.push(memView.getUint16(addr, true));
      } else if (op === OP_I64_LOAD8_S) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 1 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (i64.load8_s).' };
        stack.push(BigInt(memView.getInt8(addr)));
      } else if (op === OP_I64_LOAD8_U) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 1 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (i64.load8_u).' };
        stack.push(BigInt(memory[addr]));
      } else if (op === OP_I64_LOAD16_S) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 2 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (i64.load16_s).' };
        stack.push(BigInt(memView.getInt16(addr, true)));
      } else if (op === OP_I64_LOAD16_U) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 2 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (i64.load16_u).' };
        stack.push(BigInt(memView.getUint16(addr, true)));
      } else if (op === OP_I64_LOAD32_S) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 4 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (i64.load32_s).' };
        stack.push(BigInt(memView.getInt32(addr, true)));
      } else if (op === OP_I64_LOAD32_U) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 4 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (i64.load32_u).' };
        stack.push(BigInt(memView.getUint32(addr, true)));
      } else if (op === OP_I32_STORE) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const val = asNum(stack.pop() ?? 0) | 0;
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 4 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (i32.store).' };
        memView.setInt32(addr, val, true);
      } else if (op === OP_I64_STORE) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const val = asI64(stack.pop() ?? 0n);
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 8 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (i64.store).' };
        memView.setBigInt64(addr, val, true);
      } else if (op === OP_F32_STORE) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const val = asNum(stack.pop() ?? 0);
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 4 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (f32.store).' };
        memView.setFloat32(addr, val, true);
      } else if (op === OP_F64_STORE) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const val = asNum(stack.pop() ?? 0);
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 8 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (f64.store).' };
        memView.setFloat64(addr, val, true);
      } else if (op === OP_I32_STORE8) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const val = asNum(stack.pop() ?? 0) & 0xff;
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 1 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (i32.store8).' };
        memory[addr] = val;
      } else if (op === OP_I32_STORE16) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const val = asNum(stack.pop() ?? 0) & 0xffff;
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 2 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (i32.store16).' };
        memView.setUint16(addr, val, true);
      } else if (op === OP_I64_STORE8) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const val = Number(asI64(stack.pop() ?? 0n) & 0xffn);
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 1 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (i64.store8).' };
        memory[addr] = val;
      } else if (op === OP_I64_STORE16) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const val = Number(asI64(stack.pop() ?? 0n) & 0xffffn);
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 2 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (i64.store16).' };
        memView.setUint16(addr, val, true);
      } else if (op === OP_I64_STORE32) {
        const align = readUleb128(body.code, p)!;
        const off = readUleb128(body.code, align.next)!;
        p = off.next;
        const val = Number(asI64(stack.pop() ?? 0n) & 0xffffffffn) >>> 0;
        const addr = (asNum(stack.pop() ?? 0) >>> 0) + off.value;
        if (addr + 4 > memory.length) return { ok: false, error: 'WebAssembly trap: out-of-bounds memory access (i64.store32).' };
        memView.setUint32(addr, val, true);
      } else if (op === OP_MEMORY_SIZE) {
        p++;
        stack.push(memPages);
      } else if (op === OP_MEMORY_GROW) {
        p++;
        const delta = asNum(stack.pop() ?? 0) | 0;
        const maxAllowed = Math.min(mod.memories[0]?.max ?? maxMemoryPages, maxMemoryPages);
        if (delta < 0 || memPages + delta > maxAllowed) {
          stack.push(-1);
        } else {
          const prev = memPages;
          memPages += delta;
          const next = new Uint8Array(memPages * WASM_PAGE_BYTES);
          next.set(memory);
          memory = next;
          memView = new DataView(memory.buffer);
          stack.push(prev);
        }
      } else if (op === OP_I32_CONST) {
        const imm = readSleb128_32(body.code, p)!;
        p = imm.next;
        stack.push(imm.value | 0);
      } else if (op === OP_I64_CONST) {
        const imm = readSleb128_64(body.code, p)!;
        p = imm.next;
        stack.push(imm.value);
      } else if (op === OP_I64_EQZ) {
        stack.push(asI64(stack.pop() ?? 0n) === 0n ? 1 : 0);
      } else if (op === OP_I64_CLZ) {
        stack.push(clz64(asI64(stack.pop()!)));
      } else if (op === OP_I64_CTZ) {
        stack.push(ctz64(asI64(stack.pop()!)));
      } else if (op === OP_I64_POPCNT) {
        stack.push(popcnt64(asI64(stack.pop()!)));
      } else if (op === OP_I64_ADD) {
        const b = asI64(stack.pop()!); const a = asI64(stack.pop()!);
        stack.push(BigInt.asIntN(64, a + b));
      } else if (op === OP_I64_SUB) {
        const b = asI64(stack.pop()!); const a = asI64(stack.pop()!);
        stack.push(BigInt.asIntN(64, a - b));
      } else if (op === OP_I64_MUL) {
        const b = asI64(stack.pop()!); const a = asI64(stack.pop()!);
        stack.push(BigInt.asIntN(64, a * b));
      } else if (op === OP_I64_DIV_S) {
        const b = asI64(stack.pop()!); const a = asI64(stack.pop()!);
        if (b === 0n) return { ok: false, error: 'WebAssembly trap: integer divide by zero (i64.div_s).' };
        if (a === I64_MIN && b === -1n) return { ok: false, error: 'WebAssembly trap: integer overflow (i64.div_s).' };
        stack.push(BigInt.asIntN(64, a / b));
      } else if (op === OP_I64_DIV_U) {
        const b = BigInt.asUintN(64, asI64(stack.pop()!)); const a = BigInt.asUintN(64, asI64(stack.pop()!));
        if (b === 0n) return { ok: false, error: 'WebAssembly trap: integer divide by zero (i64.div_u).' };
        stack.push(BigInt.asIntN(64, a / b));
      } else if (op === OP_I64_REM_S) {
        const b = asI64(stack.pop()!); const a = asI64(stack.pop()!);
        if (b === 0n) return { ok: false, error: 'WebAssembly trap: integer divide by zero (i64.rem_s).' };
        stack.push(a === I64_MIN && b === -1n ? 0n : BigInt.asIntN(64, a % b));
      } else if (op === OP_I64_REM_U) {
        const b = BigInt.asUintN(64, asI64(stack.pop()!)); const a = BigInt.asUintN(64, asI64(stack.pop()!));
        if (b === 0n) return { ok: false, error: 'WebAssembly trap: integer divide by zero (i64.rem_u).' };
        stack.push(BigInt.asIntN(64, a % b));
      } else if (op === OP_I64_AND) {
        const b = asI64(stack.pop()!); const a = asI64(stack.pop()!);
        stack.push(BigInt.asIntN(64, a & b));
      } else if (op === OP_I64_OR) {
        const b = asI64(stack.pop()!); const a = asI64(stack.pop()!);
        stack.push(BigInt.asIntN(64, a | b));
      } else if (op === OP_I64_XOR) {
        const b = asI64(stack.pop()!); const a = asI64(stack.pop()!);
        stack.push(BigInt.asIntN(64, a ^ b));
      } else if (op === OP_I64_SHL) {
        const b = asI64(stack.pop()!) & 63n; const a = asI64(stack.pop()!);
        stack.push(BigInt.asIntN(64, a << b));
      } else if (op === OP_I64_SHR_S) {
        const b = asI64(stack.pop()!) & 63n; const a = asI64(stack.pop()!);
        stack.push(BigInt.asIntN(64, a >> b));
      } else if (op === OP_I64_SHR_U) {
        const b = asI64(stack.pop()!) & 63n; const a = BigInt.asUintN(64, asI64(stack.pop()!));
        stack.push(BigInt.asIntN(64, a >> b));
      } else if (op === OP_I64_ROTL) {
        const s = asI64(stack.pop()!) & 63n; const u = BigInt.asUintN(64, asI64(stack.pop()!));
        stack.push(BigInt.asIntN(64, s === 0n ? u : (u << s) | (u >> (64n - s))));
      } else if (op === OP_I64_ROTR) {
        const s = asI64(stack.pop()!) & 63n; const u = BigInt.asUintN(64, asI64(stack.pop()!));
        stack.push(BigInt.asIntN(64, s === 0n ? u : (u >> s) | (u << (64n - s))));
      } else if (op === OP_I64_EQ) {
        const b = asI64(stack.pop()!); const a = asI64(stack.pop()!);
        stack.push(a === b ? 1 : 0);
      } else if (op === OP_I64_NE) {
        const b = asI64(stack.pop()!); const a = asI64(stack.pop()!);
        stack.push(a !== b ? 1 : 0);
      } else if (op === OP_I64_LT_S) {
        const b = asI64(stack.pop()!); const a = asI64(stack.pop()!);
        stack.push(a < b ? 1 : 0);
      } else if (op === OP_I64_LT_U) {
        const b = BigInt.asUintN(64, asI64(stack.pop()!)); const a = BigInt.asUintN(64, asI64(stack.pop()!));
        stack.push(a < b ? 1 : 0);
      } else if (op === OP_I64_GT_S) {
        const b = asI64(stack.pop()!); const a = asI64(stack.pop()!);
        stack.push(a > b ? 1 : 0);
      } else if (op === OP_I64_GT_U) {
        const b = BigInt.asUintN(64, asI64(stack.pop()!)); const a = BigInt.asUintN(64, asI64(stack.pop()!));
        stack.push(a > b ? 1 : 0);
      } else if (op === OP_I64_LE_S) {
        const b = asI64(stack.pop()!); const a = asI64(stack.pop()!);
        stack.push(a <= b ? 1 : 0);
      } else if (op === OP_I64_LE_U) {
        const b = BigInt.asUintN(64, asI64(stack.pop()!)); const a = BigInt.asUintN(64, asI64(stack.pop()!));
        stack.push(a <= b ? 1 : 0);
      } else if (op === OP_I64_GE_S) {
        const b = asI64(stack.pop()!); const a = asI64(stack.pop()!);
        stack.push(a >= b ? 1 : 0);
      } else if (op === OP_I64_GE_U) {
        const b = BigInt.asUintN(64, asI64(stack.pop()!)); const a = BigInt.asUintN(64, asI64(stack.pop()!));
        stack.push(a >= b ? 1 : 0);
      } else if (op === OP_I32_WRAP_I64) {
        stack.push(Number(BigInt.asIntN(32, asI64(stack.pop()!))) | 0);
      } else if (op === OP_I64_EXTEND_I32_S) {
        stack.push(BigInt(asNum(stack.pop()!) | 0));
      } else if (op === OP_I64_EXTEND_I32_U) {
        stack.push(BigInt(asNum(stack.pop()!) >>> 0));
      } else if (op === OP_F32_CONST) {
        if (p + 4 > body.code.length) {
          return { ok: false, error: 'WebAssembly trap: truncated f32.const immediate.' };
        }
        stack.push(readF32Le(body.code, p));
        p += 4;
      } else if (op === OP_F32_ABS) {
        stack.push(Math.fround(Math.abs(asNum(stack.pop()!))));
      } else if (op === OP_F32_NEG) {
        stack.push(Math.fround(-asNum(stack.pop()!)));
      } else if (op === OP_F32_SQRT) {
        stack.push(Math.fround(Math.sqrt(asNum(stack.pop()!))));
      } else if (op === OP_F32_ADD) {
        const b = Math.fround(asNum(stack.pop()!)); const a = Math.fround(asNum(stack.pop()!));
        stack.push(Math.fround(a + b));
      } else if (op === OP_F32_SUB) {
        const b = Math.fround(asNum(stack.pop()!)); const a = Math.fround(asNum(stack.pop()!));
        stack.push(Math.fround(a - b));
      } else if (op === OP_F32_MUL) {
        const b = Math.fround(asNum(stack.pop()!)); const a = Math.fround(asNum(stack.pop()!));
        stack.push(Math.fround(a * b));
      } else if (op === OP_F32_DIV) {
        const b = Math.fround(asNum(stack.pop()!)); const a = Math.fround(asNum(stack.pop()!));
        stack.push(Math.fround(a / b));
      } else if (op === OP_F32_EQ) {
        const b = Math.fround(asNum(stack.pop()!)); const a = Math.fround(asNum(stack.pop()!));
        stack.push(a === b ? 1 : 0);
      } else if (op === OP_F32_NE) {
        const b = Math.fround(asNum(stack.pop()!)); const a = Math.fround(asNum(stack.pop()!));
        stack.push(a !== b ? 1 : 0);
      } else if (op === OP_F32_LT) {
        const b = Math.fround(asNum(stack.pop()!)); const a = Math.fround(asNum(stack.pop()!));
        stack.push(a < b ? 1 : 0);
      } else if (op === OP_F32_GT) {
        const b = Math.fround(asNum(stack.pop()!)); const a = Math.fround(asNum(stack.pop()!));
        stack.push(a > b ? 1 : 0);
      } else if (op === OP_F32_LE) {
        const b = Math.fround(asNum(stack.pop()!)); const a = Math.fround(asNum(stack.pop()!));
        stack.push(a <= b ? 1 : 0);
      } else if (op === OP_F32_GE) {
        const b = Math.fround(asNum(stack.pop()!)); const a = Math.fround(asNum(stack.pop()!));
        stack.push(a >= b ? 1 : 0);
      } else if (op === OP_F32_CONVERT_I32_S) {
        stack.push(Math.fround(asNum(stack.pop()!) | 0));
      } else if (op === OP_I32_TRUNC_F32_S) {
        const x = Math.fround(asNum(stack.pop()!));
        if (Number.isNaN(x)) {
          return { ok: false, error: 'WebAssembly trap: invalid conversion to integer (NaN in i32.trunc_f32_s).' };
        }
        if (!Number.isFinite(x)) {
          return { ok: false, error: 'WebAssembly trap: integer overflow (Infinity in i32.trunc_f32_s).' };
        }
        const t = Math.trunc(x);
        if (t < -2147483648 || t > 2147483647) {
          return { ok: false, error: 'WebAssembly trap: integer overflow (out of range in i32.trunc_f32_s).' };
        }
        stack.push(t | 0);
      } else if (op === OP_F32_DEMOTE_F64) {
        stack.push(Math.fround(asNum(stack.pop()!)));
      } else if (op === OP_F64_PROMOTE_F32) {
        stack.push(Math.fround(asNum(stack.pop()!)));
      } else if (op === OP_F64_CONST) {
        if (p + 8 > body.code.length) {
          return { ok: false, error: 'WebAssembly trap: truncated f64.const immediate.' };
        }
        stack.push(readF64Le(body.code, p));
        p += 8;
      } else if (op === OP_F64_ABS) {
        stack.push(Math.abs(asNum(stack.pop()!)));
      } else if (op === OP_F64_NEG) {
        stack.push(-asNum(stack.pop()!));
      } else if (op === OP_F64_SQRT) {
        stack.push(Math.sqrt(asNum(stack.pop()!)));
      } else if (op === OP_F64_ADD) {
        const b = asNum(stack.pop()!); const a = asNum(stack.pop()!);
        stack.push(a + b);
      } else if (op === OP_F64_SUB) {
        const b = asNum(stack.pop()!); const a = asNum(stack.pop()!);
        stack.push(a - b);
      } else if (op === OP_F64_MUL) {
        const b = asNum(stack.pop()!); const a = asNum(stack.pop()!);
        stack.push(a * b);
      } else if (op === OP_F64_DIV) {
        const b = asNum(stack.pop()!); const a = asNum(stack.pop()!);
        stack.push(a / b);
      } else if (op === OP_F64_EQ) {
        const b = asNum(stack.pop()!); const a = asNum(stack.pop()!);
        stack.push(a === b ? 1 : 0);
      } else if (op === OP_F64_NE) {
        const b = asNum(stack.pop()!); const a = asNum(stack.pop()!);
        stack.push(a !== b ? 1 : 0);
      } else if (op === OP_F64_LT) {
        const b = asNum(stack.pop()!); const a = asNum(stack.pop()!);
        stack.push(a < b ? 1 : 0);
      } else if (op === OP_F64_GT) {
        const b = asNum(stack.pop()!); const a = asNum(stack.pop()!);
        stack.push(a > b ? 1 : 0);
      } else if (op === OP_F64_LE) {
        const b = asNum(stack.pop()!); const a = asNum(stack.pop()!);
        stack.push(a <= b ? 1 : 0);
      } else if (op === OP_F64_GE) {
        const b = asNum(stack.pop()!); const a = asNum(stack.pop()!);
        stack.push(a >= b ? 1 : 0);
      } else if (op === OP_F64_CONVERT_I32_S) {
        stack.push(asNum(stack.pop()!) | 0);
      } else if (op === OP_I32_TRUNC_F64_S) {
        const x = asNum(stack.pop()!);
        if (Number.isNaN(x)) {
          return { ok: false, error: 'WebAssembly trap: invalid conversion to integer (NaN in i32.trunc_f64_s).' };
        }
        if (!Number.isFinite(x)) {
          return { ok: false, error: 'WebAssembly trap: integer overflow (Infinity in i32.trunc_f64_s).' };
        }
        const t = Math.trunc(x);
        if (t < -2147483648 || t > 2147483647) {
          return { ok: false, error: 'WebAssembly trap: integer overflow (out of range in i32.trunc_f64_s).' };
        }
        stack.push(t | 0);
      } else if (op === OP_I32_EQZ) {
        stack.push((asNum(stack.pop() ?? 0) | 0) === 0 ? 1 : 0);
      } else if (op === OP_I32_CLZ) {
        stack.push(Math.clz32(asNum(stack.pop()!) >>> 0) | 0);
      } else if (op === OP_I32_CTZ) {
        stack.push(ctz32(asNum(stack.pop()!) | 0));
      } else if (op === OP_I32_POPCNT) {
        stack.push(popcnt32(asNum(stack.pop()!) | 0));
      } else if (op === OP_I32_ADD) {
        const b = asNum(stack.pop()!) | 0; const a = asNum(stack.pop()!) | 0;
        stack.push((a + b) | 0);
      } else if (op === OP_I32_SUB) {
        const b = asNum(stack.pop()!) | 0; const a = asNum(stack.pop()!) | 0;
        stack.push((a - b) | 0);
      } else if (op === OP_I32_MUL) {
        const b = asNum(stack.pop()!) | 0; const a = asNum(stack.pop()!) | 0;
        stack.push(Math.imul(a, b));
      } else if (op === OP_I32_DIV_S) {
        const b = asNum(stack.pop()!) | 0; const a = asNum(stack.pop()!) | 0;
        if (b === 0) return { ok: false, error: 'WebAssembly trap: integer divide by zero.' };
        if (a === -2147483648 && b === -1) return { ok: false, error: 'WebAssembly trap: integer overflow on i32.div_s.' };
        stack.push(Math.trunc(a / b) | 0);
      } else if (op === OP_I32_DIV_U) {
        const b = asNum(stack.pop()!) >>> 0; const a = asNum(stack.pop()!) >>> 0;
        if (b === 0) return { ok: false, error: 'WebAssembly trap: integer divide by zero (i32.div_u).' };
        stack.push(Math.trunc(a / b) | 0);
      } else if (op === OP_I32_REM_S) {
        const b = asNum(stack.pop()!) | 0; const a = asNum(stack.pop()!) | 0;
        if (b === 0) return { ok: false, error: 'WebAssembly trap: integer divide by zero.' };
        stack.push((a % b) | 0);
      } else if (op === OP_I32_REM_U) {
        const b = asNum(stack.pop()!) >>> 0; const a = asNum(stack.pop()!) >>> 0;
        if (b === 0) return { ok: false, error: 'WebAssembly trap: integer divide by zero (i32.rem_u).' };
        stack.push((a % b) | 0);
      } else if (op === OP_I32_AND) {
        const b = asNum(stack.pop()!) | 0; const a = asNum(stack.pop()!) | 0;
        stack.push(a & b);
      } else if (op === OP_I32_OR) {
        const b = asNum(stack.pop()!) | 0; const a = asNum(stack.pop()!) | 0;
        stack.push(a | b);
      } else if (op === OP_I32_XOR) {
        const b = asNum(stack.pop()!) | 0; const a = asNum(stack.pop()!) | 0;
        stack.push(a ^ b);
      } else if (op === OP_I32_SHL) {
        const b = asNum(stack.pop()!) | 0; const a = asNum(stack.pop()!) | 0;
        stack.push(a << (b & 31));
      } else if (op === OP_I32_SHR_S) {
        const b = asNum(stack.pop()!) | 0; const a = asNum(stack.pop()!) | 0;
        stack.push(a >> (b & 31));
      } else if (op === OP_I32_SHR_U) {
        const b = asNum(stack.pop()!) | 0; const a = asNum(stack.pop()!) >>> 0;
        stack.push((a >>> (b & 31)) | 0);
      } else if (op === OP_I32_ROTL) {
        const s = asNum(stack.pop()!) & 31; const a = asNum(stack.pop()!) | 0;
        stack.push((s === 0 ? a : (a << s) | (a >>> (32 - s))) | 0);
      } else if (op === OP_I32_ROTR) {
        const s = asNum(stack.pop()!) & 31; const a = asNum(stack.pop()!) | 0;
        stack.push((s === 0 ? a : (a >>> s) | (a << (32 - s))) | 0);
      } else if (op === OP_I32_EQ) {
        const b = asNum(stack.pop()!) | 0; const a = asNum(stack.pop()!) | 0;
        stack.push(a === b ? 1 : 0);
      } else if (op === OP_I32_NE) {
        const b = asNum(stack.pop()!) | 0; const a = asNum(stack.pop()!) | 0;
        stack.push(a !== b ? 1 : 0);
      } else if (op === OP_I32_LT_S) {
        const b = asNum(stack.pop()!) | 0; const a = asNum(stack.pop()!) | 0;
        stack.push(a < b ? 1 : 0);
      } else if (op === OP_I32_LT_U) {
        const b = asNum(stack.pop()!) >>> 0; const a = asNum(stack.pop()!) >>> 0;
        stack.push(a < b ? 1 : 0);
      } else if (op === OP_I32_GT_S) {
        const b = asNum(stack.pop()!) | 0; const a = asNum(stack.pop()!) | 0;
        stack.push(a > b ? 1 : 0);
      } else if (op === OP_I32_GT_U) {
        const b = asNum(stack.pop()!) >>> 0; const a = asNum(stack.pop()!) >>> 0;
        stack.push(a > b ? 1 : 0);
      } else if (op === OP_I32_LE_S) {
        const b = asNum(stack.pop()!) | 0; const a = asNum(stack.pop()!) | 0;
        stack.push(a <= b ? 1 : 0);
      } else if (op === OP_I32_LE_U) {
        const b = asNum(stack.pop()!) >>> 0; const a = asNum(stack.pop()!) >>> 0;
        stack.push(a <= b ? 1 : 0);
      } else if (op === OP_I32_GE_S) {
        const b = asNum(stack.pop()!) | 0; const a = asNum(stack.pop()!) | 0;
        stack.push(a >= b ? 1 : 0);
      } else if (op === OP_I32_GE_U) {
        const b = asNum(stack.pop()!) >>> 0; const a = asNum(stack.pop()!) >>> 0;
        stack.push(a >= b ? 1 : 0);
      } else if (op === OP_DROP) {
        stack.pop();
      } else if (op === OP_SELECT) {
        const cond = asNum(stack.pop()!) | 0;
        const val2 = stack.pop()!;
        const val1 = stack.pop()!;
        stack.push(cond !== 0 ? val1 : val2);
      } else if (op === OP_CALL) {
        const idx = readUleb128(body.code, p)!;
        p = idx.next;
        const calleeSig = getFuncSig(idx.value);
        const subArgs: Array<number | bigint> = new Array(calleeSig.params.length);
        for (let k = calleeSig.params.length - 1; k >= 0; k--) {
          subArgs[k] = coerceWasmVal(calleeSig.params[k], stack.pop()!);
        }
        const res = invoke(idx.value, subArgs, depth + 1);
        if (!res.ok) return res;
        if (calleeSig.results.length > 0) stack.push(res.value ?? (calleeSig.results[0] === VALTYPE_I64 ? 0n : 0));
        if (haltedByExit) return { ok: true };
      } else if (op === OP_CALL_INDIRECT) {
        const typeIdx = readUleb128(body.code, p)!;
        const tableIdx = readUleb128(body.code, typeIdx.next)!;
        p = tableIdx.next;
        const elemIdx = asNum(stack.pop()!) >>> 0;
        const expectedSig = mod.types[typeIdx.value];
        const tbl = tables[tableIdx.value];
        if (!tbl || elemIdx >= tbl.length) {
          return { ok: false, error: 'WebAssembly trap: undefined element (call_indirect index out of bounds).' };
        }
        const targetFuncIdx = tbl[elemIdx];
        if (targetFuncIdx === null || targetFuncIdx === undefined) {
          return { ok: false, error: 'WebAssembly trap: uninitialized element (call_indirect null slot).' };
        }
        const actualSig = getFuncSig(targetFuncIdx);
        const sigMatches =
          actualSig.params.length === expectedSig.params.length &&
          actualSig.results.length === expectedSig.results.length &&
          actualSig.params.every((t, i) => t === expectedSig.params[i]) &&
          actualSig.results.every((t, i) => t === expectedSig.results[i]);
        if (!sigMatches) {
          return { ok: false, error: 'WebAssembly trap: indirect call type mismatch.' };
        }
        const subArgs: Array<number | bigint> = new Array(expectedSig.params.length);
        for (let k = expectedSig.params.length - 1; k >= 0; k--) {
          subArgs[k] = coerceWasmVal(expectedSig.params[k], stack.pop()!);
        }
        const res = invoke(targetFuncIdx, subArgs, depth + 1);
        if (!res.ok) return res;
        if (expectedSig.results.length > 0) stack.push(res.value ?? (expectedSig.results[0] === VALTYPE_I64 ? 0n : 0));
        if (haltedByExit) return { ok: true };
      } else if (op === OP_PREFIX_MISC) {
        const sub = readUleb128(body.code, p)!;
        p = sub.next;
        if (sub.value === OP_MISC_MEMORY_INIT) {
          const dataIdx = readUleb128(body.code, p)!;
          p = dataIdx.next + 1; // skip memidx 0
          const len = asNum(stack.pop()!) >>> 0;
          const src = asNum(stack.pop()!) >>> 0;
          const dst = asNum(stack.pop()!) >>> 0;
          const seg = runtimeDataSegments[dataIdx.value];
          if (!seg || src + len > seg.length || dst + len > memory.length) {
            return { ok: false, error: 'WebAssembly trap: out of bounds memory access (memory.init).' };
          }
          if (len > 0) memory.set(seg.subarray(src, src + len), dst);
        } else if (sub.value === OP_MISC_DATA_DROP) {
          const dataIdx = readUleb128(body.code, p)!;
          p = dataIdx.next;
          runtimeDataSegments[dataIdx.value] = new Uint8Array(0);
        } else if (sub.value === OP_MISC_MEMORY_COPY) {
          p += 2; // skip dstmem 0, srcmem 0
          const len = asNum(stack.pop()!) >>> 0;
          const src = asNum(stack.pop()!) >>> 0;
          const dst = asNum(stack.pop()!) >>> 0;
          if (src + len > memory.length || dst + len > memory.length) {
            return { ok: false, error: 'WebAssembly trap: out of bounds memory access (memory.copy).' };
          }
          if (len > 0) memory.copyWithin(dst, src, src + len);
        } else if (sub.value === OP_MISC_MEMORY_FILL) {
          p += 1; // skip memidx 0
          const len = asNum(stack.pop()!) >>> 0;
          const val = asNum(stack.pop()!) & 0xff;
          const dst = asNum(stack.pop()!) >>> 0;
          if (dst + len > memory.length) {
            return { ok: false, error: 'WebAssembly trap: out of bounds memory access (memory.fill).' };
          }
          if (len > 0) memory.fill(val, dst, dst + len);
        } else {
          return { ok: false, error: `Unsupported 0xfc sub-opcode 0x${sub.value.toString(16)}.` };
        }
      } else {
        return { ok: false, error: `Unsupported opcode 0x${op.toString(16)}.` };
      }
    }
    return { ok: true, value: formatReturn(stack.pop()) };
  };

  const out = invoke(exp.index, args, 0);
  if (!out.ok) {
    return {
      ok: false,
      engine: 'valdevra-internal-wasm-interpreter',
      steps,
      memoryBytes: memory.length,
      ...(wasiHost ? { stdout: wasiHost.readStdout(), exitCode: wasiHost.getExitCode() ?? undefined } : {}),
      error: out.error,
    };
  }
  const numVal: number | undefined =
    typeof out.value === 'bigint'
      ? Number.isSafeInteger(Number(out.value))
        ? Number(out.value)
        : undefined
      : out.value;
  return {
    ok: true,
    engine: 'valdevra-internal-wasm-interpreter',
    value: numVal,
    ...(typeof out.value === 'bigint' ? { valueI64: out.value } : {}),
    steps,
    memoryBytes: memory.length,
    ...(wasiHost ? { stdout: wasiHost.readStdout(), exitCode: wasiHost.getExitCode() ?? undefined } : {}),
  };
}

/**
 * Isolated in-memory WASI Preview 1 syscall facade (`fd_write`, `proc_exit`)
 * with zero host filesystem, environment, or network exposure.
 */
export function createWasiMemoryHost() {
  const stdoutChunks: string[] = [];
  let exitCode: number | null = null;
  return {
    fd_write(fd: number, memory: Uint8Array, iovsPtr: number, iovsLen: number): { errno: number; nwritten: number } {
      if (fd !== 1 && fd !== 2) return { errno: 8 /* EBADF */, nwritten: 0 };
      const view = new DataView(memory.buffer, memory.byteOffset, memory.byteLength);
      let written = 0;
      for (let i = 0; i < iovsLen; i++) {
        const entry = iovsPtr + i * 8;
        if (entry + 8 > memory.length) return { errno: 21 /* EFAULT */, nwritten: written };
        const ptr = view.getUint32(entry, true);
        const len = view.getUint32(entry + 4, true);
        if (ptr + len > memory.length) return { errno: 21, nwritten: written };
        stdoutChunks.push(decodeUtf8(memory.subarray(ptr, ptr + len)));
        written += len;
      }
      return { errno: 0, nwritten: written };
    },
    proc_exit(code: number): void {
      exitCode = code | 0;
    },
    readStdout: () => stdoutChunks.join(''),
    getExitCode: () => exitCode,
  };
}

function decodeWatString(raw: string): number[] {
  const bytes: number[] = [];
  for (let i = 0; i < raw.length; i++) {
    if (raw[i] === '\\' && i + 1 < raw.length) {
      const next = raw[++i];
      if (next === 'n') bytes.push(0x0a);
      else if (next === 'r') bytes.push(0x0d);
      else if (next === 't') bytes.push(0x09);
      else if (next === '\\') bytes.push(0x5c);
      else if (next === '"') bytes.push(0x22);
      else if (/^[0-9a-fA-F]$/.test(next) && /^[0-9a-fA-F]$/.test(raw[i + 1] ?? '')) {
        bytes.push(parseInt(next + raw[++i], 16));
      } else {
        bytes.push(next.charCodeAt(0) & 0xff);
      }
    } else {
      bytes.push(...encodeUtf8(raw[i]));
    }
  }
  return bytes;
}

/**
 * Internal zero-dependency WebAssembly Text Format (WAT) subset parser/encoder.
 * Supports `(import "mod" "name" (func [$name] (param i32...) (result i32)?))`,
 * `(memory min [max])`, `(data (i32.const off) "...")`, `(global ...)`,
 * `(param ...)`, `(local ...)`, `(result i32)`, `call`, structured control flow,
 * memory ops, globals, and i32 ALU ops.
 */
export function parseWatSubset(wat: string): { ok: boolean; bytes: Uint8Array; exports: string[]; error?: string } {
  const cleaned = wat.replace(/;;[^\n]*/g, '');

  // Optional (import "mod" "field" (func [$name] (param i32...) (result i32)?))
  const imports: Array<{ module: string; name: string; sym?: string; paramCount: number; resultCount: number }> = [];
  const funcSymToIndex = new Map<string, number>();
  const importRe = /\(\s*import\s+"([^"]+)"\s+"([^"]+)"\s+\(\s*func\s+(?:(\$[A-Za-z0-9_.-]+)\s+)?((?:\(\s*param(?:\s+i32)+\s*\)\s*)*)(?:\(\s*result\s+i32\s*\)\s*)?\)\s*\)/g;
  let im: RegExpExecArray | null;
  while ((im = importRe.exec(cleaned)) !== null) {
    const paramSpec = im[4] ?? '';
    const paramCount = (paramSpec.match(/\bi32\b/g) ?? []).length;
    const resultCount = /\(\s*result\s+i32\s*\)/.test(im[0]) ? 1 : 0;
    if (im[3]) funcSymToIndex.set(im[3], imports.length);
    imports.push({ module: im[1], name: im[2], sym: im[3], paramCount, resultCount });
  }

  // Optional (table min [max] funcref)
  const tableMatch = cleaned.match(/\(\s*table\s+(\d+)(?:\s+(\d+))?\s+funcref\s*\)/);
  const tableSpec = tableMatch ? { min: Number(tableMatch[1]), max: tableMatch[2] ? Number(tableMatch[2]) : undefined } : null;

  // Optional (memory min [max])
  const memMatch = cleaned.match(/\(\s*memory\s+(\d+)(?:\s+(\d+))?\s*\)/);
  const memSpec = memMatch ? { min: Number(memMatch[1]), max: memMatch[2] ? Number(memMatch[2]) : undefined } : null;

  // Optional (elem (i32.const offset) $fn1 $fn2 ...)
  const rawElems: Array<{ offset: number; refs: string[] }> = [];
  const elemRe = /\(\s*elem\s+\(\s*i32\.const\s+(-?\d+)\s*\)\s+([^)]*)\)/g;
  let em: RegExpExecArray | null;
  while ((em = elemRe.exec(cleaned)) !== null) {
    const refs = em[2].trim().split(/\s+/).filter(Boolean);
    rawElems.push({ offset: Number(em[1]) | 0, refs });
  }

  // Optional active (data (i32.const offset) "...") or passive (data "...")
  const dataSegments: Array<{ mode: 'active' | 'passive'; offset: number; bytes: number[] }> = [];
  const dataRe = /\(\s*data\s+(?:\(\s*i32\.const\s+(-?\d+)\s*\)\s+)?"((?:\\.|[^"\\])*)"\s*\)/g;
  let dm: RegExpExecArray | null;
  while ((dm = dataRe.exec(cleaned)) !== null) {
    if (dm[1] !== undefined) {
      dataSegments.push({ mode: 'active', offset: Number(dm[1]) | 0, bytes: decodeWatString(dm[2]) });
    } else {
      dataSegments.push({ mode: 'passive', offset: 0, bytes: decodeWatString(dm[2]) });
    }
  }
  let needsDataCountSection = dataSegments.some((s) => s.mode === 'passive');

  // Optional (global [$name] (mut i32|i64|f32|f64) (i32.const|i64.const|f32.const|f64.const V)) or immutable
  const globalNames = new Map<string, number>();
  const globals: Array<{ valType: number; mutable: boolean; init: number | bigint }> = [];
  const globalRe = /\(\s*global\s+(?:(\$[A-Za-z0-9_.-]+)\s+)?(?:\(\s*(mut)\s+(i32|i64|f32|f64)\s*\)|(i32|i64|f32|f64))\s+\(\s*(i32|i64|f32|f64)\.const\s+(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)\s*\)\s*\)/g;
  let gm: RegExpExecArray | null;
  while ((gm = globalRe.exec(cleaned)) !== null) {
    if (gm[1]) globalNames.set(gm[1], globals.length);
    const typeName = gm[3] ?? gm[4];
    const valType =
      typeName === 'f64' ? VALTYPE_F64 : typeName === 'f32' ? VALTYPE_F32 : typeName === 'i64' ? VALTYPE_I64 : VALTYPE_I32;
    globals.push({
      valType,
      mutable: gm[2] === 'mut',
      init:
        valType === VALTYPE_I64
          ? BigInt.asIntN(64, BigInt(gm[6]))
          : valType === VALTYPE_F64
          ? Number(gm[6])
          : valType === VALTYPE_F32
          ? Math.fround(Number(gm[6]))
          : Number(gm[6]) | 0,
    });
  }

  const typeIndexBySig = new Map<string, number>();
  const typePayloads: number[][] = [];
  const getOrAddType = (paramTypes: number[], resultTypes: number[]): number => {
    const key = `${paramTypes.join(',')}:${resultTypes.join(',')}`;
    let tIdx = typeIndexBySig.get(key);
    if (tIdx === undefined) {
      tIdx = typePayloads.length;
      typeIndexBySig.set(key, tIdx);
      typePayloads.push([
        FUNC_TYPE,
        ...encodeUnsignedLeb128(paramTypes.length),
        ...paramTypes,
        ...encodeUnsignedLeb128(resultTypes.length),
        ...resultTypes,
      ]);
    }
    return tIdx;
  };

  // Strip top-level import/data/elem/table clauses so func lookahead stays clean
  const funcRegion = cleaned.replace(importRe, '').replace(dataRe, '').replace(elemRe, '');
  const funcRe = /\(\s*func\s+(?:(\$[A-Za-z0-9_.-]+)\s+)?\(\s*export\s+"([^"]+)"\s*\)([\s\S]*?)\)(?=\s*(?:\(\s*(?:func|memory|global|table|elem)|\)\s*$))/g;
  const rawFuncs: Array<{ sym?: string; name: string; inner: string }> = [];
  let m: RegExpExecArray | null;
  while ((m = funcRe.exec(funcRegion)) !== null) {
    if (m[1]) funcSymToIndex.set(m[1], imports.length + rawFuncs.length);
    rawFuncs.push({ sym: m[1], name: m[2], inner: m[3] });
  }

  const importTypeIndices = imports.map((imp) =>
    getOrAddType(Array(imp.paramCount).fill(VALTYPE_I32), Array(imp.resultCount).fill(VALTYPE_I32))
  );

  const funcs: Array<{ name: string; paramTypes: number[]; localTypes: number[]; resultTypes: number[]; body: number[] }> = [];
  for (const rf of rawFuncs) {
    const { name, inner } = rf;
    const paramTypes: number[] = [];
    const localTypes: number[] = [];
    const resultTypes: number[] = [];
    const localNames = new Map<string, number>();
    let bodyText = inner.trimStart();
    const parseValType = (t: string) =>
      t === 'f64' ? VALTYPE_F64 : t === 'f32' ? VALTYPE_F32 : t === 'i64' ? VALTYPE_I64 : VALTYPE_I32;
    const headerParamRe = /^\(\s*param\s+(?:(\$[A-Za-z0-9_.-]+)\s+)?(i32|i64|f32|f64)\s*\)\s*/;
    const headerResultRe = /^\(\s*result\s+(i32|i64|f32|f64)\s*\)\s*/;
    const headerLocalRe = /^\(\s*local\s+(?:(\$[A-Za-z0-9_.-]+)\s+)?(i32|i64|f32|f64)\s*\)\s*/;
    while (true) {
      const hp = bodyText.match(headerParamRe);
      if (hp) {
        if (hp[1]) localNames.set(hp[1], paramTypes.length);
        paramTypes.push(parseValType(hp[2]));
        bodyText = bodyText.slice(hp[0].length);
        continue;
      }
      const hr = bodyText.match(headerResultRe);
      if (hr) {
        resultTypes.push(parseValType(hr[1]));
        bodyText = bodyText.slice(hr[0].length);
        continue;
      }
      const hl = bodyText.match(headerLocalRe);
      if (hl) {
        if (hl[1]) localNames.set(hl[1], paramTypes.length + localTypes.length);
        localTypes.push(parseValType(hl[2]));
        bodyText = bodyText.slice(hl[0].length);
        continue;
      }
      break;
    }
    bodyText = bodyText.trim();
    const tokens = bodyText.replace(/[()]/g, ' ').trim().split(/\s+/).filter(Boolean);
    const body: number[] = [];
    const totalLocals = paramTypes.length + localTypes.length;
    const resolveLocal = (ref?: string) => {
      if (!ref) return undefined;
      const idx = ref.startsWith('$') ? localNames.get(ref) : Number(ref);
      return idx !== undefined && Number.isInteger(idx) && idx >= 0 && idx < totalLocals ? idx : undefined;
    };
    const resolveGlobal = (ref?: string) => {
      if (!ref) return undefined;
      const idx = ref.startsWith('$') ? globalNames.get(ref) : Number(ref);
      return idx !== undefined && Number.isInteger(idx) && idx >= 0 && idx < globals.length ? idx : undefined;
    };

    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok === 'local.get' || tok === 'local.set' || tok === 'local.tee') {
        const idx = resolveLocal(tokens[++i]);
        if (idx === undefined) {
          return { ok: false, bytes: new Uint8Array(0), exports: [], error: `Invalid ${tok} target "${tokens[i]}" in "${name}".` };
        }
        const op = tok === 'local.get' ? OP_LOCAL_GET : tok === 'local.set' ? OP_LOCAL_SET : OP_LOCAL_TEE;
        body.push(op, ...encodeUnsignedLeb128(idx));
      } else if (tok === 'global.get' || tok === 'global.set') {
        const idx = resolveGlobal(tokens[++i]);
        if (idx === undefined) {
          return { ok: false, bytes: new Uint8Array(0), exports: [], error: `Invalid ${tok} target "${tokens[i]}" in "${name}".` };
        }
        body.push(tok === 'global.get' ? OP_GLOBAL_GET : OP_GLOBAL_SET, ...encodeUnsignedLeb128(idx));
      } else if (tok === 'call') {
        const ref = tokens[++i];
        const idx = ref?.startsWith('$') ? funcSymToIndex.get(ref) : Number(ref);
        if (idx === undefined || !Number.isInteger(idx) || idx < 0) {
          return { ok: false, bytes: new Uint8Array(0), exports: [], error: `Invalid call target "${ref}" in "${name}".` };
        }
        body.push(OP_CALL, ...encodeUnsignedLeb128(idx));
      } else if (tok === 'call_indirect') {
        let tIdx: number | undefined;
        if (tokens[i + 1] === 'type') {
          i += 2;
          const n = Number(tokens[i]);
          if (Number.isInteger(n) && n >= 0) tIdx = n;
        } else {
          const pTypes: number[] = [];
          const rTypes: number[] = [];
          while (i + 1 < tokens.length && tokens[i + 1] === 'param') {
            i++;
            while (i + 1 < tokens.length && (tokens[i + 1] === 'i32' || tokens[i + 1] === 'i64' || tokens[i + 1] === 'f32' || tokens[i + 1] === 'f64')) {
              i++;
              pTypes.push(parseValType(tokens[i]));
            }
          }
          if (i + 1 < tokens.length && tokens[i + 1] === 'result' && (tokens[i + 2] === 'i32' || tokens[i + 2] === 'i64' || tokens[i + 2] === 'f32' || tokens[i + 2] === 'f64')) {
            rTypes.push(parseValType(tokens[i + 2]));
            i += 2;
          }
          tIdx = getOrAddType(pTypes, rTypes);
        }
        if (tIdx === undefined) {
          return { ok: false, bytes: new Uint8Array(0), exports: [], error: `Invalid call_indirect signature in "${name}".` };
        }
        body.push(OP_CALL_INDIRECT, ...encodeUnsignedLeb128(tIdx), 0x00);
      } else if (tok === 'i32.const') {
        const imm = Number(tokens[++i]);
        if (!Number.isSafeInteger(imm)) {
          return { ok: false, bytes: new Uint8Array(0), exports: [], error: `Invalid i32.const immediate in "${name}".` };
        }
        body.push(OP_I32_CONST, ...encodeSignedLeb128(imm));
      } else if (tok === 'i64.const') {
        const immTok = tokens[++i];
        if (!immTok || !/^-?\d+$/.test(immTok)) {
          return { ok: false, bytes: new Uint8Array(0), exports: [], error: `Invalid i64.const immediate "${immTok}" in "${name}".` };
        }
        body.push(OP_I64_CONST, ...encodeSignedLeb128_64(BigInt(immTok)));
      } else if (tok === 'f32.const') {
        const immTok = tokens[++i];
        const imm = Number(immTok);
        if (immTok === undefined || (!Number.isFinite(imm) && !/^[+-]?(?:inf|nan)$/i.test(immTok))) {
          return { ok: false, bytes: new Uint8Array(0), exports: [], error: `Invalid f32.const immediate "${immTok}" in "${name}".` };
        }
        const f32Val = immTok === 'inf' || immTok === '+inf' ? Infinity : immTok === '-inf' ? -Infinity : /^nan$/i.test(immTok) ? NaN : Math.fround(imm);
        body.push(OP_F32_CONST, ...encodeF32Le(f32Val));
      } else if (tok === 'f64.const') {
        const immTok = tokens[++i];
        const imm = Number(immTok);
        if (immTok === undefined || (!Number.isFinite(imm) && !/^[+-]?(?:inf|nan)$/i.test(immTok))) {
          return { ok: false, bytes: new Uint8Array(0), exports: [], error: `Invalid f64.const immediate "${immTok}" in "${name}".` };
        }
        const f64Val = immTok === 'inf' || immTok === '+inf' ? Infinity : immTok === '-inf' ? -Infinity : /^nan$/i.test(immTok) ? NaN : imm;
        body.push(OP_F64_CONST, ...encodeF64Le(f64Val));
      } else if (tok === 'block') {
        if (tokens[i + 1] === 'result' && (tokens[i + 2] === 'i32' || tokens[i + 2] === 'i64' || tokens[i + 2] === 'f32' || tokens[i + 2] === 'f64')) {
          body.push(OP_BLOCK, parseValType(tokens[i + 2]));
          i += 2;
        } else {
          body.push(OP_BLOCK, BLOCKTYPE_EMPTY);
        }
      } else if (tok === 'loop') body.push(OP_LOOP, BLOCKTYPE_EMPTY);
      else if (tok === 'if') {
        if (tokens[i + 1] === 'result' && (tokens[i + 2] === 'i32' || tokens[i + 2] === 'i64' || tokens[i + 2] === 'f32' || tokens[i + 2] === 'f64')) {
          body.push(OP_IF, parseValType(tokens[i + 2]));
          i += 2;
        } else {
          body.push(OP_IF, BLOCKTYPE_EMPTY);
        }
      } else if (tok === 'else') body.push(OP_ELSE);
      else if (tok === 'end') body.push(OP_END);
      else if (tok === 'br' || tok === 'br_if') {
        const d = Number(tokens[++i]);
        if (!Number.isInteger(d) || d < 0) {
          return { ok: false, bytes: new Uint8Array(0), exports: [], error: `Invalid branch depth for ${tok} in "${name}".` };
        }
        body.push(tok === 'br' ? OP_BR : OP_BR_IF, ...encodeUnsignedLeb128(d));
      } else if (tok === 'i32.load') body.push(OP_I32_LOAD, 2, 0);
      else if (tok === 'i32.load8_s') body.push(OP_I32_LOAD8_S, 0, 0);
      else if (tok === 'i32.load8_u') body.push(OP_I32_LOAD8_U, 0, 0);
      else if (tok === 'i32.load16_s') body.push(OP_I32_LOAD16_S, 1, 0);
      else if (tok === 'i32.load16_u') body.push(OP_I32_LOAD16_U, 1, 0);
      else if (tok === 'i32.store') body.push(OP_I32_STORE, 2, 0);
      else if (tok === 'i32.store8') body.push(OP_I32_STORE8, 0, 0);
      else if (tok === 'i32.store16') body.push(OP_I32_STORE16, 1, 0);
      else if (tok === 'memory.size') body.push(OP_MEMORY_SIZE, 0);
      else if (tok === 'memory.grow') body.push(OP_MEMORY_GROW, 0);
      else if (tok === 'memory.copy') body.push(OP_PREFIX_MISC, OP_MISC_MEMORY_COPY, 0, 0);
      else if (tok === 'memory.fill') body.push(OP_PREFIX_MISC, OP_MISC_MEMORY_FILL, 0);
      else if (tok === 'memory.init' || tok === 'data.drop') {
        const dIdx = Number(tokens[++i]);
        if (!Number.isInteger(dIdx) || dIdx < 0) {
          return { ok: false, bytes: new Uint8Array(0), exports: [], error: `Invalid data segment index for ${tok} in "${name}".` };
        }
        needsDataCountSection = true;
        if (tok === 'memory.init') {
          body.push(OP_PREFIX_MISC, OP_MISC_MEMORY_INIT, ...encodeUnsignedLeb128(dIdx), 0);
        } else {
          body.push(OP_PREFIX_MISC, OP_MISC_DATA_DROP, ...encodeUnsignedLeb128(dIdx));
        }
      }
      else if (tok === 'drop') body.push(OP_DROP);
      else if (tok === 'select') body.push(OP_SELECT);
      else if (tok === 'return') body.push(OP_RETURN);
      else if (tok === 'i32.eqz') body.push(OP_I32_EQZ);
      else if (tok === 'i32.clz') body.push(OP_I32_CLZ);
      else if (tok === 'i32.ctz') body.push(OP_I32_CTZ);
      else if (tok === 'i32.popcnt') body.push(OP_I32_POPCNT);
      else if (tok === 'i32.add') body.push(OP_I32_ADD);
      else if (tok === 'i32.sub') body.push(OP_I32_SUB);
      else if (tok === 'i32.mul') body.push(OP_I32_MUL);
      else if (tok === 'i32.div_s') body.push(OP_I32_DIV_S);
      else if (tok === 'i32.div_u') body.push(OP_I32_DIV_U);
      else if (tok === 'i32.rem_s') body.push(OP_I32_REM_S);
      else if (tok === 'i32.rem_u') body.push(OP_I32_REM_U);
      else if (tok === 'i32.and') body.push(OP_I32_AND);
      else if (tok === 'i32.or') body.push(OP_I32_OR);
      else if (tok === 'i32.xor') body.push(OP_I32_XOR);
      else if (tok === 'i32.shl') body.push(OP_I32_SHL);
      else if (tok === 'i32.shr_s') body.push(OP_I32_SHR_S);
      else if (tok === 'i32.shr_u') body.push(OP_I32_SHR_U);
      else if (tok === 'i32.rotl') body.push(OP_I32_ROTL);
      else if (tok === 'i32.rotr') body.push(OP_I32_ROTR);
      else if (tok === 'i32.eq') body.push(OP_I32_EQ);
      else if (tok === 'i32.ne') body.push(OP_I32_NE);
      else if (tok === 'i32.lt_s') body.push(OP_I32_LT_S);
      else if (tok === 'i32.lt_u') body.push(OP_I32_LT_U);
      else if (tok === 'i32.gt_s') body.push(OP_I32_GT_S);
      else if (tok === 'i32.gt_u') body.push(OP_I32_GT_U);
      else if (tok === 'i32.le_s') body.push(OP_I32_LE_S);
      else if (tok === 'i32.le_u') body.push(OP_I32_LE_U);
      else if (tok === 'i32.ge_s') body.push(OP_I32_GE_S);
      else if (tok === 'i32.ge_u') body.push(OP_I32_GE_U);
      else if (tok === 'i64.load') body.push(OP_I64_LOAD, 3, 0);
      else if (tok === 'i64.load8_s') body.push(OP_I64_LOAD8_S, 0, 0);
      else if (tok === 'i64.load8_u') body.push(OP_I64_LOAD8_U, 0, 0);
      else if (tok === 'i64.load16_s') body.push(OP_I64_LOAD16_S, 1, 0);
      else if (tok === 'i64.load16_u') body.push(OP_I64_LOAD16_U, 1, 0);
      else if (tok === 'i64.load32_s') body.push(OP_I64_LOAD32_S, 2, 0);
      else if (tok === 'i64.load32_u') body.push(OP_I64_LOAD32_U, 2, 0);
      else if (tok === 'i64.store') body.push(OP_I64_STORE, 3, 0);
      else if (tok === 'i64.store8') body.push(OP_I64_STORE8, 0, 0);
      else if (tok === 'i64.store16') body.push(OP_I64_STORE16, 1, 0);
      else if (tok === 'i64.store32') body.push(OP_I64_STORE32, 2, 0);
      else if (tok === 'i64.eqz') body.push(OP_I64_EQZ);
      else if (tok === 'i64.clz') body.push(OP_I64_CLZ);
      else if (tok === 'i64.ctz') body.push(OP_I64_CTZ);
      else if (tok === 'i64.popcnt') body.push(OP_I64_POPCNT);
      else if (tok === 'i64.add') body.push(OP_I64_ADD);
      else if (tok === 'i64.sub') body.push(OP_I64_SUB);
      else if (tok === 'i64.mul') body.push(OP_I64_MUL);
      else if (tok === 'i64.div_s') body.push(OP_I64_DIV_S);
      else if (tok === 'i64.div_u') body.push(OP_I64_DIV_U);
      else if (tok === 'i64.rem_s') body.push(OP_I64_REM_S);
      else if (tok === 'i64.rem_u') body.push(OP_I64_REM_U);
      else if (tok === 'i64.and') body.push(OP_I64_AND);
      else if (tok === 'i64.or') body.push(OP_I64_OR);
      else if (tok === 'i64.xor') body.push(OP_I64_XOR);
      else if (tok === 'i64.shl') body.push(OP_I64_SHL);
      else if (tok === 'i64.shr_s') body.push(OP_I64_SHR_S);
      else if (tok === 'i64.shr_u') body.push(OP_I64_SHR_U);
      else if (tok === 'i64.rotl') body.push(OP_I64_ROTL);
      else if (tok === 'i64.rotr') body.push(OP_I64_ROTR);
      else if (tok === 'i64.eq') body.push(OP_I64_EQ);
      else if (tok === 'i64.ne') body.push(OP_I64_NE);
      else if (tok === 'i64.lt_s') body.push(OP_I64_LT_S);
      else if (tok === 'i64.lt_u') body.push(OP_I64_LT_U);
      else if (tok === 'i64.gt_s') body.push(OP_I64_GT_S);
      else if (tok === 'i64.gt_u') body.push(OP_I64_GT_U);
      else if (tok === 'i64.le_s') body.push(OP_I64_LE_S);
      else if (tok === 'i64.le_u') body.push(OP_I64_LE_U);
      else if (tok === 'i64.ge_s') body.push(OP_I64_GE_S);
      else if (tok === 'i64.ge_u') body.push(OP_I64_GE_U);
      else if (tok === 'i32.wrap_i64') body.push(OP_I32_WRAP_I64);
      else if (tok === 'i64.extend_i32_s') body.push(OP_I64_EXTEND_I32_S);
      else if (tok === 'i64.extend_i32_u') body.push(OP_I64_EXTEND_I32_U);
      else if (tok === 'f32.load') body.push(OP_F32_LOAD, 2, 0);
      else if (tok === 'f32.store') body.push(OP_F32_STORE, 2, 0);
      else if (tok === 'f32.abs') body.push(OP_F32_ABS);
      else if (tok === 'f32.neg') body.push(OP_F32_NEG);
      else if (tok === 'f32.sqrt') body.push(OP_F32_SQRT);
      else if (tok === 'f32.add') body.push(OP_F32_ADD);
      else if (tok === 'f32.sub') body.push(OP_F32_SUB);
      else if (tok === 'f32.mul') body.push(OP_F32_MUL);
      else if (tok === 'f32.div') body.push(OP_F32_DIV);
      else if (tok === 'f32.eq') body.push(OP_F32_EQ);
      else if (tok === 'f32.ne') body.push(OP_F32_NE);
      else if (tok === 'f32.lt') body.push(OP_F32_LT);
      else if (tok === 'f32.gt') body.push(OP_F32_GT);
      else if (tok === 'f32.le') body.push(OP_F32_LE);
      else if (tok === 'f32.ge') body.push(OP_F32_GE);
      else if (tok === 'f32.convert_i32_s') body.push(OP_F32_CONVERT_I32_S);
      else if (tok === 'i32.trunc_f32_s') body.push(OP_I32_TRUNC_F32_S);
      else if (tok === 'f32.demote_f64') body.push(OP_F32_DEMOTE_F64);
      else if (tok === 'f64.promote_f32') body.push(OP_F64_PROMOTE_F32);
      else if (tok === 'f64.load') body.push(OP_F64_LOAD, 3, 0);
      else if (tok === 'f64.store') body.push(OP_F64_STORE, 3, 0);
      else if (tok === 'f64.abs') body.push(OP_F64_ABS);
      else if (tok === 'f64.neg') body.push(OP_F64_NEG);
      else if (tok === 'f64.sqrt') body.push(OP_F64_SQRT);
      else if (tok === 'f64.add') body.push(OP_F64_ADD);
      else if (tok === 'f64.sub') body.push(OP_F64_SUB);
      else if (tok === 'f64.mul') body.push(OP_F64_MUL);
      else if (tok === 'f64.div') body.push(OP_F64_DIV);
      else if (tok === 'f64.eq') body.push(OP_F64_EQ);
      else if (tok === 'f64.ne') body.push(OP_F64_NE);
      else if (tok === 'f64.lt') body.push(OP_F64_LT);
      else if (tok === 'f64.gt') body.push(OP_F64_GT);
      else if (tok === 'f64.le') body.push(OP_F64_LE);
      else if (tok === 'f64.ge') body.push(OP_F64_GE);
      else if (tok === 'f64.convert_i32_s') body.push(OP_F64_CONVERT_I32_S);
      else if (tok === 'i32.trunc_f64_s') body.push(OP_I32_TRUNC_F64_S);
      else {
        return { ok: false, bytes: new Uint8Array(0), exports: [], error: `Unsupported WAT token "${tok}" in "${name}".` };
      }
    }
    funcs.push({ name, paramTypes, localTypes, resultTypes, body });
  }

  if (funcs.length === 0) {
    return { ok: false, bytes: new Uint8Array(0), exports: [], error: 'No valid (func (export "...") ...) declarations found in WAT input.' };
  }

  const funcTypeIndices = funcs.map((fn) => getOrAddType(fn.paramTypes, fn.resultTypes));

  // Resolve elem references after function symbols are populated
  const elementSegments: Array<{ offset: number; funcIndices: number[] }> = [];
  for (const el of rawElems) {
    const funcIndices: number[] = [];
    for (const ref of el.refs) {
      const idx = ref.startsWith('$') ? funcSymToIndex.get(ref) : Number(ref);
      if (idx === undefined || !Number.isInteger(idx) || idx < 0) {
        return { ok: false, bytes: new Uint8Array(0), exports: [], error: `Invalid element function reference "${ref}".` };
      }
      funcIndices.push(idx);
    }
    elementSegments.push({ offset: el.offset, funcIndices });
  }

  const sections: number[] = [
    ...WASM_MAGIC,
    ...WASM_VERSION,
    ...makeSection(1, makeVector(typePayloads)),
  ];

  if (imports.length > 0) {
    sections.push(
      ...makeSection(
        2,
        makeVector(
          imports.map((imp, idx) => {
            const modB = encodeUtf8(imp.module);
            const fldB = encodeUtf8(imp.name);
            return [
              ...encodeUnsignedLeb128(modB.length), ...modB,
              ...encodeUnsignedLeb128(fldB.length), ...fldB,
              0x00, // import func
              ...encodeUnsignedLeb128(importTypeIndices[idx]),
            ];
          })
        )
      )
    );
  }

  sections.push(...makeSection(3, makeVector(funcTypeIndices.map((idx) => encodeUnsignedLeb128(idx)))));

  if (tableSpec) {
    const entry =
      tableSpec.max !== undefined
        ? [FUNCREF_TYPE, 1, ...encodeUnsignedLeb128(tableSpec.min), ...encodeUnsignedLeb128(tableSpec.max)]
        : [FUNCREF_TYPE, 0, ...encodeUnsignedLeb128(tableSpec.min)];
    sections.push(...makeSection(4, makeVector([entry])));
  }

  if (memSpec) {
    const entry =
      memSpec.max !== undefined
        ? [1, ...encodeUnsignedLeb128(memSpec.min), ...encodeUnsignedLeb128(memSpec.max)]
        : [0, ...encodeUnsignedLeb128(memSpec.min)];
    sections.push(...makeSection(5, makeVector([entry])));
  }

  if (globals.length > 0) {
    sections.push(
      ...makeSection(
        6,
        makeVector(
          globals.map((g) =>
            g.valType === VALTYPE_F64
              ? [VALTYPE_F64, g.mutable ? 1 : 0, OP_F64_CONST, ...encodeF64Le(asNum(g.init)), OP_END]
              : g.valType === VALTYPE_F32
              ? [VALTYPE_F32, g.mutable ? 1 : 0, OP_F32_CONST, ...encodeF32Le(asNum(g.init)), OP_END]
              : g.valType === VALTYPE_I64
              ? [VALTYPE_I64, g.mutable ? 1 : 0, OP_I64_CONST, ...encodeSignedLeb128_64(asI64(g.init)), OP_END]
              : [VALTYPE_I32, g.mutable ? 1 : 0, OP_I32_CONST, ...encodeSignedLeb128(asNum(g.init)), OP_END]
          )
        )
      )
    );
  }

  sections.push(
    ...makeSection(
      7,
      makeVector(funcs.map((fn, idx) => {
        const nameBytes = encodeUtf8(fn.name);
        return [...encodeUnsignedLeb128(nameBytes.length), ...nameBytes, EXPORT_FUNC, ...encodeUnsignedLeb128(imports.length + idx)];
      }))
    )
  );

  if (elementSegments.length > 0) {
    sections.push(
      ...makeSection(
        9,
        makeVector(
          elementSegments.map((seg) => [
            0x00, // active table 0
            OP_I32_CONST,
            ...encodeSignedLeb128(seg.offset),
            OP_END,
            ...makeVector(seg.funcIndices.map((fi) => encodeUnsignedLeb128(fi))),
          ])
        )
      )
    );
  }

  if (needsDataCountSection) {
    sections.push(...makeSection(12, encodeUnsignedLeb128(dataSegments.length)));
  }

  sections.push(
    ...makeSection(
      10,
      makeVector(funcs.map((fn) => {
        const groups: Array<{ count: number; valType: number }> = [];
        for (const lt of fn.localTypes) {
          const prev = groups[groups.length - 1];
          if (prev && prev.valType === lt) prev.count++;
          else groups.push({ count: 1, valType: lt });
        }
        const localDecl = [
          ...encodeUnsignedLeb128(groups.length),
          ...groups.flatMap((g) => [...encodeUnsignedLeb128(g.count), g.valType]),
        ];
        const b = [...localDecl, ...fn.body, OP_END];
        return [...encodeUnsignedLeb128(b.length), ...b];
      }))
    )
  );

  if (dataSegments.length > 0) {
    sections.push(
      ...makeSection(
        11,
        makeVector(
          dataSegments.map((seg) =>
            seg.mode === 'active'
              ? [
                  0x00, // active memory 0
                  OP_I32_CONST,
                  ...encodeSignedLeb128(seg.offset),
                  OP_END,
                  ...encodeUnsignedLeb128(seg.bytes.length),
                  ...seg.bytes,
                ]
              : [
                  0x01, // passive data segment
                  ...encodeUnsignedLeb128(seg.bytes.length),
                  ...seg.bytes,
                ]
          )
        )
      )
    );
  }

  const bytes = Uint8Array.from(sections);
  const check = validateWasmInternal(bytes);
  if (!check.valid) {
    return { ok: false, bytes, exports: funcs.map((f) => f.name), error: check.errors.join(' ') };
  }
  return { ok: true, bytes, exports: funcs.map((f) => f.name) };
}
