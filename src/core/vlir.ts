/**
 * VLIR — Valdevra Low-Level Intermediate Representation (v1.0.0)
 * 100% Valdevra-owned, zero-dependency, versioned, serializable, typed
 * SSA-lite control-flow-graph IR sitting between VUIR and VMIR.
 *
 * All essential compiler lowering, validation, and optimization passes in this
 * module are implemented internally by Valdevra Studio without third-party IR
 * libraries.
 */

import type { Diagnostic, VuirModule } from './types';

export const VLIR_VERSION = '1.0.0' as const;

export type VlirType = 'i32' | 'i64' | 'f32' | 'f64' | 'ptr' | 'void';

export type VlirBinaryOp =
  | 'add'
  | 'sub'
  | 'mul'
  | 'div_s'
  | 'rem_s'
  | 'and'
  | 'or'
  | 'xor'
  | 'shl'
  | 'shr_s'
  | 'eq'
  | 'ne'
  | 'lt_s'
  | 'gt_s'
  | 'le_s'
  | 'ge_s';

export type VlirInstruction =
  | { op: 'const'; dest: string; type: VlirType; value: number }
  | { op: 'param'; dest: string; type: VlirType; index: number; name: string }
  | { op: 'neg'; dest: string; type: VlirType; operand: string }
  | { op: 'bin'; dest: string; type: VlirType; kind: VlirBinaryOp; lhs: string; rhs: string }
  | { op: 'call'; dest?: string; type: VlirType; callee: string; args: string[] }
  | { op: 'store_local'; slot: string; type: VlirType; value: string }
  | { op: 'load_local'; dest: string; type: VlirType; slot: string }
  | { op: 'alloca_array'; slot: string; elemType: VlirType; length: number }
  | { op: 'load_elem'; dest: string; type: VlirType; slot: string; index: string }
  | { op: 'store_elem'; slot: string; type: VlirType; index: string; value: string }
  | { op: 'write_str'; stringId: string }
  | { op: 'write_err_str'; stringId: string }
  | { op: 'write_i32'; value: string }
  | { op: 'read_i32'; dest: string }
  | { op: 'nop' }
  | { op: 'br'; target: string }
  | { op: 'br_if'; cond: string; thenTarget: string; elseTarget: string }
  | { op: 'ret'; value?: string };

export interface VlirBasicBlock {
  label: string;
  instructions: VlirInstruction[];
}

export interface VlirParam {
  name: string;
  type: VlirType;
  index: number;
}

export interface VlirFunction {
  name: string;
  params: VlirParam[];
  returnType: VlirType;
  exported: boolean;
  blocks: VlirBasicBlock[];
}

export interface VlirModule {
  vlirVersion: typeof VLIR_VERSION;
  sourceFile: string;
  language: string;
  originVuirVersion: string;
  functions: VlirFunction[];
  strings?: Array<{ id: string; value: string }>;
  skippedDeclarations: string[];
  optimizationPasses: string[];
  metadata: {
    owner: 'Valdevra Studio';
    thirdPartyDependencies: 0;
    functionCount: number;
    instructionCount: number;
  };
}

export interface VlirOptimizeResult {
  module: VlirModule;
  passes: string[];
  instructionsBefore: number;
  instructionsAfter: number;
  constantsFolded: number;
  algebraicSimplifications: number;
  deadBlocksRemoved: number;
}

export function countVlirInstructions(module: VlirModule): number {
  let count = 0;
  for (const fn of module.functions) {
    for (const block of fn.blocks) {
      count += block.instructions.length;
    }
  }
  return count;
}

function isTerminator(inst: VlirInstruction): boolean {
  return inst.op === 'ret' || inst.op === 'br' || inst.op === 'br_if';
}

interface ExprToken {
  type: 'num' | 'id' | 'op' | 'lparen' | 'rparen';
  value: string;
}

function tokenizeI32Expr(expr: string): ExprToken[] | null {
  const tokens: ExprToken[] = [];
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
      if (expr[j] === '.') return null;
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
  return tokens.length > 0 ? tokens : null;
}

function lowerExprToVlir(
  expr: string,
  params: Map<string, VlirParam>,
  instructions: VlirInstruction[],
  nextId: () => string
): string | null {
  const tokens = tokenizeI32Expr(expr);
  if (!tokens) return null;
  let pos = 0;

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
    while (
      pos < tokens.length &&
      tokens[pos].type === 'op' &&
      (tokens[pos].value === '*' || tokens[pos].value === '/' || tokens[pos].value === '%')
    ) {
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
      const inner = parseAddSub();
      if (!inner || !tokens[pos] || tokens[pos].type !== 'rparen') return null;
      pos++;
      return inner;
    }
    return null;
  };

  const result = parseAddSub();
  if (!result || pos !== tokens.length) return null;
  return result;
}

function parseParamName(rawParam: string): string | null {
  const cleaned = rawParam.trim();
  if (!cleaned) return null;
  const tsMatch = cleaned.match(/^([A-Za-z_$]\w*)(?:\s*:\s*(?:number|i32|int|int32_t))?$/);
  if (tsMatch) return tsMatch[1];
  const cMatch = cleaned.match(/^(?:const\s+)?(?:int|int32_t|i32)\s+([A-Za-z_$]\w*)$/);
  if (cMatch) return cMatch[1];
  return null;
}

/**
 * Lowers a VUIR v1.0 module (with optional source text for body expressions)
 * into typed VLIR v1.0 basic blocks. Unsupported declarations are explicitly
 * recorded in `skippedDeclarations`.
 */
export function lowerVuirToVlir(vuir: VuirModule, source?: string): VlirModule {
  const functions: VlirFunction[] = [];
  const skipped = new Set<string>();
  const seenNames = new Set<string>();

  if (source) {
    const masked = source
      .replace(/\/\*[\s\S]*?\*\//g, (seg) => seg.replace(/[^\n]/g, ' '))
      .replace(/\/\/[^\n]*/g, '');

    const addFn = (name: string, rawParamList: string, bodyExpr: string, exported: boolean) => {
      if (seenNames.has(name)) return;
      const rawParams = rawParamList.trim() ? rawParamList.split(',') : [];
      const params: VlirParam[] = [];
      const paramMap = new Map<string, VlirParam>();
      for (let i = 0; i < rawParams.length; i++) {
        const pName = parseParamName(rawParams[i]);
        if (!pName) {
          skipped.add(name);
          return;
        }
        const p: VlirParam = { name: pName, type: 'i32', index: i };
        params.push(p);
        paramMap.set(pName, p);
      }

      const instructions: VlirInstruction[] = [];
      for (const p of params) {
        instructions.push({ op: 'param', dest: `%arg${p.index}`, type: 'i32', index: p.index, name: p.name });
      }
      let tempCounter = 0;
      const nextId = () => `%t${tempCounter++}`;
      const resultReg = lowerExprToVlir(bodyExpr, paramMap, instructions, nextId);
      if (!resultReg) {
        skipped.add(name);
        return;
      }
      instructions.push({ op: 'ret', value: resultReg });
      seenNames.add(name);
      functions.push({
        name,
        params,
        returnType: 'i32',
        exported,
        blocks: [{ label: 'entry', instructions }],
      });
    };

    const fnRe =
      /(?:^|\n)\s*(export\s+)?(?:(?:function|fn)\s+|(?:int|int32_t)\s+)([A-Za-z_$]\w*)\s*\(([^)]*)\)(?:\s*(?::\s*(?:number|i32|int)|->\s*i32))?\s*\{\s*return\s+([^;{}]+);\s*\}/g;
    let m: RegExpExecArray | null;
    while ((m = fnRe.exec(masked)) !== null) {
      addFn(m[2], m[3], m[4], Boolean(m[1]) || !source.includes('export '));
    }

    const arrowRe =
      /(?:^|\n)\s*(export\s+)?const\s+([A-Za-z_$]\w*)\s*=\s*\(([^)]*)\)(?:\s*:\s*(?:number|i32))?\s*=>\s*([^;\n{}]+);?/g;
    while ((m = arrowRe.exec(masked)) !== null) {
      addFn(m[2], m[3], m[4], Boolean(m[1]) || !source.includes('export '));
    }

    const constRe =
      /(?:^|\n)\s*export\s+const\s+([A-Za-z_$]\w*)(?:\s*:\s*(?:number|i32))?\s*=\s*(-?\d+(?:\s*[+\-*/%]\s*-?\d+)*)\s*;/g;
    while ((m = constRe.exec(masked)) !== null) {
      addFn(m[1], '', m[2], true);
    }
  }

  for (const node of vuir.nodes) {
    if (seenNames.has(node.name)) continue;
    if (node.kind === 'Variable' && typeof node.value === 'string') {
      const instructions: VlirInstruction[] = [];
      let t = 0;
      const res = lowerExprToVlir(node.value.trim(), new Map(), instructions, () => `%t${t++}`);
      if (res) {
        instructions.push({ op: 'ret', value: res });
        seenNames.add(node.name);
        functions.push({
          name: node.name,
          params: [],
          returnType: 'i32',
          exported: Boolean(node.meta?.exported),
          blocks: [{ label: 'entry', instructions }],
        });
      } else if (node.meta?.exported) {
        skipped.add(node.name);
      }
    } else if (node.kind === 'Function' && node.meta?.exported) {
      skipped.add(node.name);
    }
  }

  const mod: VlirModule = {
    vlirVersion: VLIR_VERSION,
    sourceFile: vuir.sourceFile,
    language: vuir.language,
    originVuirVersion: vuir.vuirVersion,
    functions,
    skippedDeclarations: Array.from(skipped),
    optimizationPasses: [],
    metadata: {
      owner: 'Valdevra Studio',
      thirdPartyDependencies: 0,
      functionCount: functions.length,
      instructionCount: 0,
    },
  };
  mod.metadata.instructionCount = countVlirInstructions(mod);
  return mod;
}

/**
 * Validates VLIR v1.0 structural, CFG, SSA-definition, and terminator invariants.
 */
export function validateVlir(module: VlirModule): Diagnostic[] {
  const diagnostics: Diagnostic[] = [];
  if (!module || typeof module !== 'object' || Array.isArray(module)) {
    return [
      {
        code: 'VLIR-001',
        severity: 'error',
        category: 'semantic',
        message: 'VLIR module payload must be a JSON object.',
      },
    ];
  }
  if (module.vlirVersion !== VLIR_VERSION) {
    diagnostics.push({
      code: 'VLIR-001',
      severity: 'error',
      category: 'semantic',
      message: `Unsupported VLIR version "${module.vlirVersion}". Expected "${VLIR_VERSION}".`,
    });
  }
  if (!Array.isArray(module.functions)) {
    diagnostics.push({
      code: 'VLIR-002',
      severity: 'error',
      category: 'semantic',
      message: 'VLIR module is missing a valid "functions" array.',
    });
    return diagnostics;
  }

  const stringIds = new Set((module.strings ?? []).map((s) => s.id));
  const seenFns = new Set<string>();
  for (const fn of module.functions) {
    if (!fn.name || typeof fn.name !== 'string') {
      diagnostics.push({
        code: 'VLIR-003',
        severity: 'error',
        category: 'semantic',
        message: 'VLIR function is missing a valid name.',
      });
      continue;
    }
    if (seenFns.has(fn.name)) {
      diagnostics.push({
        code: 'VLIR-003',
        severity: 'error',
        category: 'semantic',
        message: `Duplicate VLIR function "${fn.name}".`,
      });
    }
    seenFns.add(fn.name);

    if (!Array.isArray(fn.blocks) || fn.blocks.length === 0) {
      diagnostics.push({
        code: 'VLIR-004',
        severity: 'error',
        category: 'semantic',
        message: `VLIR function "${fn.name}" has no basic blocks.`,
      });
      continue;
    }

    const blockLabels = new Set(fn.blocks.map((b) => b.label));
    if (blockLabels.size !== fn.blocks.length) {
      diagnostics.push({
        code: 'VLIR-004',
        severity: 'error',
        category: 'semantic',
        message: `VLIR function "${fn.name}" contains duplicate basic block labels.`,
      });
    }

    const defined = new Set<string>();
    const checkReg = (reg: string | undefined, blockLabel: string) => {
      if (reg && !defined.has(reg)) {
        diagnostics.push({
          code: 'VLIR-006',
          severity: 'error',
          category: 'semantic',
          message: `Function "${fn.name}" block "${blockLabel}" references undefined value "${reg}".`,
        });
      }
    };

    for (const block of fn.blocks) {
      if (!block.instructions || block.instructions.length === 0) {
        diagnostics.push({
          code: 'VLIR-005',
          severity: 'error',
          category: 'semantic',
          message: `Function "${fn.name}" block "${block.label}" is empty (missing terminator).`,
        });
        continue;
      }

      for (let i = 0; i < block.instructions.length; i++) {
        const inst = block.instructions[i];
        const isLast = i === block.instructions.length - 1;
        if (isTerminator(inst) && !isLast) {
          diagnostics.push({
            code: 'VLIR-005',
            severity: 'warning',
            category: 'semantic',
            message: `Function "${fn.name}" block "${block.label}" has unreachable instructions after terminator.`,
          });
        }
        if (inst.op === 'param' || inst.op === 'const') {
          defined.add(inst.dest);
        } else if (inst.op === 'neg') {
          checkReg(inst.operand, block.label);
          defined.add(inst.dest);
        } else if (inst.op === 'bin') {
          checkReg(inst.lhs, block.label);
          checkReg(inst.rhs, block.label);
          defined.add(inst.dest);
        } else if (inst.op === 'call') {
          for (const a of inst.args) checkReg(a, block.label);
          if (inst.dest) defined.add(inst.dest);
        } else if (inst.op === 'store_local') {
          checkReg(inst.value, block.label);
        } else if (inst.op === 'load_local') {
          defined.add(inst.dest);
        } else if (inst.op === 'alloca_array') {
          if (!Number.isInteger(inst.length) || inst.length < 1 || inst.length > 4096) {
            diagnostics.push({
              code: 'VLIR-008',
              severity: 'error',
              category: 'semantic',
              message: `Function "${fn.name}" block "${block.label}" has invalid array length ${inst.length} for "${inst.slot}".`,
            });
          }
        } else if (inst.op === 'load_elem') {
          checkReg(inst.index, block.label);
          defined.add(inst.dest);
        } else if (inst.op === 'store_elem') {
          checkReg(inst.index, block.label);
          checkReg(inst.value, block.label);
        } else if (inst.op === 'write_str' || inst.op === 'write_err_str') {
          if (!stringIds.has(inst.stringId)) {
            diagnostics.push({
              code: 'VLIR-009',
              severity: 'error',
              category: 'semantic',
              message: `Function "${fn.name}" block "${block.label}" references unknown string literal "${inst.stringId}".`,
            });
          }
        } else if (inst.op === 'write_i32') {
          checkReg(inst.value, block.label);
        } else if (inst.op === 'read_i32') {
          defined.add(inst.dest);
        } else if (inst.op === 'br') {
          if (!blockLabels.has(inst.target)) {
            diagnostics.push({
              code: 'VLIR-007',
              severity: 'error',
              category: 'semantic',
              message: `Function "${fn.name}" block "${block.label}" branches to unknown block "${inst.target}".`,
            });
          }
        } else if (inst.op === 'br_if') {
          checkReg(inst.cond, block.label);
          if (!blockLabels.has(inst.thenTarget) || !blockLabels.has(inst.elseTarget)) {
            diagnostics.push({
              code: 'VLIR-007',
              severity: 'error',
              category: 'semantic',
              message: `Function "${fn.name}" block "${block.label}" has invalid conditional branch target.`,
            });
          }
        } else if (inst.op === 'ret') {
          if (inst.value !== undefined) checkReg(inst.value, block.label);
        }
      }

      if (!isTerminator(block.instructions[block.instructions.length - 1])) {
        diagnostics.push({
          code: 'VLIR-005',
          severity: 'error',
          category: 'semantic',
          message: `Function "${fn.name}" block "${block.label}" is missing a terminating instruction (ret/br/br_if).`,
        });
      }
    }
  }

  return diagnostics;
}

function evalBinaryI32(kind: VlirBinaryOp, a: number, b: number): number | null {
  const x = a | 0;
  const y = b | 0;
  switch (kind) {
    case 'add':
      return (x + y) | 0;
    case 'sub':
      return (x - y) | 0;
    case 'mul':
      return Math.imul(x, y);
    case 'div_s':
      if (y === 0 || (x === -2147483648 && y === -1)) return null;
      return Math.trunc(x / y) | 0;
    case 'rem_s':
      if (y === 0 || (x === -2147483648 && y === -1)) return null;
      return (x % y) | 0;
    case 'and':
      return x & y;
    case 'or':
      return x | y;
    case 'xor':
      return x ^ y;
    case 'shl':
      return x << (y & 31);
    case 'shr_s':
      return x >> (y & 31);
    case 'eq':
      return x === y ? 1 : 0;
    case 'ne':
      return x !== y ? 1 : 0;
    case 'lt_s':
      return x < y ? 1 : 0;
    case 'gt_s':
      return x > y ? 1 : 0;
    case 'le_s':
      return x <= y ? 1 : 0;
    case 'ge_s':
      return x >= y ? 1 : 0;
  }
}

/**
 * Optimizes a VLIR v1.0 module using Valdevra-owned passes:
 * - Constant folding (const-const binops & neg)
 * - Algebraic simplification (x + 0, x - 0, x * 1, x * 0)
 * - Dead basic-block elimination (unreachable blocks from entry)
 */
export function optimizeVlir(module: VlirModule): VlirOptimizeResult {
  const instructionsBefore = countVlirInstructions(module);
  let constantsFolded = 0;
  let algebraicSimplifications = 0;
  let deadBlocksRemoved = 0;

  const optimizedFunctions: VlirFunction[] = module.functions.map((fn) => {
    const constValues = new Map<string, number>();
    const aliases = new Map<string, string>();
    const resolve = (reg: string): string => {
      let cur = reg;
      const seen = new Set<string>();
      while (aliases.has(cur) && !seen.has(cur)) {
        seen.add(cur);
        cur = aliases.get(cur)!;
      }
      return cur;
    };

    // Pass 1: constant folding & algebraic simplification
    const blocks = fn.blocks.map((block) => {
      const out: VlirInstruction[] = [];
      for (const inst of block.instructions) {
        if (inst.op === 'const') {
          constValues.set(inst.dest, inst.value | 0);
          out.push({ ...inst });
          continue;
        }
        if (inst.op === 'neg') {
          const src = resolve(inst.operand);
          if (constValues.has(src)) {
            const val = (-constValues.get(src)!) | 0;
            constValues.set(inst.dest, val);
            out.push({ op: 'const', dest: inst.dest, type: inst.type, value: val });
            constantsFolded += 1;
            continue;
          }
          out.push({ ...inst, operand: src });
          continue;
        }
        if (inst.op === 'bin') {
          const lhs = resolve(inst.lhs);
          const rhs = resolve(inst.rhs);
          const lConst = constValues.get(lhs);
          const rConst = constValues.get(rhs);
          if (lConst !== undefined && rConst !== undefined) {
            const folded = evalBinaryI32(inst.kind, lConst, rConst);
            if (folded !== null) {
              constValues.set(inst.dest, folded);
              out.push({ op: 'const', dest: inst.dest, type: inst.type, value: folded });
              constantsFolded += 1;
              continue;
            }
          }
          // Algebraic identities
          if ((inst.kind === 'add' || inst.kind === 'sub') && rConst === 0) {
            aliases.set(inst.dest, lhs);
            algebraicSimplifications += 1;
            continue;
          }
          if (inst.kind === 'add' && lConst === 0) {
            aliases.set(inst.dest, rhs);
            algebraicSimplifications += 1;
            continue;
          }
          if (inst.kind === 'mul' && rConst === 1) {
            aliases.set(inst.dest, lhs);
            algebraicSimplifications += 1;
            continue;
          }
          if (inst.kind === 'mul' && lConst === 1) {
            aliases.set(inst.dest, rhs);
            algebraicSimplifications += 1;
            continue;
          }
          if (inst.kind === 'mul' && (lConst === 0 || rConst === 0)) {
            constValues.set(inst.dest, 0);
            out.push({ op: 'const', dest: inst.dest, type: inst.type, value: 0 });
            algebraicSimplifications += 1;
            continue;
          }
          out.push({ ...inst, lhs, rhs });
          continue;
        }
        if (inst.op === 'ret') {
          out.push({ op: 'ret', value: inst.value !== undefined ? resolve(inst.value) : undefined });
          continue;
        }
        if (inst.op === 'br_if') {
          out.push({ ...inst, cond: resolve(inst.cond) });
          continue;
        }
        if (inst.op === 'call') {
          out.push({ ...inst, args: inst.args.map(resolve) });
          continue;
        }
        if (inst.op === 'store_local') {
          out.push({ ...inst, value: resolve(inst.value) });
          continue;
        }
        if (inst.op === 'load_elem') {
          out.push({ ...inst, index: resolve(inst.index) });
          continue;
        }
        if (inst.op === 'store_elem') {
          out.push({ ...inst, index: resolve(inst.index), value: resolve(inst.value) });
          continue;
        }
        if (inst.op === 'write_i32') {
          out.push({ ...inst, value: resolve(inst.value) });
          continue;
        }
        out.push({ ...inst });
      }
      return { label: block.label, instructions: out };
    });

    // Pass 2: dead-block elimination from entry block
    const reachable = new Set<string>();
    const blockByLabel = new Map(blocks.map((b) => [b.label, b]));
    const queue = blocks.length > 0 ? [blocks[0].label] : [];
    while (queue.length > 0) {
      const label = queue.shift()!;
      if (reachable.has(label)) continue;
      const b = blockByLabel.get(label);
      if (!b) continue;
      reachable.add(label);
      const last = b.instructions[b.instructions.length - 1];
      if (last?.op === 'br') queue.push(last.target);
      else if (last?.op === 'br_if') {
        queue.push(last.thenTarget);
        queue.push(last.elseTarget);
      }
    }
    const keptBlocks = blocks.filter((b) => reachable.has(b.label));
    deadBlocksRemoved += blocks.length - keptBlocks.length;

    return {
      ...fn,
      blocks: keptBlocks,
    };
  });

  const passes: string[] = [];
  if (constantsFolded > 0) passes.push('vlir-constant-folding');
  if (algebraicSimplifications > 0) passes.push('vlir-algebraic-simplify');
  if (deadBlocksRemoved > 0) passes.push('vlir-dead-block-elim');

  const next: VlirModule = {
    ...module,
    functions: optimizedFunctions,
    optimizationPasses: [...module.optimizationPasses, ...passes],
    metadata: {
      ...module.metadata,
      functionCount: optimizedFunctions.length,
      instructionCount: 0,
    },
  };
  const instructionsAfter = countVlirInstructions(next);
  next.metadata.instructionCount = instructionsAfter;

  return {
    module: next,
    passes,
    instructionsBefore,
    instructionsAfter,
    constantsFolded,
    algebraicSimplifications,
    deadBlocksRemoved,
  };
}

export function serializeVlir(module: VlirModule): string {
  return JSON.stringify(module, null, 2);
}

export function deserializeVlir(raw: string): { module?: VlirModule; diagnostics: Diagnostic[] } {
  try {
    const parsed = JSON.parse(raw) as VlirModule;
    const diagnostics = validateVlir(parsed);
    const hasError = diagnostics.some((d) => d.severity === 'error');
    return { module: hasError ? undefined : parsed, diagnostics };
  } catch (err) {
    return {
      diagnostics: [
        {
          code: 'VLIR-PARSE',
          severity: 'error',
          category: 'syntax',
          message: `Failed to deserialize VLIR JSON: ${err instanceof Error ? err.message : String(err)}`,
        },
      ],
    };
  }
}
