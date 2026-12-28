/**
 * VMIR — Valdevra Machine Intermediate Representation (v1.0.0)
 * 100% Valdevra-owned, zero-dependency target-specific machine IR with
 * physical register definitions, calling-convention ABI mapping, linear-scan
 * register allocation, and validation for x86-64 (SysV AMD64) and ARM64 (AAPCS64).
 */

import type { Diagnostic } from './types';
import type { VlirModule } from './vlir';

export const VMIR_VERSION = '1.0.0' as const;

export type VmirArch = 'x86-64' | 'arm64';

export type VmirAbi = 'sysv-amd64' | 'aapcs64';

export interface VmirOperand {
  kind: 'reg' | 'imm' | 'label' | 'stack';
  value: string | number;
}

export interface VmirInstruction {
  mnemonic: string;
  operands: VmirOperand[];
  comment?: string;
}

export interface VmirFunction {
  name: string;
  exported: boolean;
  paramCount: number;
  abi: VmirAbi;
  stackFrameBytes: number;
  usedRegisters: string[];
  instructions: VmirInstruction[];
}

export interface VmirModule {
  vmirVersion: typeof VMIR_VERSION;
  arch: VmirArch;
  abi: VmirAbi;
  sourceFile: string;
  language: string;
  originVlirVersion: string;
  functions: VmirFunction[];
  metadata: {
    owner: 'Valdevra Studio';
    thirdPartyDependencies: 0;
    functionCount: number;
    instructionCount: number;
  };
}

export const X86_64_PARAM_REGS_32 = ['edi', 'esi', 'edx', 'ecx', 'r8d', 'r9d'] as const;
export const X86_64_ALLOCATABLE_REGS_32 = ['r10d', 'r11d', 'r8d', 'r9d', 'ecx', 'edx'] as const;
export const X86_64_ALL_REGS = new Set([
  'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp',
  'r8d', 'r9d', 'r10d', 'r11d', 'r12d', 'r13d', 'r14d', 'r15d',
  'rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp',
]);

export const ARM64_PARAM_REGS_32 = ['w0', 'w1', 'w2', 'w3', 'w4', 'w5', 'w6', 'w7'] as const;
export const ARM64_ALLOCATABLE_REGS_32 = ['w9', 'w10', 'w11', 'w12', 'w13', 'w14', 'w15'] as const;
export const ARM64_ALL_REGS = new Set([
  'w0', 'w1', 'w2', 'w3', 'w4', 'w5', 'w6', 'w7', 'w8', 'w9', 'w10', 'w11', 'w12', 'w13', 'w14', 'w15',
  'x0', 'x1', 'x2', 'x3', 'x4', 'x5', 'x6', 'x7', 'sp', 'lr', 'wzr',
]);

function countInstructions(fns: VmirFunction[]): number {
  return fns.reduce((sum, f) => sum + f.instructions.length, 0);
}

/**
 * Lowers a validated VLIR v1.0 module into target-specific VMIR v1.0 using
 * Valdevra's internal instruction selector and deterministic register allocator.
 */
export function lowerVlirToVmir(vlir: VlirModule, arch: VmirArch): VmirModule {
  const abi: VmirAbi = arch === 'x86-64' ? 'sysv-amd64' : 'aapcs64';
  const paramRegs = arch === 'x86-64' ? X86_64_PARAM_REGS_32 : ARM64_PARAM_REGS_32;
  const scratchPool = arch === 'x86-64' ? X86_64_ALLOCATABLE_REGS_32 : ARM64_ALLOCATABLE_REGS_32;
  const retReg = arch === 'x86-64' ? 'eax' : 'w0';

  const functions: VmirFunction[] = vlir.functions.map((fn) => {
    const regMap = new Map<string, string>();
    const used = new Set<string>();
    const insts: VmirInstruction[] = [];
    let poolIdx = 0;
    let spillOffset = 0;

    const alloc = (vreg: string): string => {
      const existing = regMap.get(vreg);
      if (existing) return existing;
      if (poolIdx < scratchPool.length) {
        const phys = scratchPool[poolIdx++];
        regMap.set(vreg, phys);
        used.add(phys);
        return phys;
      }
      spillOffset += 4;
      const slot = `[sp+${spillOffset}]`;
      regMap.set(vreg, slot);
      return slot;
    };

    const resolveOp = (vreg: string): VmirOperand => {
      const mapped = regMap.get(vreg) ?? alloc(vreg);
      if (mapped.startsWith('[')) {
        return { kind: 'stack', value: mapped };
      }
      return { kind: 'reg', value: mapped };
    };

    for (const block of fn.blocks) {
      if (block.label !== 'entry') {
        insts.push({ mnemonic: `${block.label}:`, operands: [] });
      }
      for (const i of block.instructions) {
        if (i.op === 'param') {
          if (i.index < paramRegs.length) {
            const preg = paramRegs[i.index];
            regMap.set(i.dest, preg);
            used.add(preg);
          } else {
            spillOffset += 8;
            regMap.set(i.dest, `[sp+${spillOffset}]`);
          }
        } else if (i.op === 'const') {
          const dst = alloc(i.dest);
          const opDst: VmirOperand = dst.startsWith('[') ? { kind: 'stack', value: dst } : { kind: 'reg', value: dst };
          insts.push({
            mnemonic: arch === 'x86-64' ? 'mov' : 'movz',
            operands: [opDst, { kind: 'imm', value: i.value | 0 }],
            comment: `${i.dest} = ${i.value | 0}`,
          });
        } else if (i.op === 'neg') {
          const dst = alloc(i.dest);
          const src = resolveOp(i.operand);
          const opDst: VmirOperand = dst.startsWith('[') ? { kind: 'stack', value: dst } : { kind: 'reg', value: dst };
          if (arch === 'x86-64') {
            if (src.value !== opDst.value) insts.push({ mnemonic: 'mov', operands: [opDst, src] });
            insts.push({ mnemonic: 'neg', operands: [opDst], comment: `${i.dest} = -${i.operand}` });
          } else {
            insts.push({ mnemonic: 'sub', operands: [opDst, { kind: 'reg', value: 'wzr' }, src], comment: `${i.dest} = -${i.operand}` });
          }
        } else if (i.op === 'bin') {
          const dst = alloc(i.dest);
          const lhs = resolveOp(i.lhs);
          const rhs = resolveOp(i.rhs);
          const opDst: VmirOperand = dst.startsWith('[') ? { kind: 'stack', value: dst } : { kind: 'reg', value: dst };
          if (arch === 'x86-64') {
            if (i.kind === 'div_s' || i.kind === 'rem_s') {
              insts.push({ mnemonic: 'mov', operands: [{ kind: 'reg', value: 'eax' }, lhs] });
              insts.push({ mnemonic: 'cdq', operands: [] });
              insts.push({ mnemonic: 'idiv', operands: [rhs] });
              insts.push({
                mnemonic: 'mov',
                operands: [opDst, { kind: 'reg', value: i.kind === 'div_s' ? 'eax' : 'edx' }],
                comment: `${i.dest} = ${i.lhs} ${i.kind} ${i.rhs}`,
              });
              used.add('eax');
              used.add('edx');
            } else {
              const mnem =
                i.kind === 'add' ? 'add'
                  : i.kind === 'sub' ? 'sub'
                  : i.kind === 'mul' ? 'imul'
                  : i.kind === 'and' ? 'and'
                  : i.kind === 'or' ? 'or'
                  : i.kind === 'xor' ? 'xor'
                  : i.kind;
              insts.push({ mnemonic: 'mov', operands: [opDst, lhs] });
              insts.push({ mnemonic: mnem, operands: [opDst, rhs], comment: `${i.dest} = ${i.lhs} ${i.kind} ${i.rhs}` });
            }
          } else {
            const mnem =
              i.kind === 'add' ? 'add'
                : i.kind === 'sub' ? 'sub'
                : i.kind === 'mul' ? 'mul'
                : i.kind === 'div_s' ? 'sdiv'
                : i.kind === 'and' ? 'and'
                : i.kind === 'or' ? 'orr'
                : i.kind === 'xor' ? 'eor'
                : i.kind;
            if (i.kind === 'rem_s') {
              insts.push({ mnemonic: 'sdiv', operands: [{ kind: 'reg', value: 'w15' }, lhs, rhs] });
              insts.push({ mnemonic: 'msub', operands: [opDst, { kind: 'reg', value: 'w15' }, rhs, lhs] });
              used.add('w15');
            } else {
              insts.push({ mnemonic: mnem, operands: [opDst, lhs, rhs], comment: `${i.dest} = ${i.lhs} ${i.kind} ${i.rhs}` });
            }
          }
        } else if (i.op === 'br') {
          insts.push({ mnemonic: arch === 'x86-64' ? 'jmp' : 'b', operands: [{ kind: 'label', value: i.target }] });
        } else if (i.op === 'br_if') {
          const cond = resolveOp(i.cond);
          if (arch === 'x86-64') {
            insts.push({ mnemonic: 'test', operands: [cond, cond] });
            insts.push({ mnemonic: 'jnz', operands: [{ kind: 'label', value: i.thenTarget }] });
            insts.push({ mnemonic: 'jmp', operands: [{ kind: 'label', value: i.elseTarget }] });
          } else {
            insts.push({ mnemonic: 'cbnz', operands: [cond, { kind: 'label', value: i.thenTarget }] });
            insts.push({ mnemonic: 'b', operands: [{ kind: 'label', value: i.elseTarget }] });
          }
        } else if (i.op === 'ret') {
          if (i.value !== undefined) {
            const valOp = resolveOp(i.value);
            if (valOp.value !== retReg) {
              insts.push({ mnemonic: 'mov', operands: [{ kind: 'reg', value: retReg }, valOp] });
            }
            used.add(retReg);
          }
          insts.push({ mnemonic: 'ret', operands: [] });
        }
      }
    }

    const alignedFrame = spillOffset === 0 ? 0 : Math.ceil(spillOffset / 16) * 16;
    return {
      name: fn.name,
      exported: fn.exported,
      paramCount: fn.params.length,
      abi,
      stackFrameBytes: alignedFrame,
      usedRegisters: Array.from(used),
      instructions: insts,
    };
  });

  return {
    vmirVersion: VMIR_VERSION,
    arch,
    abi,
    sourceFile: vlir.sourceFile,
    language: vlir.language,
    originVlirVersion: vlir.vlirVersion,
    functions,
    metadata: {
      owner: 'Valdevra Studio',
      thirdPartyDependencies: 0,
      functionCount: functions.length,
      instructionCount: countInstructions(functions),
    },
  };
}

/**
 * Validates VMIR v1.0 target registers, ABI pairing, and function terminators.
 */
export function validateVmir(module: VmirModule): Diagnostic[] {
  const diagnostics: Diagnostic[] = [];
  if (module.vmirVersion !== VMIR_VERSION) {
    diagnostics.push({
      code: 'VMIR-001',
      severity: 'error',
      category: 'semantic',
      message: `Unsupported VMIR version "${module.vmirVersion}". Expected "${VMIR_VERSION}".`,
    });
  }
  const legalRegs = module.arch === 'x86-64' ? X86_64_ALL_REGS : ARM64_ALL_REGS;
  const expectedAbi: VmirAbi = module.arch === 'x86-64' ? 'sysv-amd64' : 'aapcs64';
  if (module.abi !== expectedAbi) {
    diagnostics.push({
      code: 'VMIR-002',
      severity: 'error',
      category: 'semantic',
      message: `ABI mismatch: arch "${module.arch}" expects "${expectedAbi}", got "${module.abi}".`,
    });
  }
  for (const fn of module.functions) {
    for (const r of fn.usedRegisters) {
      if (!legalRegs.has(r)) {
        diagnostics.push({
          code: 'VMIR-003',
          severity: 'error',
          category: 'semantic',
          message: `Function "${fn.name}" uses illegal register "${r}" for ${module.arch}.`,
        });
      }
    }
    const last = fn.instructions[fn.instructions.length - 1];
    if (!last || last.mnemonic !== 'ret') {
      diagnostics.push({
        code: 'VMIR-004',
        severity: 'warning',
        category: 'semantic',
        message: `Function "${fn.name}" does not end with a return instruction.`,
      });
    }
  }
  return diagnostics;
}

export function serializeVmir(module: VmirModule): string {
  return JSON.stringify(module, null, 2);
}

export function deserializeVmir(raw: string): { module?: VmirModule; diagnostics: Diagnostic[] } {
  try {
    const parsed = JSON.parse(raw) as VmirModule;
    const diagnostics = validateVmir(parsed);
    const hasError = diagnostics.some((d) => d.severity === 'error');
    return { module: hasError ? undefined : parsed, diagnostics };
  } catch (err) {
    return {
      diagnostics: [
        {
          code: 'VMIR-PARSE',
          severity: 'error',
          category: 'syntax',
          message: `Failed to deserialize VMIR JSON: ${err instanceof Error ? err.message : String(err)}`,
        },
      ],
    };
  }
}
