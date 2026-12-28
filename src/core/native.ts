/**
 * Valdevra Internal Assembly, Native Machine-Code Encoding & Object-File Engine.
 * 100% Valdevra-owned, zero-dependency, browser-safe binary writer & inspector.
 *
 * Implements:
 * - Genuine x86-64 (SysV AMD64) machine-code encoding for pure i32 functions.
 * - Genuine ARM64 (AAPCS64) 32-bit fixed-width instruction encoding.
 * - Relocatable object-file emitters: ELF64 (.o), PE/COFF (.obj), Mach-O 64 (.o).
 * - Independent structural binary validator for ELF64, PE/COFF, and Mach-O 64.
 *
 * Honesty Rule:
 * - Never fabricates binaries or claims full executable linking when emitting a
 *   relocatable object (.o/.obj). Unsupported VLIR ops are reported via NAT-001/NAT-002.
 */

import type { Diagnostic } from './types';
import type { VlirFunction, VlirInstruction, VlirModule } from './vlir';

export type NativeArch = 'x86-64' | 'arm64';
export type NativeObjectFormat = 'elf64' | 'pe-coff' | 'macho64';

export interface NativeRelocation {
  offset: number;
  symbol: string;
  kind:
    | 'x86_64-pc32'
    | 'x86_64-rodata-len'
    | 'arm64-call26'
    | 'arm64-adrp'
    | 'arm64-add-lo12'
    | 'arm64-rodata-len';
  addend: number;
}

export interface EncodedFunctionWithRelocs {
  bytes: Uint8Array;
  relocations: NativeRelocation[];
}

export interface EncodedFunction {
  name: string;
  offset: number;
  size: number;
  bytes: Uint8Array;
  abi: 'sysv-amd64' | 'aapcs64';
}

export interface Elf64RelocationInfo {
  offset: number;
  type: number;
  symbol: string;
  addend: number;
  section: string;
}

export interface NativeEmitResult {
  ok: boolean;
  arch: NativeArch;
  format: NativeObjectFormat;
  bytes: Uint8Array;
  byteLength: number;
  symbols: Array<{ name: string; offset: number; size: number; exported: boolean }>;
  undefinedSymbols?: string[];
  relocationCount?: number;
  skippedFunctions: string[];
  diagnostics: Diagnostic[];
  note: string;
}

export interface NativeObjectInspection {
  format: NativeObjectFormat | 'unknown';
  arch: NativeArch | 'unknown';
  byteLength: number;
  valid: boolean;
  sections: Array<{ name: string; size: number; offset: number }>;
  symbols: Array<{ name: string; value: number; size: number; shndx?: number; bind?: number }>;
  relocations?: Elf64RelocationInfo[];
  undefinedSymbols?: string[];
  error?: string;
}

function u16le(n: number): number[] {
  return [n & 0xff, (n >>> 8) & 0xff];
}

function u32le(n: number): number[] {
  const v = n >>> 0;
  return [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
}

function u64le(n: number): number[] {
  const lo = n >>> 0;
  const hi = Math.floor(n / 0x100000000) >>> 0;
  return [...u32le(lo), ...u32le(hi)];
}

function i64le(n: number): number[] {
  const v = Math.trunc(n);
  const lo = v | 0;
  const hi = Math.floor(v / 0x100000000) | 0;
  return [...u32le(lo), ...u32le(hi)];
}

function readU16le(bytes: Uint8Array, offset: number): number {
  return bytes[offset] | (bytes[offset + 1] << 8);
}

function readU32le(bytes: Uint8Array, offset: number): number {
  return (bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24)) >>> 0;
}

function readU64le(bytes: Uint8Array, offset: number): number {
  return readU32le(bytes, offset) + readU32le(bytes, offset + 4) * 0x100000000;
}

function readI64le(bytes: Uint8Array, offset: number): number {
  const lo = readU32le(bytes, offset);
  const hi = readU32le(bytes, offset + 4) | 0;
  return hi * 0x100000000 + lo;
}

function encodeUtf8Bytes(str: string): number[] {
  return Array.from(new TextEncoder().encode(str));
}

function cStringBytes(str: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < str.length; i++) {
    out.push(str.charCodeAt(i) & 0x7f);
  }
  out.push(0);
  return out;
}

function readCString(bytes: Uint8Array, offset: number, maxLen: number): string {
  let out = '';
  for (let i = offset; i < Math.min(bytes.length, offset + maxLen); i++) {
    if (bytes[i] === 0) break;
    out += String.fromCharCode(bytes[i]);
  }
  return out;
}

function padFixed(str: string, len: number): number[] {
  const out = new Array<number>(len).fill(0);
  for (let i = 0; i < Math.min(str.length, len); i++) {
    out[i] = str.charCodeAt(i) & 0x7f;
  }
  return out;
}

function alignTo(len: number, alignment: number): number {
  const rem = len % alignment;
  return rem === 0 ? len : len + (alignment - rem);
}

// =============================================================================
// 1. x86-64 (SysV AMD64) Genuine Machine-Code Encoder
// =============================================================================

/**
 * Relocation-aware x86-64 (SysV AMD64) encoder supporting pure single-block i32
 * functions with arithmetic, bitwise, shift, comparison, and inter-function
 * `call` instructions (up to 6 i32 args in edi/esi/edx/ecx/r8d/r9d).
 */
function needsCfgEncoder(fn: VlirFunction): boolean {
  if (fn.blocks.length !== 1) return true;
  for (const ins of fn.blocks[0].instructions) {
    if (
      ins.op === 'br' ||
      ins.op === 'br_if' ||
      ins.op === 'store_local' ||
      ins.op === 'load_local' ||
      ins.op === 'alloca_array' ||
      ins.op === 'load_elem' ||
      ins.op === 'store_elem' ||
      ins.op === 'write_str' ||
      ins.op === 'write_err_str' ||
      ins.op === 'write_i32' ||
      ins.op === 'read_i32' ||
      ins.op === 'nop'
    ) {
      return true;
    }
  }
  return false;
}

export type NativeTargetAbi = 'elf64-linux' | 'pe32+' | 'macho64';

function encodeX86_64CfgFunction(
  fn: VlirFunction,
  targetAbi: NativeTargetAbi = 'elf64-linux'
): EncodedFunctionWithRelocs | null {
  if (fn.params.length > 6 || fn.blocks.length === 0) return null;

  const vregSlots = new Map<string, number>();
  const localSlots = new Map<string, number>();
  const arrayBaseSlots = new Map<string, number>();
  let nextSlot = 1; // 1-based; byte offset from rbp is slot * 4
  const getVregSlot = (v: string): number => {
    let s = vregSlots.get(v);
    if (s === undefined) {
      s = nextSlot++;
      vregSlots.set(v, s);
    }
    return s;
  };
  const getLocalSlot = (name: string): number => {
    let s = localSlots.get(name);
    if (s === undefined) {
      s = nextSlot++;
      localSlots.set(name, s);
    }
    return s;
  };

  // Pre-allocate slots for all defs, locals & fixed-size arrays
  for (const b of fn.blocks) {
    for (const ins of b.instructions) {
      if (
        ins.op === 'param' ||
        ins.op === 'const' ||
        ins.op === 'neg' ||
        ins.op === 'bin' ||
        ins.op === 'load_local' ||
        ins.op === 'load_elem' ||
        ins.op === 'read_i32'
      ) {
        getVregSlot(ins.dest);
      } else if (ins.op === 'call') {
        if (ins.args.length > 6) return null;
        if (ins.dest) getVregSlot(ins.dest);
      } else if (ins.op === 'alloca_array') {
        if (!arrayBaseSlots.has(ins.slot)) {
          nextSlot += ins.length;
          // elem[0] lives at rbp - baseSlot*4; ascending indices move toward higher addresses
          arrayBaseSlots.set(ins.slot, nextSlot - 1);
        }
      }
      if (ins.op === 'store_local' || ins.op === 'load_local') {
        getLocalSlot(ins.slot);
      }
    }
  }

  const totalBytes = Math.max(16, alignTo((nextSlot - 1) * 4, 16));
  const code: number[] = [];
  const relocations: NativeRelocation[] = [];
  const blockOffsets = new Map<string, number>();
  const branchFixups: Array<{ patchOff: number; target: string }> = [];

  const modrmForReg = (reg: number): number | null => {
    switch (reg) {
      case 0: return 0x85; // eax
      case 1: return 0x8d; // ecx
      case 2: return 0x95; // edx
      case 6: return 0xb5; // esi
      case 7: return 0xbd; // edi
      case 8: return 0x85; // r8d (with REX.R)
      case 9: return 0x8d; // r9d (with REX.R)
      default: return null;
    }
  };
  const emitLoadSlot = (reg: number, slot: number) => {
    const rm = modrmForReg(reg)!;
    const disp = (-(slot * 4)) | 0;
    if (reg >= 8) code.push(0x44);
    code.push(0x8b, rm, ...u32le(disp));
  };
  const emitStoreSlot = (slot: number, reg: number) => {
    const rm = modrmForReg(reg)!;
    const disp = (-(slot * 4)) | 0;
    if (reg >= 8) code.push(0x44);
    code.push(0x89, rm, ...u32le(disp));
  };
  const emitSetCc = (cc: number) => {
    code.push(0x39, 0xc8); // cmp eax, ecx
    code.push(0x0f, cc, 0xc0); // setcc al
    code.push(0x0f, 0xb6, 0xc0); // movzx eax, al
  };

  // Prologue: RSP stays strictly 16-byte aligned across all blocks & calls
  code.push(0x55); // push rbp
  code.push(0x48, 0x89, 0xe5); // mov rbp, rsp
  code.push(0x48, 0x81, 0xec, ...u32le(totalBytes)); // sub rsp, totalBytes

  const paramArgRegs = [7, 6, 2, 1, 8, 9]; // edi, esi, edx, ecx, r8d, r9d
  for (const b of fn.blocks) {
    blockOffsets.set(b.label, code.length);
    for (const ins of b.instructions) {
      if (ins.op === 'nop') {
        code.push(0x90);
      } else if (ins.op === 'param') {
        emitStoreSlot(getVregSlot(ins.dest), paramArgRegs[ins.index]);
      } else if (ins.op === 'const') {
        const v = ins.value | 0;
        if (v === 0) code.push(0x31, 0xc0);
        else code.push(0xb8, ...u32le(v));
        emitStoreSlot(getVregSlot(ins.dest), 0);
      } else if (ins.op === 'load_local') {
        emitLoadSlot(0, getLocalSlot(ins.slot));
        emitStoreSlot(getVregSlot(ins.dest), 0);
      } else if (ins.op === 'store_local') {
        const vs = vregSlots.get(ins.value);
        if (vs === undefined) return null;
        emitLoadSlot(0, vs);
        emitStoreSlot(getLocalSlot(ins.slot), 0);
      } else if (ins.op === 'alloca_array') {
        // Already reserved in stack frame prologue
      } else if (ins.op === 'load_elem') {
        const baseSlot = arrayBaseSlots.get(ins.slot);
        const idxSlot = vregSlots.get(ins.index);
        if (baseSlot === undefined || idxSlot === undefined) return null;
        emitLoadSlot(1, idxSlot); // mov ecx, [rbp - idx]
        code.push(0x48, 0x63, 0xc9); // movsxd rcx, ecx
        code.push(0x48, 0x8d, 0x85, ...u32le((-(baseSlot * 4)) | 0)); // lea rax, [rbp - baseOff]
        code.push(0x8b, 0x04, 0x88); // mov eax, [rax + rcx*4]
        emitStoreSlot(getVregSlot(ins.dest), 0);
      } else if (ins.op === 'store_elem') {
        const baseSlot = arrayBaseSlots.get(ins.slot);
        const idxSlot = vregSlots.get(ins.index);
        const valSlot = vregSlots.get(ins.value);
        if (baseSlot === undefined || idxSlot === undefined || valSlot === undefined) return null;
        emitLoadSlot(1, idxSlot); // mov ecx, [rbp - idx]
        code.push(0x48, 0x63, 0xc9); // movsxd rcx, ecx
        code.push(0x48, 0x8d, 0x95, ...u32le((-(baseSlot * 4)) | 0)); // lea rdx, [rbp - baseOff]
        emitLoadSlot(0, valSlot); // mov eax, [rbp - val]
        code.push(0x89, 0x04, 0x8a); // mov [rdx + rcx*4], eax
      } else if (ins.op === 'write_str' || ins.op === 'write_err_str') {
        const sym = `__str:${ins.stringId}`;
        const fd = ins.op === 'write_err_str' ? 0x02 : 0x01;
        if (targetAbi === 'pe32+') {
          code.push(0xbf, fd, 0x00, 0x00, 0x00); // mov edi, fd (1=stdout, 2=stderr)
          code.push(0x48, 0x8d, 0x35, 0x00, 0x00, 0x00, 0x00); // lea rsi, [rip + disp32]
          relocations.push({ offset: code.length - 4, symbol: sym, kind: 'x86_64-pc32', addend: -4 });
          code.push(0xba, 0x00, 0x00, 0x00, 0x00); // mov edx, len32
          relocations.push({ offset: code.length - 4, symbol: sym, kind: 'x86_64-rodata-len', addend: 0 });
          code.push(0xe8, 0x00, 0x00, 0x00, 0x00); // call __valdevra_write_str
          relocations.push({
            offset: code.length - 4,
            symbol: '__valdevra_write_str',
            kind: 'x86_64-pc32',
            addend: -4,
          });
        } else {
          code.push(0xb8, 0x01, 0x00, 0x00, 0x00); // mov eax, 1 (SYS_write)
          code.push(0xbf, fd, 0x00, 0x00, 0x00); // mov edi, fd (1=stdout, 2=stderr)
          code.push(0x48, 0x8d, 0x35, 0x00, 0x00, 0x00, 0x00); // lea rsi, [rip + disp32]
          relocations.push({ offset: code.length - 4, symbol: sym, kind: 'x86_64-pc32', addend: -4 });
          code.push(0xba, 0x00, 0x00, 0x00, 0x00); // mov edx, len32
          relocations.push({ offset: code.length - 4, symbol: sym, kind: 'x86_64-rodata-len', addend: 0 });
          code.push(0x0f, 0x05); // syscall
        }
      } else if (ins.op === 'write_i32') {
        const vs = vregSlots.get(ins.value);
        if (vs === undefined) return null;
        emitLoadSlot(7, vs); // mov edi, [rbp - val]
        code.push(0xe8, 0x00, 0x00, 0x00, 0x00); // call __valdevra_print_i32
        relocations.push({
          offset: code.length - 4,
          symbol: '__valdevra_print_i32',
          kind: 'x86_64-pc32',
          addend: -4,
        });
      } else if (ins.op === 'read_i32') {
        code.push(0xe8, 0x00, 0x00, 0x00, 0x00); // call __valdevra_read_i32
        relocations.push({
          offset: code.length - 4,
          symbol: '__valdevra_read_i32',
          kind: 'x86_64-pc32',
          addend: -4,
        });
        emitStoreSlot(getVregSlot(ins.dest), 0);
      } else if (ins.op === 'neg') {
        const os = vregSlots.get(ins.operand);
        if (os === undefined) return null;
        emitLoadSlot(0, os);
        code.push(0xf7, 0xd8); // neg eax
        emitStoreSlot(getVregSlot(ins.dest), 0);
      } else if (ins.op === 'bin') {
        const ls = vregSlots.get(ins.lhs);
        const rs = vregSlots.get(ins.rhs);
        if (ls === undefined || rs === undefined) return null;
        emitLoadSlot(0, ls);
        emitLoadSlot(1, rs);
        switch (ins.kind) {
          case 'add': code.push(0x01, 0xc8); break;
          case 'sub': code.push(0x29, 0xc8); break;
          case 'mul': code.push(0x0f, 0xaf, 0xc1); break;
          case 'div_s': code.push(0x99, 0xf7, 0xf9); break;
          case 'rem_s': code.push(0x99, 0xf7, 0xf9, 0x89, 0xd0); break;
          case 'and': code.push(0x21, 0xc8); break;
          case 'or': code.push(0x09, 0xc8); break;
          case 'xor': code.push(0x31, 0xc8); break;
          case 'shl': code.push(0xd3, 0xe0); break;
          case 'shr_s': code.push(0xd3, 0xf8); break;
          case 'eq': emitSetCc(0x94); break;
          case 'ne': emitSetCc(0x95); break;
          case 'lt_s': emitSetCc(0x9c); break;
          case 'gt_s': emitSetCc(0x9f); break;
          case 'le_s': emitSetCc(0x9e); break;
          case 'ge_s': emitSetCc(0x9d); break;
          default: return null;
        }
        emitStoreSlot(getVregSlot(ins.dest), 0);
      } else if (ins.op === 'call') {
        for (let i = 0; i < ins.args.length; i++) {
          const as = vregSlots.get(ins.args[i]);
          if (as === undefined) return null;
          emitLoadSlot(paramArgRegs[i], as);
        }
        code.push(0xe8, 0x00, 0x00, 0x00, 0x00); // call rel32
        relocations.push({
          offset: code.length - 4,
          symbol: ins.callee,
          kind: 'x86_64-pc32',
          addend: -4,
        });
        if (ins.dest) emitStoreSlot(getVregSlot(ins.dest), 0);
      } else if (ins.op === 'br') {
        code.push(0xe9, 0x00, 0x00, 0x00, 0x00); // jmp rel32
        branchFixups.push({ patchOff: code.length - 4, target: ins.target });
      } else if (ins.op === 'br_if') {
        const cs = vregSlots.get(ins.cond);
        if (cs === undefined) return null;
        emitLoadSlot(0, cs);
        code.push(0x85, 0xc0); // test eax, eax
        code.push(0x0f, 0x85, 0x00, 0x00, 0x00, 0x00); // jnz rel32
        branchFixups.push({ patchOff: code.length - 4, target: ins.thenTarget });
        code.push(0xe9, 0x00, 0x00, 0x00, 0x00); // jmp rel32
        branchFixups.push({ patchOff: code.length - 4, target: ins.elseTarget });
      } else if (ins.op === 'ret') {
        if (ins.value !== undefined) {
          const rs = vregSlots.get(ins.value);
          if (rs === undefined) return null;
          emitLoadSlot(0, rs);
        }
        code.push(0x48, 0x89, 0xec); // mov rsp, rbp
        code.push(0x5d); // pop rbp
        code.push(0xc3); // ret
      } else {
        return null;
      }
    }
  }

  for (const fx of branchFixups) {
    const targetOff = blockOffsets.get(fx.target);
    if (targetOff === undefined) return null;
    const disp = (targetOff - (fx.patchOff + 4)) | 0;
    const b = u32le(disp);
    for (let i = 0; i < 4; i++) code[fx.patchOff + i] = b[i];
  }

  return { bytes: Uint8Array.from(code), relocations };
}

export function encodeX86_64FunctionWithRelocs(
  fn: VlirFunction,
  targetAbi: NativeTargetAbi = 'elf64-linux'
): EncodedFunctionWithRelocs | null {
  if (needsCfgEncoder(fn)) return encodeX86_64CfgFunction(fn, targetAbi);
  if (fn.params.length > 6) return null;
  const insts = fn.blocks[0].instructions;
  const code: number[] = [];
  const relocations: NativeRelocation[] = [];

  const emitPushReg64 = (idx: number) => {
    if (idx < 8) code.push(0x50 + idx);
    else code.push(0x41, 0x50 + (idx - 8));
  };
  const emitPopReg64 = (idx: number) => {
    if (idx < 8) code.push(0x58 + idx);
    else code.push(0x41, 0x58 + (idx - 8));
  };
  const emitMovEaxParam = (paramIdx: number) => {
    if (paramIdx === 0) code.push(0x89, 0xf8); // mov eax, edi
    else if (paramIdx === 1) code.push(0x89, 0xf0); // mov eax, esi
    else if (paramIdx === 2) code.push(0x89, 0xd0); // mov eax, edx
    else if (paramIdx === 3) code.push(0x89, 0xc8); // mov eax, ecx
    else if (paramIdx === 4) code.push(0x44, 0x89, 0xc0); // mov eax, r8d
    else if (paramIdx === 5) code.push(0x44, 0x89, 0xc8); // mov eax, r9d
  };

  // Evaluate VLIR expression graph
  const defMap = new Map<string, VlirInstruction>();
  let retValue: string | undefined;
  let hasCalls = false;
  for (const ins of insts) {
    if (ins.op === 'param' || ins.op === 'const' || ins.op === 'neg' || ins.op === 'bin') {
      defMap.set(ins.dest, ins);
    } else if (ins.op === 'call') {
      if (!ins.dest || ins.args.length > 6) return null;
      hasCalls = true;
      defMap.set(ins.dest, ins);
    } else if (ins.op === 'ret') {
      retValue = ins.value;
    } else {
      return null;
    }
  }
  if (!retValue) return null;

  const hasParams = fn.params.length > 0;
  const retDef = defMap.get(retValue);
  // Fast path: direct parameter or constant return with zero frame overhead
  if (retDef?.op === 'const' && !hasParams && !hasCalls) {
    const v = retDef.value | 0;
    if (v === 0) return { bytes: Uint8Array.from([0x31, 0xc0, 0xc3]), relocations: [] };
    return { bytes: Uint8Array.from([0xb8, ...u32le(v), 0xc3]), relocations: [] };
  }
  if (retDef?.op === 'param' && !hasParams && !hasCalls) {
    emitMovEaxParam(retDef.index);
    return { bytes: Uint8Array.from([...code, 0xc3]), relocations: [] };
  }

  const useFrame = hasParams || hasCalls;
  const frameSize = hasParams ? alignTo(fn.params.length * 4, 16) : 0;
  if (useFrame) {
    code.push(0x55); // push rbp (aligns rsp to 16 bytes)
    code.push(0x48, 0x89, 0xe5); // mov rbp, rsp
    if (frameSize > 0) code.push(0x48, 0x83, 0xec, frameSize); // sub rsp, frameSize
    const storeParamOps: number[][] = [
      [0x89, 0x7d], // mov [rbp-disp8], edi
      [0x89, 0x75], // mov [rbp-disp8], esi
      [0x89, 0x55], // mov [rbp-disp8], edx
      [0x89, 0x4d], // mov [rbp-disp8], ecx
      [0x44, 0x89, 0x45], // mov [rbp-disp8], r8d
      [0x44, 0x89, 0x4d], // mov [rbp-disp8], r9d
    ];
    for (let i = 0; i < fn.params.length; i++) {
      const disp = (256 - (i + 1) * 4) & 0xff;
      code.push(...storeParamOps[i], disp);
    }
  }

  let stackDepth = 0; // tracks 8-byte pushes since aligned prologue
  const emitSetCc = (cc: number) => {
    code.push(0x39, 0xc8); // cmp eax, ecx
    code.push(0x0f, cc, 0xc0); // setcc al
    code.push(0x0f, 0xb6, 0xc0); // movzx eax, al
  };

  const emitExpr = (reg: string): boolean => {
    const def = defMap.get(reg);
    if (!def) return false;
    if (def.op === 'param') {
      const disp = (256 - (def.index + 1) * 4) & 0xff;
      code.push(0x8b, 0x45, disp); // mov eax, [rbp-disp8]
      return true;
    }
    if (def.op === 'const') {
      const v = def.value | 0;
      if (v === 0) code.push(0x31, 0xc0); // xor eax, eax
      else code.push(0xb8, ...u32le(v)); // mov eax, imm32
      return true;
    }
    if (def.op === 'neg') {
      if (!emitExpr(def.operand)) return false;
      code.push(0xf7, 0xd8); // neg eax
      return true;
    }
    if (def.op === 'call') {
      // Evaluate args left-to-right onto stack so nested calls never clobber
      for (let i = 0; i < def.args.length; i++) {
        if (!emitExpr(def.args[i])) return false;
        emitPushReg64(0); // push rax
        stackDepth += 1;
      }
      // Pop into SysV AMD64 arg registers in reverse order (r9, r8, rcx, rdx, rsi, rdi)
      const argRegs = [7, 6, 2, 1, 8, 9];
      for (let i = def.args.length - 1; i >= 0; i--) {
        emitPopReg64(argRegs[i]);
        stackDepth -= 1;
      }
      const needsPad = stackDepth % 2 !== 0;
      if (needsPad) code.push(0x48, 0x83, 0xec, 0x08); // sub rsp, 8
      code.push(0xe8, 0x00, 0x00, 0x00, 0x00); // call rel32 (patched by linker)
      relocations.push({
        offset: code.length - 4,
        symbol: def.callee,
        kind: 'x86_64-pc32',
        addend: -4,
      });
      if (needsPad) code.push(0x48, 0x83, 0xc4, 0x08); // add rsp, 8
      return true;
    }
    if (def.op === 'bin') {
      if (!emitExpr(def.lhs)) return false;
      emitPushReg64(0); // push rax (lhs)
      stackDepth += 1;
      if (!emitExpr(def.rhs)) return false;
      code.push(0x89, 0xc1); // mov ecx, eax (rhs)
      emitPopReg64(0); // pop rax (lhs)
      stackDepth -= 1;
      switch (def.kind) {
        case 'add': code.push(0x01, 0xc8); return true; // add eax, ecx
        case 'sub': code.push(0x29, 0xc8); return true; // sub eax, ecx
        case 'mul': code.push(0x0f, 0xaf, 0xc1); return true; // imul eax, ecx
        case 'div_s': code.push(0x99, 0xf7, 0xf9); return true; // cdq; idiv ecx
        case 'rem_s': code.push(0x99, 0xf7, 0xf9, 0x89, 0xd0); return true; // cdq; idiv ecx; mov eax, edx
        case 'and': code.push(0x21, 0xc8); return true; // and eax, ecx
        case 'or': code.push(0x09, 0xc8); return true; // or eax, ecx
        case 'xor': code.push(0x31, 0xc8); return true; // xor eax, ecx
        case 'shl': code.push(0xd3, 0xe0); return true; // sal eax, cl
        case 'shr_s': code.push(0xd3, 0xf8); return true; // sar eax, cl
        case 'eq': emitSetCc(0x94); return true; // sete
        case 'ne': emitSetCc(0x95); return true; // setne
        case 'lt_s': emitSetCc(0x9c); return true; // setl
        case 'gt_s': emitSetCc(0x9f); return true; // setg
        case 'le_s': emitSetCc(0x9e); return true; // setle
        case 'ge_s': emitSetCc(0x9d); return true; // setge
        default: return false;
      }
    }
    return false;
  };

  if (!emitExpr(retValue)) return null;

  if (useFrame) {
    code.push(0x48, 0x89, 0xec); // mov rsp, rbp
    code.push(0x5d); // pop rbp
  }
  code.push(0xc3); // ret
  return { bytes: Uint8Array.from(code), relocations };
}

/**
 * Encodes a pure self-contained single-block i32 VLIR function into genuine
 * x86-64 SysV ABI machine code (returns null if relocations are required).
 */
export function encodeX86_64Function(fn: VlirFunction): Uint8Array | null {
  const res = encodeX86_64FunctionWithRelocs(fn);
  if (!res || res.relocations.length > 0) return null;
  return res.bytes;
}

// =============================================================================
// 2. ARM64 (AArch64 / AAPCS64) Genuine 32-bit Instruction Encoder
// =============================================================================

/**
 * Relocation-aware ARM64 (AArch64 / AAPCS64) 32-bit fixed-width encoder
 * supporting arithmetic, bitwise, shift, comparison, and inter-function `bl`
 * calls (up to 8 i32 args in w0..w7) with strict 16-byte SP alignment.
 */
function encodeArm64CfgFunction(
  fn: VlirFunction,
  targetAbi: NativeTargetAbi = 'elf64-linux'
): EncodedFunctionWithRelocs | null {
  if (fn.params.length > 8 || fn.blocks.length === 0) return null;

  const vregSlots = new Map<string, number>();
  const localSlots = new Map<string, number>();
  const arrayBaseSlots = new Map<string, number>();
  let nextSlot = 1;
  const getVregSlot = (v: string): number => {
    let s = vregSlots.get(v);
    if (s === undefined) {
      s = nextSlot++;
      vregSlots.set(v, s);
    }
    return s;
  };
  const getLocalSlot = (name: string): number => {
    let s = localSlots.get(name);
    if (s === undefined) {
      s = nextSlot++;
      localSlots.set(name, s);
    }
    return s;
  };

  for (const b of fn.blocks) {
    for (const ins of b.instructions) {
      if (
        ins.op === 'param' ||
        ins.op === 'const' ||
        ins.op === 'neg' ||
        ins.op === 'bin' ||
        ins.op === 'load_local' ||
        ins.op === 'load_elem' ||
        ins.op === 'read_i32'
      ) {
        getVregSlot(ins.dest);
      } else if (ins.op === 'call') {
        if (ins.args.length > 8) return null;
        if (ins.dest) getVregSlot(ins.dest);
      } else if (ins.op === 'alloca_array') {
        if (!arrayBaseSlots.has(ins.slot)) {
          nextSlot += ins.length;
          arrayBaseSlots.set(ins.slot, nextSlot - 1);
        }
      }
      if (ins.op === 'store_local' || ins.op === 'load_local') {
        getLocalSlot(ins.slot);
      }
    }
  }

  const totalBytes = Math.max(16, alignTo((nextSlot - 1) * 4, 16));
  if (totalBytes > 4095) return null;

  const words: number[] = [];
  const relocations: NativeRelocation[] = [];
  const blockWordOffsets = new Map<string, number>();
  const branchFixups: Array<{ wordIdx: number; kind: 'b26' | 'cbnz19'; target: string }> = [];

  const emitMovImm32 = (rd: number, imm: number) => {
    const u = imm >>> 0;
    const lo = u & 0xffff;
    const hi = (u >>> 16) & 0xffff;
    words.push((0x52800000 | (lo << 5) | (rd & 31)) >>> 0);
    if (hi !== 0) words.push((0x72a00000 | (hi << 5) | (rd & 31)) >>> 0);
  };
  const emitLoadSlot = (rt: number, slot: number) => {
    const off = slot * 4;
    if (off <= 256) {
      const simm9 = (-off) & 0x1ff;
      words.push((0xb84003a0 | (simm9 << 12) | (rt & 31)) >>> 0); // ldur w<rt>, [x29, #-off]
    } else {
      words.push((0xd10003b0 | ((off & 0xfff) << 10)) >>> 0); // sub x16, x29, #off
      words.push((0xb9400200 | (rt & 31)) >>> 0); // ldr w<rt>, [x16]
    }
  };
  const emitStoreSlot = (slot: number, rt: number) => {
    const off = slot * 4;
    if (off <= 256) {
      const simm9 = (-off) & 0x1ff;
      words.push((0xb80003a0 | (simm9 << 12) | (rt & 31)) >>> 0); // stur w<rt>, [x29, #-off]
    } else {
      words.push((0xd10003b0 | ((off & 0xfff) << 10)) >>> 0); // sub x16, x29, #off
      words.push((0xb9000200 | (rt & 31)) >>> 0); // str w<rt>, [x16]
    }
  };
  const emitCmp = (rn: number, rm: number) => words.push((0x6b00001f | ((rm & 31) << 16) | ((rn & 31) << 5)) >>> 0);
  const emitCset = (rd: number, invCond: number) => words.push((0x1a9f07e0 | ((invCond & 0xf) << 12) | (rd & 31)) >>> 0);

  // Prologue: strict 16-byte SP alignment
  words.push(0xa9bf7bfd); // stp x29, x30, [sp, #-16]!
  words.push(0x910003fd); // mov x29, sp
  words.push((0xd10003ff | ((totalBytes & 0xfff) << 10)) >>> 0); // sub sp, sp, #totalBytes

  for (const b of fn.blocks) {
    blockWordOffsets.set(b.label, words.length);
    for (const ins of b.instructions) {
      if (ins.op === 'nop') {
        words.push(0xd503201f);
      } else if (ins.op === 'param') {
        emitStoreSlot(getVregSlot(ins.dest), ins.index);
      } else if (ins.op === 'const') {
        emitMovImm32(9, ins.value);
        emitStoreSlot(getVregSlot(ins.dest), 9);
      } else if (ins.op === 'load_local') {
        emitLoadSlot(9, getLocalSlot(ins.slot));
        emitStoreSlot(getVregSlot(ins.dest), 9);
      } else if (ins.op === 'store_local') {
        const vs = vregSlots.get(ins.value);
        if (vs === undefined) return null;
        emitLoadSlot(9, vs);
        emitStoreSlot(getLocalSlot(ins.slot), 9);
      } else if (ins.op === 'alloca_array') {
        // Already reserved in stack frame prologue
      } else if (ins.op === 'load_elem') {
        const baseSlot = arrayBaseSlots.get(ins.slot);
        const idxSlot = vregSlots.get(ins.index);
        if (baseSlot === undefined || idxSlot === undefined) return null;
        const baseOff = baseSlot * 4;
        emitLoadSlot(10, idxSlot); // w10 = index
        words.push((0xd10003b0 | ((baseOff & 0xfff) << 10)) >>> 0); // sub x16, x29, #baseOff
        words.push(0x93407d4a); // sxtw x10, w10
        words.push(0xd37ef54a); // lsl x10, x10, #2
        words.push(0x8b0a0210); // add x16, x16, x10
        words.push(0xb9400209); // ldr w9, [x16]
        emitStoreSlot(getVregSlot(ins.dest), 9);
      } else if (ins.op === 'store_elem') {
        const baseSlot = arrayBaseSlots.get(ins.slot);
        const idxSlot = vregSlots.get(ins.index);
        const valSlot = vregSlots.get(ins.value);
        if (baseSlot === undefined || idxSlot === undefined || valSlot === undefined) return null;
        const baseOff = baseSlot * 4;
        emitLoadSlot(10, idxSlot); // w10 = index
        emitLoadSlot(9, valSlot); // w9 = value
        words.push((0xd10003b0 | ((baseOff & 0xfff) << 10)) >>> 0); // sub x16, x29, #baseOff
        words.push(0x93407d4a); // sxtw x10, w10
        words.push(0xd37ef54a); // lsl x10, x10, #2
        words.push(0x8b0a0210); // add x16, x16, x10
        words.push(0xb9000209); // str w9, [x16]
      } else if (ins.op === 'write_str' || ins.op === 'write_err_str') {
        const sym = `__str:${ins.stringId}`;
        const fdWord = ins.op === 'write_err_str' ? 0xd2800040 : 0xd2800020; // movz x0, #2 | #1
        words.push(fdWord);
        relocations.push({ offset: words.length * 4, symbol: sym, kind: 'arm64-adrp', addend: 0 });
        words.push(0x90000001); // adrp x1, #page
        relocations.push({ offset: words.length * 4, symbol: sym, kind: 'arm64-add-lo12', addend: 0 });
        words.push(0x91000021); // add x1, x1, #pageoff
        relocations.push({ offset: words.length * 4, symbol: sym, kind: 'arm64-rodata-len', addend: 0 });
        words.push(0xd2800002); // movz x2, #len16
        if (targetAbi === 'pe32+') {
          relocations.push({
            offset: words.length * 4,
            symbol: '__valdevra_write_str',
            kind: 'arm64-call26',
            addend: 0,
          });
          words.push(0x94000000); // bl __valdevra_write_str
        } else {
          words.push(0xd2800808); // movz x8, #64 (SYS_write)
          words.push(0xd4000001); // svc #0
        }
      } else if (ins.op === 'write_i32') {
        const vs = vregSlots.get(ins.value);
        if (vs === undefined) return null;
        emitLoadSlot(0, vs); // w0 = value
        relocations.push({
          offset: words.length * 4,
          symbol: '__valdevra_print_i32',
          kind: 'arm64-call26',
          addend: 0,
        });
        words.push(0x94000000); // bl __valdevra_print_i32
      } else if (ins.op === 'read_i32') {
        relocations.push({
          offset: words.length * 4,
          symbol: '__valdevra_read_i32',
          kind: 'arm64-call26',
          addend: 0,
        });
        words.push(0x94000000); // bl __valdevra_read_i32
        emitStoreSlot(getVregSlot(ins.dest), 0);
      } else if (ins.op === 'neg') {
        const os = vregSlots.get(ins.operand);
        if (os === undefined) return null;
        emitLoadSlot(9, os);
        words.push((0x4b000000 | (9 << 16) | (31 << 5) | 9) >>> 0); // sub w9, wzr, w9
        emitStoreSlot(getVregSlot(ins.dest), 9);
      } else if (ins.op === 'bin') {
        const ls = vregSlots.get(ins.lhs);
        const rs = vregSlots.get(ins.rhs);
        if (ls === undefined || rs === undefined) return null;
        emitLoadSlot(9, ls);
        emitLoadSlot(10, rs);
        switch (ins.kind) {
          case 'add': words.push(0x0b0a0129); break; // add w9, w9, w10
          case 'sub': words.push(0x4b0a0129); break; // sub w9, w9, w10
          case 'mul': words.push(0x1b0a7d29); break; // mul w9, w9, w10
          case 'div_s': words.push(0x1aca0d29); break; // sdiv w9, w9, w10
          case 'rem_s':
            words.push(0x1aca0d28); // sdiv w8, w9, w10
            words.push(0x1b0aa509); // msub w9, w8, w10, w9
            break;
          case 'and': words.push(0x0a0a0129); break;
          case 'or': words.push(0x2a0a0129); break;
          case 'xor': words.push(0x4a0a0129); break;
          case 'shl': words.push(0x1aca2129); break; // lslv w9, w9, w10
          case 'shr_s': words.push(0x1aca2929); break; // asrv w9, w9, w10
          case 'eq': emitCmp(9, 10); emitCset(9, 0x1); break;
          case 'ne': emitCmp(9, 10); emitCset(9, 0x0); break;
          case 'lt_s': emitCmp(9, 10); emitCset(9, 0xa); break;
          case 'gt_s': emitCmp(9, 10); emitCset(9, 0xd); break;
          case 'le_s': emitCmp(9, 10); emitCset(9, 0xc); break;
          case 'ge_s': emitCmp(9, 10); emitCset(9, 0xb); break;
          default: return null;
        }
        emitStoreSlot(getVregSlot(ins.dest), 9);
      } else if (ins.op === 'call') {
        for (let i = 0; i < ins.args.length; i++) {
          const as = vregSlots.get(ins.args[i]);
          if (as === undefined) return null;
          emitLoadSlot(i, as);
        }
        relocations.push({
          offset: words.length * 4,
          symbol: ins.callee,
          kind: 'arm64-call26',
          addend: 0,
        });
        words.push(0x94000000); // bl #0
        if (ins.dest) emitStoreSlot(getVregSlot(ins.dest), 0);
      } else if (ins.op === 'br') {
        branchFixups.push({ wordIdx: words.length, kind: 'b26', target: ins.target });
        words.push(0x14000000); // b #0
      } else if (ins.op === 'br_if') {
        const cs = vregSlots.get(ins.cond);
        if (cs === undefined) return null;
        emitLoadSlot(9, cs);
        branchFixups.push({ wordIdx: words.length, kind: 'cbnz19', target: ins.thenTarget });
        words.push(0x35000009); // cbnz w9, #0
        branchFixups.push({ wordIdx: words.length, kind: 'b26', target: ins.elseTarget });
        words.push(0x14000000); // b #0
      } else if (ins.op === 'ret') {
        if (ins.value !== undefined) {
          const rs = vregSlots.get(ins.value);
          if (rs === undefined) return null;
          emitLoadSlot(0, rs);
        }
        words.push(0x910003bf); // mov sp, x29
        words.push(0xa8c17bfd); // ldp x29, x30, [sp], #16
        words.push(0xd65f03c0); // ret
      } else {
        return null;
      }
    }
  }

  for (const fx of branchFixups) {
    const targetWord = blockWordOffsets.get(fx.target);
    if (targetWord === undefined) return null;
    const delta = targetWord - fx.wordIdx;
    if (fx.kind === 'b26') {
      if (delta < -0x2000000 || delta > 0x1ffffff) return null;
      words[fx.wordIdx] = (0x14000000 | (delta & 0x03ffffff)) >>> 0;
    } else {
      if (delta < -0x40000 || delta > 0x3ffff) return null;
      words[fx.wordIdx] = (0x35000009 | ((delta & 0x0007ffff) << 5)) >>> 0;
    }
  }

  const out: number[] = [];
  for (const w of words) out.push(...u32le(w));
  return { bytes: Uint8Array.from(out), relocations };
}

export function encodeArm64FunctionWithRelocs(
  fn: VlirFunction,
  targetAbi: NativeTargetAbi = 'elf64-linux'
): EncodedFunctionWithRelocs | null {
  if (needsCfgEncoder(fn)) return encodeArm64CfgFunction(fn, targetAbi);
  if (fn.params.length > 8) return null;
  const insts = fn.blocks[0].instructions;
  const words: number[] = [];
  const relocations: NativeRelocation[] = [];

  const emitMovImm32 = (rd: number, imm: number) => {
    const u = imm >>> 0;
    const lo = u & 0xffff;
    const hi = (u >>> 16) & 0xffff;
    words.push((0x52800000 | (lo << 5) | (rd & 31)) >>> 0); // movz w<rd>, #lo
    if (hi !== 0) {
      words.push((0x72a00000 | (hi << 5) | (rd & 31)) >>> 0); // movk w<rd>, #hi, lsl #16
    }
  };
  const emitMovReg = (rd: number, rm: number) => {
    if (rd === rm) return;
    words.push((0x2a0003e0 | ((rm & 31) << 16) | (rd & 31)) >>> 0); // orr w<rd>, wzr, w<rm>
  };
  const emitAdd = (rd: number, rn: number, rm: number) => words.push((0x0b000000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
  const emitSub = (rd: number, rn: number, rm: number) => words.push((0x4b000000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
  const emitMul = (rd: number, rn: number, rm: number) => words.push((0x1b007c00 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
  const emitSdiv = (rd: number, rn: number, rm: number) => words.push((0x1ac00c00 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
  const emitAnd = (rd: number, rn: number, rm: number) => words.push((0x0a000000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
  const emitOrr = (rd: number, rn: number, rm: number) => words.push((0x2a000000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
  const emitEor = (rd: number, rn: number, rm: number) => words.push((0x4a000000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
  const emitLslv = (rd: number, rn: number, rm: number) => words.push((0x1ac02000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
  const emitAsrv = (rd: number, rn: number, rm: number) => words.push((0x1ac02800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
  const emitCmp = (rn: number, rm: number) => words.push((0x6b00001f | ((rm & 31) << 16) | ((rn & 31) << 5)) >>> 0);
  const emitCset = (rd: number, invCond: number) => words.push((0x1a9f07e0 | ((invCond & 0xf) << 12) | (rd & 31)) >>> 0);
  const emitMsub = (rd: number, rn: number, rm: number, ra: number) =>
    words.push((0x1b008000 | ((rm & 31) << 16) | ((ra & 31) << 10) | ((rn & 31) << 5) | (rd & 31)) >>> 0);

  const emitBinOp = (kind: string, dst: number, l: number, r: number): boolean => {
    switch (kind) {
      case 'add': emitAdd(dst, l, r); return true;
      case 'sub': emitSub(dst, l, r); return true;
      case 'mul': emitMul(dst, l, r); return true;
      case 'div_s': emitSdiv(dst, l, r); return true;
      case 'rem_s': emitSdiv(8, l, r); emitMsub(dst, 8, r, l); return true;
      case 'and': emitAnd(dst, l, r); return true;
      case 'or': emitOrr(dst, l, r); return true;
      case 'xor': emitEor(dst, l, r); return true;
      case 'shl': emitLslv(dst, l, r); return true;
      case 'shr_s': emitAsrv(dst, l, r); return true;
      case 'eq': emitCmp(l, r); emitCset(dst, 0x1); return true; // inv EQ = NE
      case 'ne': emitCmp(l, r); emitCset(dst, 0x0); return true; // inv NE = EQ
      case 'lt_s': emitCmp(l, r); emitCset(dst, 0xa); return true; // inv LT = GE
      case 'gt_s': emitCmp(l, r); emitCset(dst, 0xd); return true; // inv GT = LE
      case 'le_s': emitCmp(l, r); emitCset(dst, 0xc); return true; // inv LE = GT
      case 'ge_s': emitCmp(l, r); emitCset(dst, 0xb); return true; // inv GE = LT
      default: return false;
    }
  };

  const defMap = new Map<string, VlirInstruction>();
  let retValue: string | undefined;
  let hasCalls = false;
  for (const ins of insts) {
    if (ins.op === 'param' || ins.op === 'const' || ins.op === 'neg' || ins.op === 'bin') {
      defMap.set(ins.dest, ins);
    } else if (ins.op === 'call') {
      if (!ins.dest || ins.args.length > 8) return null;
      hasCalls = true;
      defMap.set(ins.dest, ins);
    } else if (ins.op === 'ret') {
      retValue = ins.value;
    } else {
      return null;
    }
  }
  if (!retValue) return null;

  if (!hasCalls) {
    // Fast linear register-allocated path (w9..w15) for leaf functions
    const regMap = new Map<string, number>();
    let nextScratch = 9;
    const allocTemp = (vreg: string): number | null => {
      if (regMap.has(vreg)) return regMap.get(vreg)!;
      if (nextScratch > 15) return null;
      const r = nextScratch++;
      regMap.set(vreg, r);
      return r;
    };

    let retReg = 0;
    for (const ins of insts) {
      if (ins.op === 'param') {
        regMap.set(ins.dest, ins.index);
      } else if (ins.op === 'const') {
        const dst = allocTemp(ins.dest);
        if (dst === null) return null;
        emitMovImm32(dst, ins.value);
      } else if (ins.op === 'neg') {
        const dst = allocTemp(ins.dest);
        const src = regMap.get(ins.operand);
        if (dst === null || src === undefined) return null;
        emitSub(dst, 31, src);
      } else if (ins.op === 'bin') {
        const dst = allocTemp(ins.dest);
        const l = regMap.get(ins.lhs);
        const r = regMap.get(ins.rhs);
        if (dst === null || l === undefined || r === undefined) return null;
        if (!emitBinOp(ins.kind, dst, l, r)) return null;
      } else if (ins.op === 'ret') {
        if (!ins.value) return null;
        const src = regMap.get(ins.value);
        if (src === undefined) return null;
        retReg = src;
      } else {
        return null;
      }
    }

    emitMovReg(0, retReg);
    words.push(0xd65f03c0); // ret (x30)
    const out: number[] = [];
    for (const w of words) out.push(...u32le(w));
    return { bytes: Uint8Array.from(out), relocations: [] };
  }

  // Frame-backed AAPCS64 stack-machine lowering for functions containing calls
  const frameSize = alignTo(fn.params.length * 4, 16);
  words.push(0xa9bf7bfd); // stp x29, x30, [sp, #-16]!
  words.push(0x910003fd); // mov x29, sp
  if (frameSize > 0) {
    words.push((0xd10003ff | ((frameSize & 0xfff) << 10)) >>> 0); // sub sp, sp, #frameSize
    for (let i = 0; i < fn.params.length; i++) {
      const simm9 = -((i + 1) * 4) & 0x1ff;
      words.push((0xb80003a0 | (simm9 << 12) | (i & 31)) >>> 0); // stur w<i>, [x29, #simm9]
    }
  }

  const pushX9 = () => words.push(0xf81f0fe9); // str x9, [sp, #-16]!
  const popX = (reg: number) => words.push((0xf84107e0 | (reg & 31)) >>> 0); // ldr x<reg>, [sp], #16

  const emitExpr = (reg: string): boolean => {
    const def = defMap.get(reg);
    if (!def) return false;
    if (def.op === 'param') {
      const simm9 = -((def.index + 1) * 4) & 0x1ff;
      words.push((0xb84003a0 | (simm9 << 12) | 9) >>> 0); // ldur w9, [x29, #simm9]
      return true;
    }
    if (def.op === 'const') {
      emitMovImm32(9, def.value);
      return true;
    }
    if (def.op === 'neg') {
      if (!emitExpr(def.operand)) return false;
      emitSub(9, 31, 9);
      return true;
    }
    if (def.op === 'call') {
      for (let i = 0; i < def.args.length; i++) {
        if (!emitExpr(def.args[i])) return false;
        pushX9();
      }
      for (let i = def.args.length - 1; i >= 0; i--) {
        popX(i); // loads into w0..w7 (x0..x7)
      }
      relocations.push({
        offset: words.length * 4,
        symbol: def.callee,
        kind: 'arm64-call26',
        addend: 0,
      });
      words.push(0x94000000); // bl #0 (patched by linker)
      emitMovReg(9, 0);
      return true;
    }
    if (def.op === 'bin') {
      if (!emitExpr(def.lhs)) return false;
      pushX9();
      if (!emitExpr(def.rhs)) return false;
      emitMovReg(10, 9); // w10 = rhs
      popX(9); // w9 = lhs
      return emitBinOp(def.kind, 9, 9, 10);
    }
    return false;
  };

  if (!emitExpr(retValue)) return null;
  emitMovReg(0, 9);
  words.push(0x910003bf); // mov sp, x29
  words.push(0xa8c17bfd); // ldp x29, x30, [sp], #16
  words.push(0xd65f03c0); // ret

  const out: number[] = [];
  for (const w of words) out.push(...u32le(w));
  return { bytes: Uint8Array.from(out), relocations };
}

/**
 * Encodes a pure self-contained single-block i32 VLIR function into genuine
 * AArch64 32-bit fixed-width little-endian instructions (returns null if relocations are required).
 */
export function encodeArm64Function(fn: VlirFunction): Uint8Array | null {
  const res = encodeArm64FunctionWithRelocs(fn);
  if (!res || res.relocations.length > 0) return null;
  return res.bytes;
}

// =============================================================================
// 3. Relocatable Object-File Emitters: ELF64, PE/COFF, Mach-O 64
// =============================================================================

function packFunctions(fns: EncodedFunction[], alignment: number): { text: Uint8Array; packed: EncodedFunction[] } {
  const buf: number[] = [];
  const packed: EncodedFunction[] = [];
  for (const fn of fns) {
    while (buf.length % alignment !== 0) buf.push(0);
    const offset = buf.length;
    for (let i = 0; i < fn.bytes.length; i++) buf.push(fn.bytes[i]);
    packed.push({ ...fn, offset });
  }
  return { text: Uint8Array.from(buf), packed };
}

const R_X86_64_PC32 = 2;
const R_AARCH64_ADR_PREL_PG_HI21 = 275;
const R_AARCH64_ADD_ABS_LO12_NC = 277;
const R_AARCH64_CALL26 = 283;

interface Elf64ObjectRelaDraft {
  offset: number;
  symbol: string; // '__rodata_section__' or symbol name
  type: number;
  addend: number;
}

function emitElf64Object(
  arch: NativeArch,
  packed: EncodedFunction[],
  text: Uint8Array,
  rodata: Uint8Array = new Uint8Array(0),
  relas: Elf64ObjectRelaDraft[] = []
): { bytes: Uint8Array; undefinedSymbols: string[]; relocationCount: number } {
  const hasRodata = rodata.length > 0;
  const hasRelas = relas.length > 0;

  // Dynamic section indices:
  // 0=NULL, 1=.text, [2=.rodata], [relaIdx=.rela.text], symtabIdx=.symtab,
  // strtabIdx=.strtab, shstrtabIdx=.shstrtab, gnuStackIdx=.note.GNU-stack
  let nextSec = 2;
  const rodataSecIdx = hasRodata ? nextSec++ : -1;
  const relaSecIdx = hasRelas ? nextSec++ : -1;
  const symtabSecIdx = nextSec++;
  const strtabSecIdx = nextSec++;
  const shstrtabSecIdx = nextSec++;
  const gnuStackSecIdx = nextSec++;
  const totalSections = nextSec;

  const shstrtab: number[] = [0];
  const addShStr = (s: string) => {
    const off = shstrtab.length;
    shstrtab.push(...cStringBytes(s));
    return off;
  };
  const shNameText = addShStr('.text');
  const shNameRodata = hasRodata ? addShStr('.rodata') : 0;
  const shNameRelaText = hasRelas ? addShStr('.rela.text') : 0;
  const shNameSymtab = addShStr('.symtab');
  const shNameStrtab = addShStr('.strtab');
  const shNameShstrtab = addShStr('.shstrtab');
  const shNameGnuStack = addShStr('.note.GNU-stack');

  const strtab: number[] = [0];
  const addStr = (s: string) => {
    const off = strtab.length;
    strtab.push(...cStringBytes(s));
    return off;
  };

  // Elf64_Sym entries (24 bytes each):
  //   0: STN_UNDEF
  //   [1]: local STT_SECTION symbol for .rodata (when .rodata exists)
  //   firstGlobal..: STB_GLOBAL defined functions, then STB_GLOBAL SHN_UNDEF externs
  const symEntries: number[] = [];
  const symIndexByName = new Map<string, number>();
  let symCount = 0;

  const pushSym = (nameOff: number, info: number, shndx: number, value: number, size: number): number => {
    const idx = symCount++;
    symEntries.push(
      ...u32le(nameOff),
      info,
      0, // st_other
      ...u16le(shndx),
      ...u64le(value),
      ...u64le(size)
    );
    return idx;
  };

  pushSym(0, 0, 0, 0, 0); // 0 = STN_UNDEF

  let rodataSymIdx = -1;
  if (hasRodata) {
    // STB_LOCAL (0) | STT_SECTION (3)
    rodataSymIdx = pushSym(0, 3, rodataSecIdx, 0, 0);
  }

  const firstGlobalIdx = symCount;
  const definedNames = new Set<string>();
  for (const fn of packed) {
    const nameOff = addStr(fn.name);
    const idx = pushSym(nameOff, (1 << 4) | 2, 1, fn.offset, fn.size); // STB_GLOBAL | STT_FUNC
    symIndexByName.set(fn.name, idx);
    definedNames.add(fn.name);
  }

  const undefinedSymbols: string[] = [];
  for (const r of relas) {
    if (r.symbol === '__rodata_section__') continue;
    if (!definedNames.has(r.symbol) && !symIndexByName.has(r.symbol)) {
      const nameOff = addStr(r.symbol);
      const idx = pushSym(nameOff, (1 << 4) | 0, 0, 0, 0); // STB_GLOBAL | STT_NOTYPE, SHN_UNDEF
      symIndexByName.set(r.symbol, idx);
      undefinedSymbols.push(r.symbol);
    }
  }

  // Elf64_Rela entries (24 bytes each)
  const relaEntries: number[] = [];
  for (const r of relas) {
    const symIdx = r.symbol === '__rodata_section__' ? rodataSymIdx : symIndexByName.get(r.symbol)!;
    relaEntries.push(
      ...u64le(r.offset),
      ...u32le(r.type),
      ...u32le(symIdx), // r_info = (symIdx << 32) | type (little-endian)
      ...i64le(r.addend)
    );
  }

  const headerSize = 64;
  const textOff = headerSize;
  let cursor = textOff + text.length;
  const rodataOff = hasRodata ? alignTo(cursor, 8) : 0;
  if (hasRodata) cursor = rodataOff + rodata.length;
  const relaOff = hasRelas ? alignTo(cursor, 8) : 0;
  if (hasRelas) cursor = relaOff + relaEntries.length;
  const symOff = alignTo(cursor, 8);
  const strOff = symOff + symEntries.length;
  const shstrOff = strOff + strtab.length;
  const shTableOff = alignTo(shstrOff + shstrtab.length, 8);

  const eMachine = arch === 'x86-64' ? 62 : 183; // EM_X86_64 | EM_AARCH64
  const elfHeader: number[] = [
    0x7f, 0x45, 0x4c, 0x46, // EI_MAG
    2, // ELFCLASS64
    1, // ELFDATA2LSB
    1, // EV_CURRENT
    0, // ELFOSABI_NONE
    0, 0, 0, 0, 0, 0, 0, 0, // padding
    ...u16le(1), // e_type: ET_REL
    ...u16le(eMachine), // e_machine
    ...u32le(1), // e_version
    ...u64le(0), // e_entry
    ...u64le(0), // e_phoff
    ...u64le(shTableOff), // e_shoff
    ...u32le(0), // e_flags
    ...u16le(64), // e_ehsize
    ...u16le(0), // e_phentsize
    ...u16le(0), // e_phnum
    ...u16le(64), // e_shentsize
    ...u16le(totalSections), // e_shnum
    ...u16le(shstrtabSecIdx), // e_shstrndx
  ];

  const makeShdr = (
    name: number,
    type: number,
    flags: number,
    offset: number,
    size: number,
    link = 0,
    info = 0,
    addralign = 1,
    entsize = 0
  ): number[] => [
    ...u32le(name),
    ...u32le(type),
    ...u64le(flags),
    ...u64le(0), // sh_addr
    ...u64le(offset),
    ...u64le(size),
    ...u32le(link),
    ...u32le(info),
    ...u64le(addralign),
    ...u64le(entsize),
  ];

  const shdrs: number[] = [
    ...makeShdr(0, 0, 0, 0, 0), // 0: SHT_NULL
    ...makeShdr(shNameText, 1, 6, textOff, text.length, 0, 0, 16, 0), // 1: .text (SHF_ALLOC|SHF_EXECINSTR)
  ];
  if (hasRodata) {
    shdrs.push(...makeShdr(shNameRodata, 1, 2, rodataOff, rodata.length, 0, 0, 8, 0)); // .rodata (SHF_ALLOC)
  }
  if (hasRelas) {
    shdrs.push(...makeShdr(shNameRelaText, 4, 0x40, relaOff, relaEntries.length, symtabSecIdx, 1, 8, 24)); // .rela.text (SHT_RELA, SHF_INFO_LINK)
  }
  shdrs.push(
    ...makeShdr(shNameSymtab, 2, 0, symOff, symEntries.length, strtabSecIdx, firstGlobalIdx, 8, 24), // .symtab
    ...makeShdr(shNameStrtab, 3, 0, strOff, strtab.length, 0, 0, 1, 0), // .strtab
    ...makeShdr(shNameShstrtab, 3, 0, shstrOff, shstrtab.length, 0, 0, 1, 0), // .shstrtab
    ...makeShdr(shNameGnuStack, 1, 0, shstrOff + shstrtab.length, 0, 0, 0, 1, 0) // .note.GNU-stack
  );
  void gnuStackSecIdx;

  const totalSize = shTableOff + shdrs.length;
  const out = new Uint8Array(totalSize);
  out.set(elfHeader, 0);
  out.set(text, textOff);
  if (hasRodata) out.set(rodata, rodataOff);
  if (hasRelas) out.set(relaEntries, relaOff);
  out.set(symEntries, symOff);
  out.set(strtab, strOff);
  out.set(shstrtab, shstrOff);
  out.set(shdrs, shTableOff);
  return { bytes: out, undefinedSymbols, relocationCount: relas.length };
}

function emitPeCoffObject(arch: NativeArch, packed: EncodedFunction[], text: Uint8Array): Uint8Array {
  const machine = arch === 'x86-64' ? 0x8664 : 0xaa64; // AMD64 | ARM64
  const headerSize = 20;
  const sectionHdrSize = 40;
  const textOff = headerSize + sectionHdrSize;
  const symOff = textOff + text.length;

  const strtabPayload: number[] = [];
  const syms: number[] = [];
  for (const fn of packed) {
    if (fn.name.length <= 8) {
      syms.push(...padFixed(fn.name, 8));
    } else {
      const strOff = 4 + strtabPayload.length;
      strtabPayload.push(...cStringBytes(fn.name));
      syms.push(...u32le(0), ...u32le(strOff));
    }
    syms.push(
      ...u32le(fn.offset), // Value
      ...u16le(1), // SectionNumber (1 = .text)
      ...u16le(0x20), // Type (function)
      2, // StorageClass (IMAGE_SYM_CLASS_EXTERNAL)
      0 // NumberOfAuxSymbols
    );
  }

  const strtabSize = 4 + strtabPayload.length;
  const header: number[] = [
    ...u16le(machine),
    ...u16le(1), // NumberOfSections
    ...u32le(0), // TimeDateStamp (deterministic 0)
    ...u32le(symOff), // PointerToSymbolTable
    ...u32le(packed.length), // NumberOfSymbols
    ...u16le(0), // SizeOfOptionalHeader
    ...u16le(0), // Characteristics
  ];
  const textSectionHdr: number[] = [
    ...padFixed('.text', 8),
    ...u32le(0), // VirtualSize (0 for COFF .obj)
    ...u32le(0), // VirtualAddress
    ...u32le(text.length), // SizeOfRawData
    ...u32le(textOff), // PointerToRawData
    ...u32le(0), // PointerToRelocations
    ...u32le(0), // PointerToLinenumbers
    ...u16le(0), // NumberOfRelocations
    ...u16le(0), // NumberOfLinenumbers
    ...u32le(0x60500020), // CNT_CODE | MEM_EXECUTE | MEM_READ | ALIGN_16BYTES
  ];

  const total = symOff + syms.length + strtabSize;
  const out = new Uint8Array(total);
  out.set(header, 0);
  out.set(textSectionHdr, headerSize);
  out.set(text, textOff);
  out.set(syms, symOff);
  out.set(u32le(strtabSize), symOff + syms.length);
  out.set(strtabPayload, symOff + syms.length + 4);
  return out;
}

function emitMachO64Object(arch: NativeArch, packed: EncodedFunction[], text: Uint8Array): Uint8Array {
  const cputype = arch === 'x86-64' ? 0x01000007 : 0x0100000c;
  const cpusubtype = arch === 'x86-64' ? 3 : 0;
  const headerSize = 32;
  const segCmdSize = 72 + 80; // segment_command_64 + 1 section_64
  const symtabCmdSize = 24;
  const sizeOfCmds = segCmdSize + symtabCmdSize;
  const textOff = alignTo(headerSize + sizeOfCmds, 16);
  const symOff = alignTo(textOff + text.length, 8);

  const strtab: number[] = [0];
  const nlist: number[] = [];
  for (const fn of packed) {
    const symName = `_${fn.name}`; // Mach-O C symbol prefix convention
    const strx = strtab.length;
    strtab.push(...cStringBytes(symName));
    // nlist_64 (16 bytes)
    nlist.push(
      ...u32le(strx), // n_strx
      0x0f, // n_type: N_SECT (0x0e) | N_EXT (0x01)
      1, // n_sect (1 = __text)
      ...u16le(0), // n_desc
      ...u64le(fn.offset) // n_value
    );
  }
  const strOff = symOff + nlist.length;

  const header: number[] = [
    ...u32le(0xfeedfacf), // MH_MAGIC_64
    ...u32le(cputype),
    ...u32le(cpusubtype),
    ...u32le(1), // MH_OBJECT
    ...u32le(2), // ncmds
    ...u32le(sizeOfCmds),
    ...u32le(0), // flags
    ...u32le(0), // reserved
  ];

  const segCmd: number[] = [
    ...u32le(0x19), // LC_SEGMENT_64
    ...u32le(segCmdSize),
    ...padFixed('', 16), // segname empty for MH_OBJECT
    ...u64le(0), // vmaddr
    ...u64le(text.length), // vmsize
    ...u64le(textOff), // fileoff
    ...u64le(text.length), // filesize
    ...u32le(7), // maxprot
    ...u32le(5), // initprot
    ...u32le(1), // nsects
    ...u32le(0), // flags
  ];

  const textSect: number[] = [
    ...padFixed('__text', 16),
    ...padFixed('__TEXT', 16),
    ...u64le(0), // addr
    ...u64le(text.length), // size
    ...u32le(textOff), // offset
    ...u32le(4), // align (2^4 = 16)
    ...u32le(0), // reloff
    ...u32le(0), // nreloc
    ...u32le(0x80000400), // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
    ...u32le(0), // reserved1
    ...u32le(0), // reserved2
    ...u32le(0), // reserved3
  ];

  const symtabCmd: number[] = [
    ...u32le(0x02), // LC_SYMTAB
    ...u32le(symtabCmdSize),
    ...u32le(symOff),
    ...u32le(packed.length),
    ...u32le(strOff),
    ...u32le(strtab.length),
  ];

  const out = new Uint8Array(strOff + strtab.length);
  out.set(header, 0);
  out.set(segCmd, headerSize);
  out.set(textSect, headerSize + 72);
  out.set(symtabCmd, headerSize + segCmdSize);
  out.set(text, textOff);
  out.set(nlist, symOff);
  out.set(strtab, strOff);
  return out;
}

/**
 * Compiles a VLIR v1.0 module into a real, structurally valid relocatable
 * native object file (ELF64, PE/COFF, or Mach-O 64) for x86-64 or ARM64.
 */
export function emitNativeObject(
  vlir: VlirModule,
  options: { arch: NativeArch; format: NativeObjectFormat }
): NativeEmitResult {
  const diagnostics: Diagnostic[] = [];
  const skippedFunctions: string[] = [...vlir.skippedDeclarations];

  if (options.format === 'elf64') {
    const encodedWithRelocs: Array<{
      name: string;
      bytes: Uint8Array;
      relocations: NativeRelocation[];
    }> = [];

    // Pre-build .rodata from vlir.strings so string lengths can be baked directly into object code
    const rodataBuf: number[] = [];
    const strInfo = new Map<string, { offset: number; length: number }>();
    if (vlir.strings && vlir.strings.length > 0) {
      for (const s of vlir.strings) {
        const enc = encodeUtf8Bytes(s.value);
        const offset = rodataBuf.length;
        rodataBuf.push(...enc, 0);
        strInfo.set(`__str:${s.id}`, { offset, length: enc.length });
      }
    }

    for (const fn of vlir.functions) {
      const res =
        options.arch === 'x86-64' ? encodeX86_64FunctionWithRelocs(fn) : encodeArm64FunctionWithRelocs(fn);
      if (!res) {
        skippedFunctions.push(fn.name);
        continue;
      }
      // Verify all string literals referenced exist and fit immediate bounds
      let stringOk = true;
      for (const r of res.relocations) {
        if (!r.symbol.startsWith('__str:')) continue;
        const info = strInfo.get(r.symbol);
        if (!info || (r.kind === 'arm64-rodata-len' && info.length > 0xffff)) {
          stringOk = false;
          break;
        }
      }
      if (!stringOk) {
        skippedFunctions.push(fn.name);
        continue;
      }
      encodedWithRelocs.push({ name: fn.name, bytes: res.bytes, relocations: res.relocations });
    }

    if (encodedWithRelocs.length === 0) {
      diagnostics.push({
        code: 'NAT-002',
        severity: 'error',
        category: 'compatibility',
        message: `No functions in "${vlir.sourceFile}" matched Valdevra's internal ${options.arch} native encoder subset.`,
        explanation: 'Internal native codegen supports i32 arithmetic, CFG control flow, stack arrays, calls, and Linux stdout I/O.',
      });
      return {
        ok: false,
        arch: options.arch,
        format: options.format,
        bytes: new Uint8Array(0),
        byteLength: 0,
        symbols: [],
        skippedFunctions,
        diagnostics,
        note: 'Native object emission failed: no encodable i32 functions.',
      };
    }

    if (skippedFunctions.length > 0) {
      diagnostics.push({
        code: 'NAT-001',
        severity: 'warning',
        category: 'compatibility',
        message: `Skipped ${skippedFunctions.length} declaration(s) outside the internal ${options.arch} encoder subset: ${skippedFunctions.join(', ')}.`,
      });
    }

    const textBuf: number[] = [];
    const packed: EncodedFunction[] = [];
    const relas: Elf64ObjectRelaDraft[] = [];
    let usesRodata = false;

    for (const fn of encodedWithRelocs) {
      while (textBuf.length % 16 !== 0) {
        if (options.arch === 'arm64') textBuf.push(...u32le(0xd503201f));
        else textBuf.push(0x90);
      }
      const fnOff = textBuf.length;
      const fnBytes = Uint8Array.from(fn.bytes);

      for (const r of fn.relocations) {
        if (r.kind === 'x86_64-rodata-len') {
          const info = strInfo.get(r.symbol)!;
          const b = u32le(info.length);
          for (let i = 0; i < 4; i++) fnBytes[r.offset + i] = b[i];
          continue;
        }
        if (r.kind === 'arm64-rodata-len') {
          const info = strInfo.get(r.symbol)!;
          const insn = (0xd2800002 | ((info.length & 0xffff) << 5)) >>> 0;
          const b = u32le(insn);
          for (let i = 0; i < 4; i++) fnBytes[r.offset + i] = b[i];
          continue;
        }
        if (r.symbol.startsWith('__str:')) {
          const info = strInfo.get(r.symbol)!;
          usesRodata = true;
          const relaType =
            r.kind === 'x86_64-pc32'
              ? R_X86_64_PC32
              : r.kind === 'arm64-adrp'
              ? R_AARCH64_ADR_PREL_PG_HI21
              : R_AARCH64_ADD_ABS_LO12_NC;
          relas.push({
            offset: fnOff + r.offset,
            symbol: '__rodata_section__',
            type: relaType,
            addend: info.offset + r.addend,
          });
          continue;
        }
        relas.push({
          offset: fnOff + r.offset,
          symbol: r.symbol,
          type: r.kind === 'x86_64-pc32' ? R_X86_64_PC32 : R_AARCH64_CALL26,
          addend: r.addend,
        });
      }

      for (let i = 0; i < fnBytes.length; i++) textBuf.push(fnBytes[i]);
      packed.push({
        name: fn.name,
        offset: fnOff,
        size: fnBytes.length,
        bytes: fnBytes,
        abi: options.arch === 'x86-64' ? 'sysv-amd64' : 'aapcs64',
      });
    }

    const rodataBytes = usesRodata ? Uint8Array.from(rodataBuf) : new Uint8Array(0);
    const { bytes, undefinedSymbols, relocationCount } = emitElf64Object(
      options.arch,
      packed,
      Uint8Array.from(textBuf),
      rodataBytes,
      relas
    );
    const check = inspectNativeObject(bytes);
    return {
      ok: check.valid,
      arch: options.arch,
      format: options.format,
      bytes,
      byteLength: bytes.byteLength,
      symbols: packed.map((p) => ({ name: p.name, offset: p.offset, size: p.size, exported: true })),
      undefinedSymbols,
      relocationCount,
      skippedFunctions,
      diagnostics,
      note: `Emitted relocatable elf64 (${options.arch}) object (${bytes.byteLength} bytes, ${packed.length} def(s), ${undefinedSymbols.length} extern(s), ${relocationCount} rela(s); validator=${check.valid}).`,
    };
  }

  // PE/COFF and Mach-O 64 object emission (pure leaf subset)
  const encoded: EncodedFunction[] = [];
  for (const fn of vlir.functions) {
    const code = options.arch === 'x86-64' ? encodeX86_64Function(fn) : encodeArm64Function(fn);
    if (!code) {
      skippedFunctions.push(fn.name);
      continue;
    }
    encoded.push({
      name: fn.name,
      offset: 0,
      size: code.length,
      bytes: code,
      abi: options.arch === 'x86-64' ? 'sysv-amd64' : 'aapcs64',
    });
  }

  if (encoded.length === 0) {
    diagnostics.push({
      code: 'NAT-002',
      severity: 'error',
      category: 'compatibility',
      message: `No functions in "${vlir.sourceFile}" matched Valdevra's internal ${options.arch} native encoder subset.`,
      explanation: 'Internal native codegen supports pure single-block i32 functions (+, -, *, /, %, &, |, ^, unary -).',
    });
    return {
      ok: false,
      arch: options.arch,
      format: options.format,
      bytes: new Uint8Array(0),
      byteLength: 0,
      symbols: [],
      skippedFunctions,
      diagnostics,
      note: 'Native object emission failed: no encodable i32 functions.',
    };
  }

  if (skippedFunctions.length > 0) {
    diagnostics.push({
      code: 'NAT-001',
      severity: 'warning',
      category: 'compatibility',
      message: `Skipped ${skippedFunctions.length} declaration(s) outside the internal ${options.arch} encoder subset: ${skippedFunctions.join(', ')}.`,
    });
  }

  const { text, packed } = packFunctions(encoded, 16);
  const bytes =
    options.format === 'pe-coff'
      ? emitPeCoffObject(options.arch, packed, text)
      : emitMachO64Object(options.arch, packed, text);

  const check = inspectNativeObject(bytes);
  return {
    ok: check.valid,
    arch: options.arch,
    format: options.format,
    bytes,
    byteLength: bytes.byteLength,
    symbols: packed.map((p) => ({ name: p.name, offset: p.offset, size: p.size, exported: true })),
    skippedFunctions,
    diagnostics,
    note: `Emitted relocatable ${options.format} (${options.arch}) object (${bytes.byteLength} bytes, ${packed.length} symbol(s); validator=${check.valid}).`,
  };
}

// =============================================================================
// 4. Independent Zero-Dependency Native Binary Validator
// =============================================================================

export function inspectNativeObject(bytes: Uint8Array): NativeObjectInspection {
  if (bytes.length < 20) {
    return {
      format: 'unknown',
      arch: 'unknown',
      byteLength: bytes.length,
      valid: false,
      sections: [],
      symbols: [],
      error: 'Buffer shorter than minimum object header (20 bytes).',
    };
  }

  // ELF64 check
  if (bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) {
    if (bytes.length < 64 || bytes[4] !== 2 || bytes[5] !== 1) {
      return {
        format: 'elf64',
        arch: 'unknown',
        byteLength: bytes.length,
        valid: false,
        sections: [],
        symbols: [],
        error: 'Unsupported or truncated ELF64 header.',
      };
    }
    const eMachine = readU16le(bytes, 18);
    const arch: NativeArch | 'unknown' = eMachine === 62 ? 'x86-64' : eMachine === 183 ? 'arm64' : 'unknown';
    const shOff = readU64le(bytes, 40);
    const shEntSize = readU16le(bytes, 58);
    const shNum = readU16le(bytes, 60);
    const shStrIdx = readU16le(bytes, 62);
    if (shOff + shEntSize * shNum > bytes.length || shStrIdx >= shNum) {
      return {
        format: 'elf64',
        arch,
        byteLength: bytes.length,
        valid: false,
        sections: [],
        symbols: [],
        error: 'ELF64 section table out of bounds.',
      };
    }
    const shStrOff = readU64le(bytes, shOff + shStrIdx * shEntSize + 24);
    const sections: Array<{ name: string; size: number; offset: number }> = [];
    const symbols: Array<{ name: string; value: number; size: number; shndx?: number; bind?: number }> = [];
    const undefinedSymbols: string[] = [];
    const relocations: Elf64RelocationInfo[] = [];
    let symHdr: { offset: number; size: number; link: number } | null = null;
    const relaHdrs: Array<{ name: string; offset: number; size: number; link: number; info: number }> = [];
    const strTabs = new Map<number, number>();
    for (let i = 0; i < shNum; i++) {
      const base = shOff + i * shEntSize;
      const nameIdx = readU32le(bytes, base);
      const type = readU32le(bytes, base + 4);
      const offset = readU64le(bytes, base + 24);
      const size = readU64le(bytes, base + 32);
      const link = readU32le(bytes, base + 40);
      const info = readU32le(bytes, base + 44);
      if (offset + size > bytes.length) {
        return {
          format: 'elf64',
          arch,
          byteLength: bytes.length,
          valid: false,
          sections,
          symbols,
          error: `ELF64 section ${i} exceeds buffer bounds.`,
        };
      }
      const name = readCString(bytes, shStrOff + nameIdx, 64);
      sections.push({ name, size, offset });
      if (type === 2) symHdr = { offset, size, link };
      if (type === 3) strTabs.set(i, offset);
      if (type === 4) relaHdrs.push({ name, offset, size, link, info });
    }
    const symNames: string[] = [''];
    if (symHdr && strTabs.has(symHdr.link)) {
      const strBase = strTabs.get(symHdr.link)!;
      const count = Math.floor(symHdr.size / 24);
      for (let i = 1; i < count; i++) {
        const sBase = symHdr.offset + i * 24;
        const stName = readU32le(bytes, sBase);
        const stInfo = bytes[sBase + 4];
        const stShndx = readU16le(bytes, sBase + 6);
        const stValue = readU64le(bytes, sBase + 8);
        const stSize = readU64le(bytes, sBase + 16);
        const bind = stInfo >>> 4;
        const symType = stInfo & 0x0f;
        const name =
          symType === 3 && stShndx < sections.length
            ? sections[stShndx].name
            : readCString(bytes, strBase + stName, 128);
        symNames.push(name);
        symbols.push({ name, value: stValue, size: stSize, shndx: stShndx, bind });
        if (stShndx === 0 && name) undefinedSymbols.push(name);
      }
    }
    for (const rh of relaHdrs) {
      const targetSec = rh.info < sections.length ? sections[rh.info].name : '';
      const count = Math.floor(rh.size / 24);
      for (let i = 0; i < count; i++) {
        const rb = rh.offset + i * 24;
        const rOff = readU64le(bytes, rb);
        const rType = readU32le(bytes, rb + 8);
        const rSym = readU32le(bytes, rb + 12);
        const rAddend = readI64le(bytes, rb + 16);
        relocations.push({
          offset: rOff,
          type: rType,
          symbol: rSym < symNames.length ? symNames[rSym] : '',
          addend: rAddend,
          section: targetSec,
        });
      }
    }
    return {
      format: 'elf64',
      arch,
      byteLength: bytes.length,
      valid: arch !== 'unknown',
      sections,
      symbols,
      relocations,
      undefinedSymbols,
    };
  }

  // Mach-O 64 check
  const magic32 = readU32le(bytes, 0);
  if (magic32 === 0xfeedfacf) {
    if (bytes.length < 32) {
      return {
        format: 'macho64',
        arch: 'unknown',
        byteLength: bytes.length,
        valid: false,
        sections: [],
        symbols: [],
        error: 'Truncated Mach-O 64 header.',
      };
    }
    const cputype = readU32le(bytes, 4);
    const arch: NativeArch | 'unknown' = cputype === 0x01000007 ? 'x86-64' : cputype === 0x0100000c ? 'arm64' : 'unknown';
    const ncmds = readU32le(bytes, 16);
    const sections: Array<{ name: string; size: number; offset: number }> = [];
    const symbols: Array<{ name: string; value: number; size: number }> = [];
    let pos = 32;
    for (let i = 0; i < ncmds && pos + 8 <= bytes.length; i++) {
      const cmd = readU32le(bytes, pos);
      const cmdsize = readU32le(bytes, pos + 4);
      if (pos + cmdsize > bytes.length || cmdsize < 8) {
        return {
          format: 'macho64',
          arch,
          byteLength: bytes.length,
          valid: false,
          sections,
          symbols,
          error: 'Mach-O 64 load command out of bounds.',
        };
      }
      if (cmd === 0x19 && cmdsize >= 72) {
        const nsects = readU32le(bytes, pos + 64);
        let sp = pos + 72;
        for (let s = 0; s < nsects && sp + 80 <= pos + cmdsize; s++) {
          const sectname = readCString(bytes, sp, 16);
          const size = readU64le(bytes, sp + 40);
          const offset = readU32le(bytes, sp + 48);
          if (offset + size > bytes.length) {
            return {
              format: 'macho64',
              arch,
              byteLength: bytes.length,
              valid: false,
              sections,
              symbols,
              error: `Mach-O section ${sectname} out of bounds.`,
            };
          }
          sections.push({ name: sectname, size, offset });
          sp += 80;
        }
      } else if (cmd === 0x02 && cmdsize >= 24) {
        const symoff = readU32le(bytes, pos + 8);
        const nsyms = readU32le(bytes, pos + 12);
        const stroff = readU32le(bytes, pos + 16);
        const strsize = readU32le(bytes, pos + 20);
        if (symoff + nsyms * 16 <= bytes.length && stroff + strsize <= bytes.length) {
          for (let k = 0; k < nsyms; k++) {
            const np = symoff + k * 16;
            const nStrx = readU32le(bytes, np);
            const nValue = readU64le(bytes, np + 8);
            symbols.push({ name: readCString(bytes, stroff + nStrx, 128), value: nValue, size: 0 });
          }
        }
      }
      pos += cmdsize;
    }
    return { format: 'macho64', arch, byteLength: bytes.length, valid: arch !== 'unknown', sections, symbols };
  }

  // PE/COFF check
  const machine = readU16le(bytes, 0);
  if (machine === 0x8664 || machine === 0xaa64) {
    const arch: NativeArch = machine === 0x8664 ? 'x86-64' : 'arm64';
    const numSections = readU16le(bytes, 2);
    const symPtr = readU32le(bytes, 8);
    const numSyms = readU32le(bytes, 12);
    const optSize = readU16le(bytes, 16);
    const secStart = 20 + optSize;
    if (secStart + numSections * 40 > bytes.length) {
      return {
        format: 'pe-coff',
        arch,
        byteLength: bytes.length,
        valid: false,
        sections: [],
        symbols: [],
        error: 'PE/COFF section header table out of bounds.',
      };
    }
    const sections: Array<{ name: string; size: number; offset: number }> = [];
    for (let i = 0; i < numSections; i++) {
      const sb = secStart + i * 40;
      const name = readCString(bytes, sb, 8);
      const size = readU32le(bytes, sb + 16);
      const offset = readU32le(bytes, sb + 20);
      if (offset + size > bytes.length) {
        return {
          format: 'pe-coff',
          arch,
          byteLength: bytes.length,
          valid: false,
          sections,
          symbols: [],
          error: `PE/COFF section ${name} exceeds buffer bounds.`,
        };
      }
      sections.push({ name, size, offset });
    }
    const symbols: Array<{ name: string; value: number; size: number }> = [];
    const strBase = symPtr + numSyms * 18;
    if (symPtr + numSyms * 18 <= bytes.length) {
      for (let i = 0; i < numSyms; i++) {
        const sp = symPtr + i * 18;
        const first4 = readU32le(bytes, sp);
        const name =
          first4 === 0 && strBase + readU32le(bytes, sp + 4) < bytes.length
            ? readCString(bytes, strBase + readU32le(bytes, sp + 4), 128)
            : readCString(bytes, sp, 8);
        const value = readU32le(bytes, sp + 8);
        symbols.push({ name, value, size: 0 });
      }
    }
    return { format: 'pe-coff', arch, byteLength: bytes.length, valid: true, sections, symbols };
  }

  return {
    format: 'unknown',
    arch: 'unknown',
    byteLength: bytes.length,
    valid: false,
    sections: [],
    symbols: [],
    error: 'Unrecognized object format (expected ELF64, PE/COFF, or Mach-O 64).',
  };
}
