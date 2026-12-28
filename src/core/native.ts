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

export interface EncodedFunction {
  name: string;
  offset: number;
  size: number;
  bytes: Uint8Array;
  abi: 'sysv-amd64' | 'aapcs64';
}

export interface NativeEmitResult {
  ok: boolean;
  arch: NativeArch;
  format: NativeObjectFormat;
  bytes: Uint8Array;
  byteLength: number;
  symbols: Array<{ name: string; offset: number; size: number; exported: boolean }>;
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
  symbols: Array<{ name: string; value: number; size: number }>;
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

function readU16le(bytes: Uint8Array, offset: number): number {
  return bytes[offset] | (bytes[offset + 1] << 8);
}

function readU32le(bytes: Uint8Array, offset: number): number {
  return (bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24)) >>> 0;
}

function readU64le(bytes: Uint8Array, offset: number): number {
  return readU32le(bytes, offset) + readU32le(bytes, offset + 4) * 0x100000000;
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
 * Encodes a pure single-block i32 VLIR function into genuine x86-64 SysV ABI
 * machine code using a clean stack-machine lowering over eax/ecx/push/pop.
 *
 * Args: arg0=edi, arg1=esi, arg2=edx, arg3=ecx, arg4=r8d, arg5=r9d.
 * Return: eax.
 */
export function encodeX86_64Function(fn: VlirFunction): Uint8Array | null {
  if (fn.blocks.length !== 1) return null;
  if (fn.params.length > 6) return null;
  const insts = fn.blocks[0].instructions;
  const code: number[] = [];

  // Save callee-free? No, edi/esi/edx/ecx/r8d/r9d are all caller-saved.
  // Keep original param regs safe by stashing onto a local map when evaluating.
  const emitPushReg64 = (idx: number) => {
    // 0:rax 1:rcx 2:rdx 6:rsi 7:rdi 8:r8 9:r9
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

  // Preserve params in stack slots relative to rbp if >0 params so ecx/edx clobber during idiv is safe
  const hasParams = fn.params.length > 0;
  const frameSize = hasParams ? alignTo(fn.params.length * 4, 16) : 0;
  if (hasParams) {
    code.push(0x55); // push rbp
    code.push(0x48, 0x89, 0xe5); // mov rbp, rsp
    code.push(0x48, 0x83, 0xec, frameSize); // sub rsp, frameSize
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

  // Evaluate VLIR DAG/expression by recursively emitting stack-based code.
  const defMap = new Map<string, VlirInstruction>();
  let retValue: string | undefined;
  for (const ins of insts) {
    if (ins.op === 'param' || ins.op === 'const' || ins.op === 'neg' || ins.op === 'bin') {
      defMap.set(ins.dest, ins);
    } else if (ins.op === 'ret') {
      retValue = ins.value;
    } else {
      return null;
    }
  }
  if (!retValue) return null;

  // Fast path: direct parameter return or constant return with no frame overhead
  const retDef = defMap.get(retValue);
  if (retDef?.op === 'const' && !hasParams) {
    const v = retDef.value | 0;
    if (v === 0) return Uint8Array.from([0x31, 0xc0, 0xc3]); // xor eax, eax; ret
    return Uint8Array.from([0xb8, ...u32le(v), 0xc3]); // mov eax, imm32; ret
  }
  if (retDef?.op === 'param' && !hasParams) {
    emitMovEaxParam(retDef.index);
    return Uint8Array.from([...code, 0xc3]);
  }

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
    if (def.op === 'bin') {
      if (!emitExpr(def.lhs)) return false;
      emitPushReg64(0); // push rax (lhs)
      if (!emitExpr(def.rhs)) return false;
      code.push(0x89, 0xc1); // mov ecx, eax (rhs)
      emitPopReg64(0); // pop rax (lhs)
      switch (def.kind) {
        case 'add':
          code.push(0x01, 0xc8); // add eax, ecx
          return true;
        case 'sub':
          code.push(0x29, 0xc8); // sub eax, ecx
          return true;
        case 'mul':
          code.push(0x0f, 0xaf, 0xc1); // imul eax, ecx
          return true;
        case 'div_s':
          code.push(0x99, 0xf7, 0xf9); // cdq; idiv ecx
          return true;
        case 'rem_s':
          code.push(0x99, 0xf7, 0xf9, 0x89, 0xd0); // cdq; idiv ecx; mov eax, edx
          return true;
        case 'and':
          code.push(0x21, 0xc8); // and eax, ecx
          return true;
        case 'or':
          code.push(0x09, 0xc8); // or eax, ecx
          return true;
        case 'xor':
          code.push(0x31, 0xc8); // xor eax, ecx
          return true;
        default:
          return false;
      }
    }
    return false;
  };

  if (!emitExpr(retValue)) return null;

  if (hasParams) {
    code.push(0x48, 0x89, 0xec); // mov rsp, rbp
    code.push(0x5d); // pop rbp
  }
  code.push(0xc3); // ret
  return Uint8Array.from(code);
}

// =============================================================================
// 2. ARM64 (AArch64 / AAPCS64) Genuine 32-bit Instruction Encoder
// =============================================================================

/**
 * Encodes a pure single-block i32 VLIR function into genuine AArch64 32-bit
 * fixed-width little-endian instructions.
 *
 * Args: w0..w7. Return: w0.
 */
export function encodeArm64Function(fn: VlirFunction): Uint8Array | null {
  if (fn.blocks.length !== 1) return null;
  if (fn.params.length > 8) return null;
  const insts = fn.blocks[0].instructions;
  const words: number[] = [];

  const emitMovImm32 = (rd: number, imm: number) => {
    const u = imm >>> 0;
    const lo = u & 0xffff;
    const hi = (u >>> 16) & 0xffff;
    // movz w<rd>, #lo, lsl #0
    words.push((0x52800000 | (lo << 5) | (rd & 31)) >>> 0);
    if (hi !== 0) {
      // movk w<rd>, #hi, lsl #16
      words.push((0x72a00000 | (hi << 5) | (rd & 31)) >>> 0);
    }
  };
  const emitMovReg = (rd: number, rm: number) => {
    if (rd === rm) return;
    // orr w<rd>, wzr, w<rm>
    words.push((0x2a0003e0 | ((rm & 31) << 16) | (rd & 31)) >>> 0);
  };
  const emitAdd = (rd: number, rn: number, rm: number) => {
    words.push((0x0b000000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
  };
  const emitSub = (rd: number, rn: number, rm: number) => {
    words.push((0x4b000000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
  };
  const emitMul = (rd: number, rn: number, rm: number) => {
    words.push((0x1b007c00 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
  };
  const emitSdiv = (rd: number, rn: number, rm: number) => {
    words.push((0x1ac00c00 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
  };
  const emitAnd = (rd: number, rn: number, rm: number) => {
    words.push((0x0a000000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
  };
  const emitOrr = (rd: number, rn: number, rm: number) => {
    words.push((0x2a000000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
  };
  const emitEor = (rd: number, rn: number, rm: number) => {
    words.push((0x4a000000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
  };
  const emitMsub = (rd: number, rn: number, rm: number, ra: number) => {
    words.push((0x1b008000 | ((rm & 31) << 16) | ((ra & 31) << 10) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
  };

  // Allocate temp regs w9..w15 (caller-saved) without touching param regs w0..w7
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
      emitSub(dst, 31, src); // sub w<dst>, wzr, w<src>
    } else if (ins.op === 'bin') {
      const dst = allocTemp(ins.dest);
      const l = regMap.get(ins.lhs);
      const r = regMap.get(ins.rhs);
      if (dst === null || l === undefined || r === undefined) return null;
      switch (ins.kind) {
        case 'add': emitAdd(dst, l, r); break;
        case 'sub': emitSub(dst, l, r); break;
        case 'mul': emitMul(dst, l, r); break;
        case 'div_s': emitSdiv(dst, l, r); break;
        case 'rem_s':
          // q = l / r (w8), dst = l - q * r
          emitSdiv(8, l, r);
          emitMsub(dst, 8, r, l);
          break;
        case 'and': emitAnd(dst, l, r); break;
        case 'or': emitOrr(dst, l, r); break;
        case 'xor': emitEor(dst, l, r); break;
        default: return null;
      }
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
  return Uint8Array.from(out);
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

function emitElf64Object(arch: NativeArch, packed: EncodedFunction[], text: Uint8Array): Uint8Array {
  // Sections: 0=NULL, 1=.text, 2=.symtab, 3=.strtab, 4=.shstrtab, 5=.note.GNU-stack
  const shstrtab: number[] = [0];
  const addShStr = (s: string) => {
    const off = shstrtab.length;
    shstrtab.push(...cStringBytes(s));
    return off;
  };
  const shNameText = addShStr('.text');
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

  // Elf64_Sym entries (24 bytes each): 0=null, 1..N=global functions
  const symEntries: number[] = [];
  symEntries.push(...new Array<number>(24).fill(0));
  for (const fn of packed) {
    const nameOff = addStr(fn.name);
    symEntries.push(
      ...u32le(nameOff), // st_name
      (1 << 4) | 2, // st_info: STB_GLOBAL (1) | STT_FUNC (2)
      0, // st_other
      ...u16le(1), // st_shndx: .text (section 1)
      ...u64le(fn.offset), // st_value
      ...u64le(fn.size) // st_size
    );
  }

  const headerSize = 64;
  const textOff = headerSize;
  const symOff = alignTo(textOff + text.length, 8);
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
    ...u16le(6), // e_shnum
    ...u16le(4), // e_shstrndx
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

  const shdrs = [
    ...makeShdr(0, 0, 0, 0, 0), // SHT_NULL
    ...makeShdr(shNameText, 1, 6, textOff, text.length, 0, 0, 16, 0), // SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR
    ...makeShdr(shNameSymtab, 2, 0, symOff, symEntries.length, 3, 1, 8, 24), // SHT_SYMTAB, link=.strtab, info=first global (1)
    ...makeShdr(shNameStrtab, 3, 0, strOff, strtab.length, 0, 0, 1, 0), // SHT_STRTAB
    ...makeShdr(shNameShstrtab, 3, 0, shstrOff, shstrtab.length, 0, 0, 1, 0), // SHT_STRTAB
    ...makeShdr(shNameGnuStack, 1, 0, shstrOff + shstrtab.length, 0, 0, 0, 1, 0), // Non-executable stack note
  ];

  const totalSize = shTableOff + shdrs.length;
  const out = new Uint8Array(totalSize);
  out.set(elfHeader, 0);
  out.set(text, textOff);
  out.set(symEntries, symOff);
  out.set(strtab, strOff);
  out.set(shstrtab, shstrOff);
  out.set(shdrs, shTableOff);
  return out;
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
  const encoded: EncodedFunction[] = [];
  const skippedFunctions: string[] = [...vlir.skippedDeclarations];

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
    options.format === 'elf64'
      ? emitElf64Object(options.arch, packed, text)
      : options.format === 'pe-coff'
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
    const symbols: Array<{ name: string; value: number; size: number }> = [];
    let symHdr: { offset: number; size: number; link: number } | null = null;
    const strTabs = new Map<number, number>();
    for (let i = 0; i < shNum; i++) {
      const base = shOff + i * shEntSize;
      const nameIdx = readU32le(bytes, base);
      const type = readU32le(bytes, base + 4);
      const offset = readU64le(bytes, base + 24);
      const size = readU64le(bytes, base + 32);
      const link = readU32le(bytes, base + 40);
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
    }
    if (symHdr && strTabs.has(symHdr.link)) {
      const strBase = strTabs.get(symHdr.link)!;
      const count = Math.floor(symHdr.size / 24);
      for (let i = 1; i < count; i++) {
        const sBase = symHdr.offset + i * 24;
        const stName = readU32le(bytes, sBase);
        const stValue = readU64le(bytes, sBase + 8);
        const stSize = readU64le(bytes, sBase + 16);
        symbols.push({ name: readCString(bytes, strBase + stName, 128), value: stValue, size: stSize });
      }
    }
    return { format: 'elf64', arch, byteLength: bytes.length, valid: arch !== 'unknown', sections, symbols };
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
