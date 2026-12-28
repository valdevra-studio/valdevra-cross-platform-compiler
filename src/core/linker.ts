/**
 * Valdevra Internal Static Linker Engine (ELF64 x86-64 ET_EXEC).
 * 100% Valdevra-owned, zero-dependency, browser-safe static linker.
 *
 * Links Valdevra-encoded x86-64 machine-code functions into a standalone,
 * zero-libc, directly executable Linux x86-64 ELF64 binary using a genuine
 * `_start` trampoline invoking SYS_exit (syscall 60) with the entry function's
 * 32-bit return value.
 *
 * Security & Honesty Rules:
 * - Zero external linker (`ld`/`lld`/`gcc`/`clang`) delegation.
 * - Produces genuine `ET_EXEC` binaries with `PT_LOAD` (`PF_R | PF_X`) only
 *   (no writable+executable pages, non-executable stack by default).
 * - Full dynamic linking, relocation tables across arbitrary external libs,
 *   and PE32+/Mach-O executable linking remain explicitly planned.
 */

import type { Diagnostic } from './types';
import { encodeArm64Function, encodeX86_64Function, type NativeArch } from './native';
import type { VlirModule } from './vlir';

export interface Elf64LinkResult {
  ok: boolean;
  arch: NativeArch;
  bytes: Uint8Array;
  byteLength: number;
  entryPoint: number;
  entrySymbol: string;
  linkedSymbols: Array<{ name: string; vaddr: number; size: number }>;
  skippedFunctions: string[];
  diagnostics: Diagnostic[];
  note: string;
}

export interface Elf64ExecutableInspection {
  valid: boolean;
  format: 'elf64-exec' | 'unknown';
  arch: NativeArch | 'unknown';
  entryPoint: number;
  programHeaders: Array<{ type: number; flags: number; offset: number; vaddr: number; filesz: number; memsz: number }>;
  byteLength: number;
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

function readU16le(bytes: Uint8Array, off: number): number {
  return bytes[off] | (bytes[off + 1] << 8);
}

function readU32le(bytes: Uint8Array, off: number): number {
  return (bytes[off] | (bytes[off + 1] << 8) | (bytes[off + 2] << 16) | (bytes[off + 3] << 24)) >>> 0;
}

function readU64le(bytes: Uint8Array, off: number): number {
  return readU32le(bytes, off) + readU32le(bytes, off + 4) * 0x100000000;
}

function alignTo(n: number, a: number): number {
  const rem = n % a;
  return rem === 0 ? n : n + (a - rem);
}

const BASE_VADDR = 0x400000;
const CODE_FILE_OFF = 0x1000;
const CODE_VADDR = BASE_VADDR + CODE_FILE_OFF;
const EM_X86_64 = 62;
const EM_AARCH64 = 183;

/**
 * Statically links a VLIR v1.0 module into a standalone Linux ELF64
 * executable (`ET_EXEC`) for `x86-64` or `arm64`. The specified entry function
 * (default `main`) must take zero parameters and return an `i32` exit code.
 */
export function linkElf64Executable(
  vlir: VlirModule,
  options?: { entryName?: string; arch?: NativeArch }
): Elf64LinkResult {
  const arch: NativeArch = options?.arch ?? 'x86-64';
  const diagnostics: Diagnostic[] = [];
  const requestedEntry = options?.entryName ?? 'main';
  const encodedList: Array<{ name: string; bytes: Uint8Array; paramCount: number }> = [];
  const skippedFunctions: string[] = [...vlir.skippedDeclarations];

  for (const fn of vlir.functions) {
    const code = arch === 'arm64' ? encodeArm64Function(fn) : encodeX86_64Function(fn);
    if (!code) {
      skippedFunctions.push(fn.name);
      continue;
    }
    encodedList.push({ name: fn.name, bytes: code, paramCount: fn.params.length });
  }

  const entryFn = encodedList.find((f) => f.name === requestedEntry);
  if (!entryFn) {
    diagnostics.push({
      code: 'LNK-001',
      severity: 'error',
      category: 'compatibility',
      message: `Entry symbol "${requestedEntry}" not found in encodable ${arch} functions.`,
      explanation: `Available symbols: ${encodedList.map((f) => f.name).join(', ') || 'none'}.`,
    });
    return {
      ok: false,
      arch,
      bytes: new Uint8Array(0),
      byteLength: 0,
      entryPoint: 0,
      entrySymbol: requestedEntry,
      linkedSymbols: [],
      skippedFunctions,
      diagnostics,
      note: `ELF64 (${arch}) static link failed: missing entry symbol "${requestedEntry}".`,
    };
  }

  if (entryFn.paramCount !== 0) {
    diagnostics.push({
      code: 'LNK-002',
      severity: 'error',
      category: 'compatibility',
      message: `Entry symbol "${requestedEntry}" must take 0 parameters for zero-libc _start trampoline (found ${entryFn.paramCount}).`,
    });
    return {
      ok: false,
      arch,
      bytes: new Uint8Array(0),
      byteLength: 0,
      entryPoint: 0,
      entrySymbol: requestedEntry,
      linkedSymbols: [],
      skippedFunctions,
      diagnostics,
      note: `ELF64 (${arch}) static link failed: entry "${requestedEntry}" requires 0 parameters.`,
    };
  }

  const trampolineSize = 16;
  const padByte = arch === 'arm64' ? 0x00 : 0x90;
  const codeBytes: number[] = new Array<number>(trampolineSize).fill(padByte);
  const linkedSymbols: Array<{ name: string; vaddr: number; size: number }> = [
    { name: '_start', vaddr: CODE_VADDR, size: trampolineSize },
  ];

  let entryOffset = trampolineSize;
  for (const fn of encodedList) {
    const paddedOff = alignTo(codeBytes.length, 16);
    while (codeBytes.length < paddedOff) {
      if (arch === 'arm64') {
        codeBytes.push(...u32le(0xd503201f)); // AArch64 nop
      } else {
        codeBytes.push(0x90); // x86-64 nop
      }
    }
    if (fn.name === requestedEntry) entryOffset = paddedOff;
    for (let i = 0; i < fn.bytes.length; i++) codeBytes.push(fn.bytes[i]);
    linkedSymbols.push({
      name: fn.name,
      vaddr: CODE_VADDR + paddedOff,
      size: fn.bytes.length,
    });
  }

  let trampoline: number[];
  if (arch === 'arm64') {
    // AArch64 _start trampoline (16 bytes):
    //   bl <entryOffset>     (0x94000000 | ((entryOffset >> 2) & 0x03ffffff))
    //   mov x8, #93          (0xd2800ba8 — Linux AArch64 SYS_exit; w0 holds return value)
    //   svc #0               (0xd4000001)
    //   nop                  (0xd503201f)
    const imm26 = (entryOffset >>> 2) & 0x03ffffff;
    trampoline = [
      ...u32le((0x94000000 | imm26) >>> 0),
      ...u32le(0xd2800ba8),
      ...u32le(0xd4000001),
      ...u32le(0xd503201f),
    ];
  } else {
    // x86-64 _start trampoline (16 bytes):
    //   e8 xx xx xx xx   call rel32 <entry>
    //   89 c7            mov edi, eax       (exit code)
    //   b8 3c 00 00 00   mov eax, 60        (SYS_exit)
    //   0f 05            syscall
    //   90 90            nop padding to 16 bytes
    const rel32 = (entryOffset - 5) | 0;
    trampoline = [
      0xe8, ...u32le(rel32),
      0x89, 0xc7,
      0xb8, 0x3c, 0x00, 0x00, 0x00,
      0x0f, 0x05,
      0x90, 0x90,
    ];
  }
  for (let i = 0; i < trampoline.length; i++) codeBytes[i] = trampoline[i];

  const eMachine = arch === 'arm64' ? EM_AARCH64 : EM_X86_64;
  const elfHeader: number[] = [
    0x7f, 0x45, 0x4c, 0x46, // magic
    2, // ELFCLASS64
    1, // ELFDATA2LSB
    1, // EV_CURRENT
    0, // ELFOSABI_NONE
    0, 0, 0, 0, 0, 0, 0, 0,
    ...u16le(2), // e_type: ET_EXEC
    ...u16le(eMachine), // e_machine
    ...u32le(1), // e_version
    ...u64le(CODE_VADDR), // e_entry
    ...u64le(64), // e_phoff
    ...u64le(0), // e_shoff (no section table required for execution)
    ...u32le(0), // e_flags
    ...u16le(64), // e_ehsize
    ...u16le(56), // e_phentsize
    ...u16le(1), // e_phnum
    ...u16le(0), // e_shentsize
    ...u16le(0), // e_shnum
    ...u16le(0), // e_shstrndx
  ];

  // Single PT_LOAD segment mapping code page as R+X (no W+X!)
  const pFlags = 5; // PF_R (4) | PF_X (1)
  const progHeader: number[] = [
    ...u32le(1), // p_type: PT_LOAD
    ...u32le(pFlags), // p_flags: R | X
    ...u64le(CODE_FILE_OFF), // p_offset
    ...u64le(CODE_VADDR), // p_vaddr
    ...u64le(CODE_VADDR), // p_paddr
    ...u64le(codeBytes.length), // p_filesz
    ...u64le(codeBytes.length), // p_memsz
    ...u64le(0x1000), // p_align
  ];

  const totalSize = CODE_FILE_OFF + codeBytes.length;
  const out = new Uint8Array(totalSize);
  out.set(elfHeader, 0);
  out.set(progHeader, 64);
  out.set(codeBytes, CODE_FILE_OFF);

  const check = inspectElf64Executable(out);
  return {
    ok: check.valid,
    arch,
    bytes: out,
    byteLength: out.byteLength,
    entryPoint: CODE_VADDR,
    entrySymbol: requestedEntry,
    linkedSymbols,
    skippedFunctions,
    diagnostics,
    note: `Linked standalone Linux ${arch} ELF64 executable (${out.byteLength} bytes, entry=_start -> ${requestedEntry} @ 0x${CODE_VADDR.toString(16)}, R+X only, zero libc).`,
  };
}

/**
 * Independent zero-dependency ELF64 executable validator (x86-64 & ARM64).
 */
export function inspectElf64Executable(bytes: Uint8Array): Elf64ExecutableInspection {
  if (bytes.length < 64) {
    return { valid: false, format: 'unknown', arch: 'unknown', entryPoint: 0, programHeaders: [], byteLength: bytes.length, error: 'Buffer shorter than 64-byte ELF64 header.' };
  }
  if (bytes[0] !== 0x7f || bytes[1] !== 0x45 || bytes[2] !== 0x4c || bytes[3] !== 0x46) {
    return { valid: false, format: 'unknown', arch: 'unknown', entryPoint: 0, programHeaders: [], byteLength: bytes.length, error: 'Invalid ELF magic bytes.' };
  }
  const eType = readU16le(bytes, 16);
  const eMachine = readU16le(bytes, 18);
  const arch: NativeArch | 'unknown' = eMachine === EM_X86_64 ? 'x86-64' : eMachine === EM_AARCH64 ? 'arm64' : 'unknown';
  const entryPoint = readU64le(bytes, 24);
  const phOff = readU64le(bytes, 32);
  const phEntSize = readU16le(bytes, 54);
  const phNum = readU16le(bytes, 56);
  if (eType !== 2) {
    return { valid: false, format: 'unknown', arch, entryPoint, programHeaders: [], byteLength: bytes.length, error: `Expected ET_EXEC (2), found e_type=${eType}.` };
  }
  if (phOff + phEntSize * phNum > bytes.length) {
    return { valid: false, format: 'elf64-exec', arch, entryPoint, programHeaders: [], byteLength: bytes.length, error: 'Program header table out of bounds.' };
  }
  const programHeaders: Elf64ExecutableInspection['programHeaders'] = [];
  for (let i = 0; i < phNum; i++) {
    const b = phOff + i * phEntSize;
    const type = readU32le(bytes, b);
    const flags = readU32le(bytes, b + 4);
    const offset = readU64le(bytes, b + 8);
    const vaddr = readU64le(bytes, b + 16);
    const filesz = readU64le(bytes, b + 32);
    const memsz = readU64le(bytes, b + 40);
    if (offset + filesz > bytes.length) {
      return { valid: false, format: 'elf64-exec', arch, entryPoint, programHeaders, byteLength: bytes.length, error: `PT_LOAD segment ${i} exceeds file bounds.` };
    }
    programHeaders.push({ type, flags, offset, vaddr, filesz, memsz });
  }
  return {
    valid: arch !== 'unknown' && programHeaders.length >= 1,
    format: 'elf64-exec',
    arch,
    entryPoint,
    programHeaders,
    byteLength: bytes.length,
  };
}
