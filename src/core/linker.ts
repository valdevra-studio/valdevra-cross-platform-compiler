/**
 * Valdevra Internal Static Linker Engine (ELF64, PE32+, Mach-O 64).
 * 100% Valdevra-owned, zero-dependency, browser-safe static linker.
 *
 * Links Valdevra-encoded x86-64 / ARM64 machine-code functions into standalone
 * executable images with strict R+X (non-W+X) code segments:
 * - Linux ELF64 `ET_EXEC` (`_start` -> SYS_exit)
 * - Windows PE32+ `.exe` (strict NX_COMPAT / DYNAMIC_BASE / HIGH_ENTROPY_VA)
 * - macOS Mach-O 64 `MH_EXECUTE` (`__PAGEZERO`, `__TEXT`, `LC_MAIN`, `LC_SYMTAB`)
 *
 * Security & Honesty Rules:
 * - Zero external linker (`ld`/`lld`/`link.exe`/`gcc`/`clang`) delegation.
 * - Strict W^X enforcement: code sections/segments are always R+X, never W+X.
 * - Full dynamic linking, Win32 IAT/kernel32 thunks, Apple codesign signing,
 *   and multi-object relocation linking remain explicitly planned.
 */

import type { Diagnostic } from './types';
import {
  encodeArm64FunctionWithRelocs,
  encodeX86_64FunctionWithRelocs,
  type NativeArch,
  type NativeRelocation,
} from './native';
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

function readI64le(bytes: Uint8Array, off: number): number {
  const lo = readU32le(bytes, off);
  const hi = readU32le(bytes, off + 4) | 0;
  return hi * 0x100000000 + lo;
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

function buildElf64ExecBytes(
  arch: NativeArch,
  codeBytes: number[],
  rodataBytes: number[],
  rodataFileOff: number,
  entryOffset: number
): Uint8Array {
  let trampoline: number[];
  if (arch === 'arm64') {
    const imm26 = (entryOffset >>> 2) & 0x03ffffff;
    trampoline = [
      ...u32le((0x94000000 | imm26) >>> 0),
      ...u32le(0xd2800ba8), // mov x8, #93 (SYS_exit)
      ...u32le(0xd4000001), // svc #0
      ...u32le(0xd503201f), // nop
    ];
  } else {
    const rel32 = (entryOffset - 5) | 0;
    trampoline = [
      0xe8, ...u32le(rel32), // call rel32 <entry>
      0x89, 0xc7,            // mov edi, eax
      0xb8, 0x3c, 0x00, 0x00, 0x00, // mov eax, 60 (SYS_exit)
      0x0f, 0x05,            // syscall
      0x90, 0x90,            // nop padding
    ];
  }
  for (let i = 0; i < trampoline.length; i++) codeBytes[i] = trampoline[i];

  const hasRodata = rodataBytes.length > 0;
  const phNum = hasRodata ? 2 : 1;
  const eMachine = arch === 'arm64' ? EM_AARCH64 : EM_X86_64;
  const elfHeader: number[] = [
    0x7f, 0x45, 0x4c, 0x46,
    2, 1, 1, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    ...u16le(2), // ET_EXEC
    ...u16le(eMachine),
    ...u32le(1),
    ...u64le(CODE_VADDR),
    ...u64le(64),
    ...u64le(0),
    ...u32le(0),
    ...u16le(64),
    ...u16le(56),
    ...u16le(phNum),
    ...u16le(0),
    ...u16le(0),
    ...u16le(0),
  ];

  // Segment 0: PT_LOAD .text (PF_R | PF_X = 5)
  const progHeaderText: number[] = [
    ...u32le(1),
    ...u32le(5),
    ...u64le(CODE_FILE_OFF),
    ...u64le(CODE_VADDR),
    ...u64le(CODE_VADDR),
    ...u64le(codeBytes.length),
    ...u64le(codeBytes.length),
    ...u64le(0x1000),
  ];

  // Segment 1 (when .rodata exists): PT_LOAD .rodata (PF_R = 4)
  const rodataVaddr = BASE_VADDR + rodataFileOff;
  const progHeaderRodata: number[] = hasRodata
    ? [
        ...u32le(1),
        ...u32le(4),
        ...u64le(rodataFileOff),
        ...u64le(rodataVaddr),
        ...u64le(rodataVaddr),
        ...u64le(rodataBytes.length),
        ...u64le(rodataBytes.length),
        ...u64le(0x1000),
      ]
    : [];

  const totalSize = hasRodata ? rodataFileOff + rodataBytes.length : CODE_FILE_OFF + codeBytes.length;
  const out = new Uint8Array(totalSize);
  out.set(elfHeader, 0);
  out.set(progHeaderText, 64);
  if (hasRodata) out.set(progHeaderRodata, 64 + 56);
  out.set(codeBytes, CODE_FILE_OFF);
  if (hasRodata) out.set(rodataBytes, rodataFileOff);
  return out;
}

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
  const requestedEntry = options?.entryName ?? 'main';
  const prepared = prepareEncodedSection(vlir, requestedEntry, arch, CODE_VADDR, 'elf64-linux');
  if (!prepared.ok) {
    return {
      ok: false,
      arch,
      bytes: new Uint8Array(0),
      byteLength: 0,
      entryPoint: 0,
      entrySymbol: requestedEntry,
      linkedSymbols: [],
      skippedFunctions: prepared.skippedFunctions,
      diagnostics: prepared.diagnostics,
      note: `ELF64 (${arch}) static link failed for entry "${requestedEntry}".`,
    };
  }

  const { codeBytes, rodataBytes, rodataFileOff, entryOffset, linkedSymbols, skippedFunctions } = prepared;
  const diagnostics: Diagnostic[] = [];
  const hasRodata = rodataBytes.length > 0;
  const out = buildElf64ExecBytes(arch, codeBytes, rodataBytes, rodataFileOff, entryOffset);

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
    note: `Linked standalone Linux ${arch} ELF64 executable (${out.byteLength} bytes, entry=_start -> ${requestedEntry} @ 0x${CODE_VADDR.toString(16)}, R+X${hasRodata ? ' + R(.rodata)' : ' only'}, zero libc).`,
  };
}

interface ParsedElf64Object {
  arch: NativeArch;
  textBytes: Uint8Array;
  rodataBytes: Uint8Array;
  textSecIdx: number;
  rodataSecIdx: number;
  symbols: Array<{ name: string; bind: number; type: number; shndx: number; value: number; size: number }>;
  relas: Array<{ offset: number; type: number; symIdx: number; addend: number }>;
}

const R_X86_64_PC32 = 2;
const R_X86_64_PLT32 = 4;
const R_AARCH64_ADR_PREL_PG_HI21 = 275;
const R_AARCH64_ADD_ABS_LO12_NC = 277;
const R_AARCH64_CALL26 = 283;

function parseElf64RelObject(bytes: Uint8Array, objIndex: number): { ok: true; obj: ParsedElf64Object } | { ok: false; error: string } {
  if (bytes.length < 64) return { ok: false, error: `Object #${objIndex} is shorter than 64-byte ELF64 header.` };
  if (bytes[0] !== 0x7f || bytes[1] !== 0x45 || bytes[2] !== 0x4c || bytes[3] !== 0x46) {
    return { ok: false, error: `Object #${objIndex} has invalid ELF magic bytes.` };
  }
  if (bytes[4] !== 2 || bytes[5] !== 1) {
    return { ok: false, error: `Object #${objIndex} must be ELFCLASS64 little-endian.` };
  }
  const eType = readU16le(bytes, 16);
  if (eType !== 1) {
    return { ok: false, error: `Object #${objIndex} must be ET_REL (1), found e_type=${eType}.` };
  }
  const eMachine = readU16le(bytes, 18);
  const arch: NativeArch | 'unknown' = eMachine === EM_X86_64 ? 'x86-64' : eMachine === EM_AARCH64 ? 'arm64' : 'unknown';
  if (arch === 'unknown') {
    return { ok: false, error: `Object #${objIndex} has unsupported e_machine=${eMachine}.` };
  }
  const shOff = readU64le(bytes, 40);
  const shEntSize = readU16le(bytes, 58);
  const shNum = readU16le(bytes, 60);
  const shStrIdx = readU16le(bytes, 62);
  if (shEntSize < 64 || shOff + shEntSize * shNum > bytes.length || shStrIdx >= shNum) {
    return { ok: false, error: `Object #${objIndex} has invalid section header table.` };
  }
  const shStrBase = readU64le(bytes, shOff + shStrIdx * shEntSize + 24);
  const shStrSize = readU64le(bytes, shOff + shStrIdx * shEntSize + 32);
  if (shStrBase + shStrSize > bytes.length) {
    return { ok: false, error: `Object #${objIndex} .shstrtab exceeds bounds.` };
  }

  const readName = (base: number, off: number): string => {
    let out = '';
    for (let i = base + off; i < bytes.length; i++) {
      if (bytes[i] === 0) break;
      out += String.fromCharCode(bytes[i]);
    }
    return out;
  };

  interface SecHdr { name: string; type: number; offset: number; size: number; link: number; info: number }
  const secs: SecHdr[] = [];
  let textSecIdx = -1;
  let rodataSecIdx = -1;
  let symSec: SecHdr | null = null;
  let relaTextSec: SecHdr | null = null;

  for (let i = 0; i < shNum; i++) {
    const sb = shOff + i * shEntSize;
    const nameOff = readU32le(bytes, sb);
    const type = readU32le(bytes, sb + 4);
    const offset = readU64le(bytes, sb + 24);
    const size = readU64le(bytes, sb + 32);
    const link = readU32le(bytes, sb + 40);
    const info = readU32le(bytes, sb + 44);
    if (type !== 8 && offset + size > bytes.length) {
      return { ok: false, error: `Object #${objIndex} section ${i} exceeds buffer bounds.` };
    }
    const name = readName(shStrBase, nameOff);
    const hdr: SecHdr = { name, type, offset, size, link, info };
    secs.push(hdr);
    if (name === '.text') textSecIdx = i;
    else if (name === '.rodata') rodataSecIdx = i;
    else if (type === 2) symSec = hdr;
    else if (type === 4 && name === '.rela.text') relaTextSec = hdr;
  }

  if (textSecIdx === -1) {
    return { ok: false, error: `Object #${objIndex} is missing a .text section.` };
  }
  const textHdr = secs[textSecIdx];
  const textBytes = bytes.slice(textHdr.offset, textHdr.offset + textHdr.size);
  const rodataBytes =
    rodataSecIdx !== -1
      ? bytes.slice(secs[rodataSecIdx].offset, secs[rodataSecIdx].offset + secs[rodataSecIdx].size)
      : new Uint8Array(0);

  const symbols: ParsedElf64Object['symbols'] = [];
  if (symSec) {
    if (symSec.link >= secs.length || symSec.size % 24 !== 0) {
      return { ok: false, error: `Object #${objIndex} has malformed .symtab.` };
    }
    const strBase = secs[symSec.link].offset;
    const count = symSec.size / 24;
    for (let i = 0; i < count; i++) {
      const b = symSec.offset + i * 24;
      const stName = readU32le(bytes, b);
      const stInfo = bytes[b + 4];
      const stShndx = readU16le(bytes, b + 6);
      const stValue = readU64le(bytes, b + 8);
      const stSize = readU64le(bytes, b + 16);
      symbols.push({
        name: stName > 0 ? readName(strBase, stName) : '',
        bind: stInfo >>> 4,
        type: stInfo & 0x0f,
        shndx: stShndx,
        value: stValue,
        size: stSize,
      });
    }
  }

  const relas: ParsedElf64Object['relas'] = [];
  if (relaTextSec) {
    if (relaTextSec.info !== textSecIdx || relaTextSec.size % 24 !== 0) {
      return { ok: false, error: `Object #${objIndex} has malformed .rela.text.` };
    }
    const count = relaTextSec.size / 24;
    for (let i = 0; i < count; i++) {
      const b = relaTextSec.offset + i * 24;
      const offset = readU64le(bytes, b);
      const type = readU32le(bytes, b + 8);
      const symIdx = readU32le(bytes, b + 12);
      const addend = readI64le(bytes, b + 16);
      if (offset + 4 > textBytes.length || symIdx >= symbols.length) {
        return { ok: false, error: `Object #${objIndex} relocation ${i} out of bounds.` };
      }
      relas.push({ offset, type, symIdx, addend });
    }
  }

  return { ok: true, obj: { arch, textBytes, rodataBytes, textSecIdx, rodataSecIdx, symbols, relas } };
}

/**
 * Statically links one or more raw ELF64 relocatable object files (`.o` bytes)
 * into a standalone Linux ELF64 executable (`ET_EXEC`) using zero external
 * linkers and zero access to source code or VLIR.
 */
export function linkElf64Objects(
  objects: Uint8Array[],
  options?: { entryName?: string; arch?: NativeArch }
): Elf64LinkResult {
  const requestedEntry = options?.entryName ?? 'main';
  const fail = (arch: NativeArch, code: string, message: string, explanation?: string): Elf64LinkResult => ({
    ok: false,
    arch,
    bytes: new Uint8Array(0),
    byteLength: 0,
    entryPoint: 0,
    entrySymbol: requestedEntry,
    linkedSymbols: [],
    skippedFunctions: [],
    diagnostics: [{ code, severity: 'error', category: 'compatibility', message, explanation }],
    note: `Multi-object ELF64 link failed (${code}): ${message}`,
  });

  if (objects.length === 0) {
    return fail(options?.arch ?? 'x86-64', 'LNK-008', 'No ELF64 object files supplied to linkElf64Objects.');
  }

  const parsedObjects: ParsedElf64Object[] = [];
  for (let i = 0; i < objects.length; i++) {
    const res = parseElf64RelObject(objects[i], i);
    if (!res.ok) return fail(options?.arch ?? 'x86-64', 'LNK-008', res.error);
    parsedObjects.push(res.obj);
  }

  const arch: NativeArch = options?.arch ?? parsedObjects[0].arch;
  for (let i = 0; i < parsedObjects.length; i++) {
    if (parsedObjects[i].arch !== arch) {
      return fail(
        arch,
        'LNK-007',
        `Object #${i} architecture (${parsedObjects[i].arch}) does not match target (${arch}).`
      );
    }
  }

  const trampolineSize = 16;
  const codeBytes: number[] = new Array<number>(trampolineSize).fill(arch === 'arm64' ? 0x00 : 0x90);
  const rodataBytes: number[] = [];
  const linkedSymbols: Array<{ name: string; vaddr: number; size: number }> = [
    { name: '_start', vaddr: CODE_VADDR, size: trampolineSize },
  ];
  const globalDefs = new Map<string, { offset: number; vaddr: number; size: number; objIdx: number }>();
  const objLayouts: Array<{ textOff: number; rodataOff: number }> = [];

  for (let i = 0; i < parsedObjects.length; i++) {
    const obj = parsedObjects[i];
    const textOff = alignTo(codeBytes.length, 16);
    while (codeBytes.length < textOff) {
      if (arch === 'arm64') codeBytes.push(...u32le(0xd503201f));
      else codeBytes.push(0x90);
    }
    for (let j = 0; j < obj.textBytes.length; j++) codeBytes.push(obj.textBytes[j]);

    const rodataOff = alignTo(rodataBytes.length, 8);
    while (rodataBytes.length < rodataOff) rodataBytes.push(0);
    for (let j = 0; j < obj.rodataBytes.length; j++) rodataBytes.push(obj.rodataBytes[j]);

    objLayouts.push({ textOff, rodataOff });

    for (const sym of obj.symbols) {
      if (sym.bind !== 1 || sym.shndx === 0 || !sym.name) continue;
      if (globalDefs.has(sym.name)) {
        const prev = globalDefs.get(sym.name)!;
        return fail(
          arch,
          'LNK-006',
          `Duplicate global symbol "${sym.name}" defined in object #${prev.objIdx} and object #${i}.`
        );
      }
      if (sym.shndx === obj.textSecIdx) {
        const offset = textOff + sym.value;
        const vaddr = CODE_VADDR + offset;
        globalDefs.set(sym.name, { offset, vaddr, size: sym.size, objIdx: i });
        linkedSymbols.push({ name: sym.name, vaddr, size: sym.size });
      }
    }
  }

  const entryDef = globalDefs.get(requestedEntry);
  if (!entryDef) {
    return fail(
      arch,
      'LNK-001',
      `Entry symbol "${requestedEntry}" not found in linked ELF64 objects.`,
      `Available global symbols: ${Array.from(globalDefs.keys()).join(', ') || 'none'}.`
    );
  }

  // Append Valdevra zero-libc runtime helper only if referenced and not already defined
  const needsPrintI32 =
    !globalDefs.has('__valdevra_print_i32') &&
    parsedObjects.some((o) =>
      o.relas.some((r) => o.symbols[r.symIdx]?.name === '__valdevra_print_i32')
    );
  if (needsPrintI32) {
    const helperOff = alignTo(codeBytes.length, 16);
    while (codeBytes.length < helperOff) {
      if (arch === 'arm64') codeBytes.push(...u32le(0xd503201f));
      else codeBytes.push(0x90);
    }
    const helperBytes: number[] = [];
    if (arch === 'arm64') {
      for (const w of PRINT_I32_ARM64_WORDS) helperBytes.push(...u32le(w));
    } else {
      helperBytes.push(...PRINT_I32_X86_64);
    }
    codeBytes.push(...helperBytes);
    globalDefs.set('__valdevra_print_i32', {
      offset: helperOff,
      vaddr: CODE_VADDR + helperOff,
      size: helperBytes.length,
      objIdx: -1,
    });
    linkedSymbols.push({ name: '__valdevra_print_i32', vaddr: CODE_VADDR + helperOff, size: helperBytes.length });
  }
  const needsReadI32 =
    !globalDefs.has('__valdevra_read_i32') &&
    parsedObjects.some((o) =>
      o.relas.some((r) => o.symbols[r.symIdx]?.name === '__valdevra_read_i32')
    );
  if (needsReadI32) {
    const helperOff = alignTo(codeBytes.length, 16);
    while (codeBytes.length < helperOff) {
      if (arch === 'arm64') codeBytes.push(...u32le(0xd503201f));
      else codeBytes.push(0x90);
    }
    const helperBytes: number[] = [];
    if (arch === 'arm64') {
      for (const w of READ_I32_ARM64_WORDS) helperBytes.push(...u32le(w));
    } else {
      helperBytes.push(...READ_I32_X86_64);
    }
    codeBytes.push(...helperBytes);
    globalDefs.set('__valdevra_read_i32', {
      offset: helperOff,
      vaddr: CODE_VADDR + helperOff,
      size: helperBytes.length,
      objIdx: -1,
    });
    linkedSymbols.push({ name: '__valdevra_read_i32', vaddr: CODE_VADDR + helperOff, size: helperBytes.length });
  }

  const rodataFileOff = rodataBytes.length > 0 ? alignTo(CODE_FILE_OFF + codeBytes.length, 0x1000) : 0;
  const rodataVaddr = rodataBytes.length > 0 ? BASE_VADDR + rodataFileOff : 0;

  // Apply standard ELF64 .rela.text relocations across all objects
  for (let i = 0; i < parsedObjects.length; i++) {
    const obj = parsedObjects[i];
    const layout = objLayouts[i];
    for (const r of obj.relas) {
      const sym = obj.symbols[r.symIdx];
      let targetVaddr: number | undefined;
      if (sym.type === 3) {
        if (sym.shndx === obj.rodataSecIdx) targetVaddr = rodataVaddr + layout.rodataOff;
        else if (sym.shndx === obj.textSecIdx) targetVaddr = CODE_VADDR + layout.textOff;
      } else if (sym.bind === 0 && sym.shndx !== 0) {
        if (sym.shndx === obj.rodataSecIdx) targetVaddr = rodataVaddr + layout.rodataOff + sym.value;
        else if (sym.shndx === obj.textSecIdx) targetVaddr = CODE_VADDR + layout.textOff + sym.value;
      } else {
        targetVaddr = globalDefs.get(sym.name)?.vaddr;
      }

      if (targetVaddr === undefined) {
        return fail(
          arch,
          'LNK-003',
          `Unresolved symbol "${sym.name}" referenced by object #${i}.`,
          `Available global symbols: ${Array.from(globalDefs.keys()).join(', ') || 'none'}.`
        );
      }

      const patchOff = layout.textOff + r.offset;
      const patchVaddr = CODE_VADDR + patchOff;

      if (r.type === R_X86_64_PC32 || r.type === R_X86_64_PLT32) {
        const disp = (targetVaddr + r.addend - patchVaddr) | 0;
        const b = u32le(disp);
        for (let k = 0; k < 4; k++) codeBytes[patchOff + k] = b[k];
      } else if (r.type === R_AARCH64_CALL26) {
        const delta = targetVaddr + r.addend - patchVaddr;
        if (delta % 4 !== 0 || delta < -0x8000000 || delta > 0x7fffffc) {
          return fail(
            arch,
            'LNK-004',
            `ARM64 R_AARCH64_CALL26 relocation to "${sym.name}" out of range or unaligned (delta=${delta}).`
          );
        }
        const orig =
          (codeBytes[patchOff] |
            (codeBytes[patchOff + 1] << 8) |
            (codeBytes[patchOff + 2] << 16) |
            (codeBytes[patchOff + 3] << 24)) >>>
          0;
        const insn = ((orig & 0xfc000000) | ((delta >>> 2) & 0x03ffffff)) >>> 0;
        const b = u32le(insn);
        for (let k = 0; k < 4; k++) codeBytes[patchOff + k] = b[k];
      } else if (r.type === R_AARCH64_ADR_PREL_PG_HI21) {
        const sPlusA = targetVaddr + r.addend;
        const pcPage = Math.floor(patchVaddr / 4096) * 4096;
        const targetPage = Math.floor(sPlusA / 4096) * 4096;
        const pageDelta = (targetPage - pcPage) / 4096;
        const immlo = pageDelta & 0x3;
        const immhi = (pageDelta >>> 2) & 0x7ffff;
        const orig =
          (codeBytes[patchOff] |
            (codeBytes[patchOff + 1] << 8) |
            (codeBytes[patchOff + 2] << 16) |
            (codeBytes[patchOff + 3] << 24)) >>>
          0;
        const insn = ((orig & 0x9f00001f) | (immlo << 29) | (immhi << 5)) >>> 0;
        const b = u32le(insn);
        for (let k = 0; k < 4; k++) codeBytes[patchOff + k] = b[k];
      } else if (r.type === R_AARCH64_ADD_ABS_LO12_NC) {
        const lo12 = (targetVaddr + r.addend) & 0xfff;
        const orig =
          (codeBytes[patchOff] |
            (codeBytes[patchOff + 1] << 8) |
            (codeBytes[patchOff + 2] << 16) |
            (codeBytes[patchOff + 3] << 24)) >>>
          0;
        const insn = ((orig & 0xffc003ff) | (lo12 << 10)) >>> 0;
        const b = u32le(insn);
        for (let k = 0; k < 4; k++) codeBytes[patchOff + k] = b[k];
      } else {
        return fail(arch, 'LNK-009', `Unsupported ELF64 relocation type ${r.type} in object #${i}.`);
      }
    }
  }

  const hasRodata = rodataBytes.length > 0;
  const out = buildElf64ExecBytes(arch, codeBytes, rodataBytes, rodataFileOff, entryDef.offset);
  const check = inspectElf64Executable(out);
  return {
    ok: check.valid,
    arch,
    bytes: out,
    byteLength: out.byteLength,
    entryPoint: CODE_VADDR,
    entrySymbol: requestedEntry,
    linkedSymbols,
    skippedFunctions: [],
    diagnostics: [],
    note: `Linked ${objects.length} ELF64 object(s) into standalone Linux ${arch} executable (${out.byteLength} bytes, entry=_start -> ${requestedEntry} @ 0x${CODE_VADDR.toString(16)}, R+X${hasRodata ? ' + R(.rodata)' : ' only'}, zero libc).`,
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

// =============================================================================
// Shared Executable Types & Encoding Helpers
// =============================================================================

export type ExecutableFormat = 'elf64' | 'pe32+' | 'macho64';

export interface ExecutableLinkResult extends Elf64LinkResult {
  format: ExecutableFormat;
}

export interface Pe32PlusExecutableInspection {
  valid: boolean;
  format: 'pe32+-exec' | 'unknown';
  arch: NativeArch | 'unknown';
  imageBase: number;
  entryRva: number;
  subsystem: number;
  dllCharacteristics: number;
  sections: Array<{ name: string; virtualAddress: number; virtualSize: number; rawOffset: number; rawSize: number; characteristics: number }>;
  byteLength: number;
  error?: string;
}

export interface MachO64ExecutableInspection {
  valid: boolean;
  format: 'macho64-exec' | 'unknown';
  arch: NativeArch | 'unknown';
  fileType: number;
  flags: number;
  hasPageZero: boolean;
  entryOffset: number;
  segments: Array<{ name: string; vmaddr: number; vmsize: number; fileoff: number; filesize: number; maxprot: number; initprot: number }>;
  symbolCount: number;
  byteLength: number;
  error?: string;
}

function cStringBytes(str: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < str.length; i++) out.push(str.charCodeAt(i) & 0x7f);
  out.push(0);
  return out;
}

function padFixed(str: string, len: number): number[] {
  const out = new Array<number>(len).fill(0);
  for (let i = 0; i < Math.min(str.length, len); i++) out[i] = str.charCodeAt(i) & 0x7f;
  return out;
}

function readFixedAscii(bytes: Uint8Array, off: number, len: number): string {
  let out = '';
  for (let i = 0; i < len && off + i < bytes.length; i++) {
    const ch = bytes[off + i];
    if (ch === 0) break;
    out += String.fromCharCode(ch);
  }
  return out;
}

const PRINT_I32_X86_64: number[] = [
  0x55,                         // push rbp
  0x48, 0x89, 0xe5,             // mov rbp, rsp
  0x48, 0x83, 0xec, 0x20,       // sub rsp, 32
  0x48, 0x8d, 0x75, 0xff,       // lea rsi, [rbp - 1]
  0xc6, 0x06, 0x0a,             // mov byte [rsi], '\n'
  0x89, 0xf8,                   // mov eax, edi
  0x45, 0x31, 0xc9,             // xor r9d, r9d
  0x85, 0xc0,                   // test eax, eax
  0x79, 0x08,                   // jns +8 (.pos)
  0x41, 0xb9, 0x01, 0x00, 0x00, 0x00, // mov r9d, 1
  0xf7, 0xd8,                   // neg eax
  0x41, 0xb8, 0x0a, 0x00, 0x00, 0x00, // .pos: mov r8d, 10
  0x31, 0xd2,                   // .loop: xor edx, edx
  0x41, 0xf7, 0xf0,             // div r8d (unsigned, handles INT_MIN)
  0x80, 0xc2, 0x30,             // add dl, '0'
  0x48, 0xff, 0xce,             // dec rsi
  0x88, 0x16,                   // mov [rsi], dl
  0x85, 0xc0,                   // test eax, eax
  0x75, 0xef,                   // jnz -17 (.loop)
  0x45, 0x85, 0xc9,             // test r9d, r9d
  0x74, 0x06,                   // jz +6 (.write)
  0x48, 0xff, 0xce,             // dec rsi
  0xc6, 0x06, 0x2d,             // mov byte [rsi], '-'
  0x48, 0x89, 0xea,             // .write: mov rdx, rbp
  0x48, 0x29, 0xf2,             // sub rdx, rsi
  0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (SYS_write)
  0xbf, 0x01, 0x00, 0x00, 0x00, // mov edi, 1 (stdout)
  0x0f, 0x05,                   // syscall
  0x48, 0x89, 0xec,             // mov rsp, rbp
  0x5d,                         // pop rbp
  0xc3,                         // ret
];

const PRINT_I32_ARM64_WORDS: number[] = [
  0xa9bd7bfd, // stp x29, x30, [sp, #-48]!
  0x910003fd, // mov x29, sp
  0x9100bfe9, // add x9, sp, #47
  0x5280014a, // mov w10, #10 ('\n' & divisor)
  0x3900012a, // strb w10, [x9]
  0x2a0003eb, // mov w11, w0
  0x5280000c, // mov w12, #0
  0x36f8006b, // tbz w11, #31, +3 (.loop)
  0x5280002c, // mov w12, #1
  0x4b0b03eb, // sub w11, wzr, w11
  0x1aca096d, // .loop: udiv w13, w11, w10
  0x1b0aadae, // msub w14, w13, w10, w11
  0x1100c1ce, // add w14, w14, #48
  0xd1000529, // sub x9, x9, #1
  0x3900012e, // strb w14, [x9]
  0x2a0d03eb, // mov w11, w13
  0x35ffff4b, // cbnz w11, -6 (.loop)
  0x3400008c, // cbz w12, +4 (.write)
  0xd1000529, // sub x9, x9, #1
  0x528005ae, // mov w14, #45 ('-')
  0x3900012e, // strb w14, [x9]
  0x9100c3e2, // .write: add x2, sp, #48
  0xcb090042, // sub x2, x2, x9
  0xaa0903e1, // mov x1, x9
  0xd2800020, // movz x0, #1 (stdout)
  0xd2800808, // movz x8, #64 (SYS_write)
  0xd4000001, // svc #0
  0xa8c37bfd, // ldp x29, x30, [sp], #48
  0xd65f03c0, // ret
];

const READ_I32_X86_64: number[] = [
  0x55,                         // push rbp
  0x48, 0x89, 0xe5,             // mov rbp, rsp
  0x48, 0x83, 0xec, 0x10,       // sub rsp, 16
  0xc7, 0x45, 0xf8, 0x00, 0x00, 0x00, 0x00, // mov dword [rbp-8], 0 (acc)
  0xc7, 0x45, 0xf4, 0x00, 0x00, 0x00, 0x00, // mov dword [rbp-12], 0 (neg)
  // .skip_ws (22):
  0xb8, 0x00, 0x00, 0x00, 0x00, // mov eax, 0 (SYS_read)
  0xbf, 0x00, 0x00, 0x00, 0x00, // mov edi, 0 (stdin)
  0x48, 0x8d, 0x75, 0xff,       // lea rsi, [rbp-1]
  0xba, 0x01, 0x00, 0x00, 0x00, // mov edx, 1
  0x0f, 0x05,                   // syscall
  0x48, 0x85, 0xc0,             // test rax, rax
  0x7e, 0x4f,                   // jle .done (127 - 48 = 79)
  0x0f, 0xb6, 0x45, 0xff,       // movzx eax, byte [rbp-1]
  0x83, 0xf8, 0x20,             // cmp eax, 0x20
  0x7e, 0xdd,                   // jle .skip_ws (22 - 57 = -35)
  // .check_sign (57):
  0x83, 0xf8, 0x2d,             // cmp eax, '-'
  0x74, 0x07,                   // je .is_neg (69 - 62 = 7)
  0x83, 0xf8, 0x2b,             // cmp eax, '+'
  0x74, 0x09,                   // je .read_digit (76 - 67 = 9)
  0xeb, 0x25,                   // jmp .digit_check (106 - 69 = 37)
  // .is_neg (69):
  0xc7, 0x45, 0xf4, 0x01, 0x00, 0x00, 0x00, // mov dword [rbp-12], 1
  // .read_digit (76):
  0xb8, 0x00, 0x00, 0x00, 0x00, // mov eax, 0 (SYS_read)
  0xbf, 0x00, 0x00, 0x00, 0x00, // mov edi, 0 (stdin)
  0x48, 0x8d, 0x75, 0xff,       // lea rsi, [rbp-1]
  0xba, 0x01, 0x00, 0x00, 0x00, // mov edx, 1
  0x0f, 0x05,                   // syscall
  0x48, 0x85, 0xc0,             // test rax, rax
  0x7e, 0x19,                   // jle .done (127 - 102 = 25)
  0x0f, 0xb6, 0x45, 0xff,       // movzx eax, byte [rbp-1]
  // .digit_check (106):
  0x83, 0xe8, 0x30,             // sub eax, '0'
  0x83, 0xf8, 0x09,             // cmp eax, 9
  0x77, 0x0d,                   // ja .done (127 - 114 = 13)
  0x8b, 0x4d, 0xf8,             // mov ecx, [rbp-8]
  0x6b, 0xc9, 0x0a,             // imul ecx, ecx, 10
  0x01, 0xc1,                   // add ecx, eax
  0x89, 0x4d, 0xf8,             // mov [rbp-8], ecx
  0xeb, 0xcd,                   // jmp .read_digit (76 - 127 = -51)
  // .done (127):
  0x8b, 0x45, 0xf8,             // mov eax, [rbp-8]
  0x83, 0x7d, 0xf4, 0x00,       // cmp dword [rbp-12], 0
  0x74, 0x02,                   // je .ret (138 - 136 = 2)
  0xf7, 0xd8,                   // neg eax
  // .ret (138):
  0x48, 0x89, 0xec,             // mov rsp, rbp
  0x5d,                         // pop rbp
  0xc3,                         // ret
];

const READ_I32_ARM64_WORDS: number[] = [
  0xa9bd7bfd, // stp x29, x30, [sp, #-48]!
  0x910003fd, // mov x29, sp
  0x52800009, // mov w9, #0 (acc)
  0x5280000a, // mov w10, #0 (neg)
  0x5280014c, // mov w12, #10
  // .skip_ws (5):
  0xd2800000, // movz x0, #0 (stdin)
  0x910083e1, // add x1, sp, #32
  0xd2800022, // movz x2, #1
  0xd28007e8, // movz x8, #63 (SYS_read)
  0xd4000001, // svc #0
  0xf100001f, // cmp x0, #0
  0x540002ed, // b.le .done (+23)
  0x394083eb, // ldrb w11, [sp, #32]
  0x7100817f, // cmp w11, #0x20
  0x54fffecd, // b.le .skip_ws (-9)
  0x7100b57f, // cmp w11, #0x2d ('-')
  0x54000080, // b.eq .is_neg (+4)
  0x7100ad7f, // cmp w11, #0x2b ('+')
  0x54000060, // b.eq .read_digit (+3)
  0x1400000a, // b .digit_check (+10)
  // .is_neg (20):
  0x5280002a, // mov w10, #1
  // .read_digit (21):
  0xd2800000, // movz x0, #0 (stdin)
  0x910083e1, // add x1, sp, #32
  0xd2800022, // movz x2, #1
  0xd28007e8, // movz x8, #63 (SYS_read)
  0xd4000001, // svc #0
  0xf100001f, // cmp x0, #0
  0x540000ed, // b.le .done (+7)
  0x394083eb, // ldrb w11, [sp, #32]
  // .digit_check (29):
  0x5100c16b, // sub w11, w11, #0x30
  0x7100257f, // cmp w11, #9
  0x54000068, // b.hi .done (+3)
  0x1b0c2d29, // madd w9, w9, w12, w11
  0x17fffff4, // b .read_digit (-12)
  // .done (34):
  0x3400004a, // cbz w10, +2
  0x4b0903e9, // sub w9, wzr, w9
  0x2a0903e0, // mov w0, w9
  0xa8c37bfd, // ldp x29, x30, [sp], #48
  0xd65f03c0, // ret
];

function encodeUtf8Bytes(str: string): number[] {
  return Array.from(new TextEncoder().encode(str));
}

function prepareEncodedSection(
  vlir: VlirModule,
  requestedEntry: string,
  arch: NativeArch,
  baseVaddr: number,
  targetAbi: 'elf64-linux' | 'pe32+' | 'macho64' = 'elf64-linux'
):
  | {
      ok: true;
      codeBytes: number[];
      rodataBytes: number[];
      rodataFileOff: number;
      entryOffset: number;
      linkedSymbols: Array<{ name: string; vaddr: number; size: number }>;
      skippedFunctions: string[];
    }
  | {
      ok: false;
      skippedFunctions: string[];
      diagnostics: Diagnostic[];
    } {
  const encodedList: Array<{
    name: string;
    bytes: Uint8Array;
    relocations: NativeRelocation[];
    paramCount: number;
  }> = [];
  const skippedFunctions: string[] = [...vlir.skippedDeclarations];

  for (const fn of vlir.functions) {
    const encoded = arch === 'arm64' ? encodeArm64FunctionWithRelocs(fn) : encodeX86_64FunctionWithRelocs(fn);
    if (!encoded) {
      skippedFunctions.push(fn.name);
      continue;
    }
    encodedList.push({
      name: fn.name,
      bytes: encoded.bytes,
      relocations: encoded.relocations,
      paramCount: fn.params.length,
    });
  }

  const entryFn = encodedList.find((f) => f.name === requestedEntry);
  if (!entryFn) {
    return {
      ok: false,
      skippedFunctions,
      diagnostics: [
        {
          code: 'LNK-001',
          severity: 'error',
          category: 'compatibility',
          message: `Entry symbol "${requestedEntry}" not found in encodable ${arch} functions.`,
          explanation: `Available symbols: ${encodedList.map((f) => f.name).join(', ') || 'none'}.`,
        },
      ],
    };
  }
  if (entryFn.paramCount !== 0) {
    return {
      ok: false,
      skippedFunctions,
      diagnostics: [
        {
          code: 'LNK-002',
          severity: 'error',
          category: 'compatibility',
          message: `Entry symbol "${requestedEntry}" must take 0 parameters for zero-libc _start trampoline (found ${entryFn.paramCount}).`,
        },
      ],
    };
  }

  const needsPrintI32 = encodedList.some((f) =>
    f.relocations.some((r) => r.symbol === '__valdevra_print_i32')
  );
  const needsReadI32 = encodedList.some((f) =>
    f.relocations.some((r) => r.symbol === '__valdevra_read_i32')
  );
  const needsRodata =
    (vlir.strings?.length ?? 0) > 0 ||
    encodedList.some((f) => f.relocations.some((r) => r.symbol.startsWith('__str:')));
  if (targetAbi !== 'elf64-linux' && (needsPrintI32 || needsReadI32 || needsRodata)) {
    return {
      ok: false,
      skippedFunctions,
      diagnostics: [
        {
          code: 'LNK-005',
          severity: 'error',
          category: 'compatibility',
          message: `Target "${targetAbi}" does not yet support Linux SYS_read/SYS_write .rodata stdio intrinsics.`,
          explanation: 'Use --format elf64 on Linux for zero-libc stdin/stdout/stderr I/O; Win32 Console/IAT and macOS libSystem I/O remain planned.',
        },
      ],
    };
  }

  const trampolineSize = 16;
  const padByte = arch === 'arm64' ? 0x00 : 0x90;
  const codeBytes: number[] = new Array<number>(trampolineSize).fill(padByte);
  const linkedSymbols: Array<{ name: string; vaddr: number; size: number }> = [
    { name: '_start', vaddr: baseVaddr, size: trampolineSize },
  ];
  const symbolOffsets = new Map<string, number>();
  const pendingRelocs: Array<{ caller: string; patchOff: number; reloc: NativeRelocation }> = [];

  let entryOffset = trampolineSize;
  for (const fn of encodedList) {
    const paddedOff = alignTo(codeBytes.length, 16);
    while (codeBytes.length < paddedOff) {
      if (arch === 'arm64') codeBytes.push(...u32le(0xd503201f)); // AArch64 nop
      else codeBytes.push(0x90); // x86-64 nop
    }
    if (fn.name === requestedEntry) entryOffset = paddedOff;
    symbolOffsets.set(fn.name, paddedOff);
    for (let i = 0; i < fn.bytes.length; i++) codeBytes.push(fn.bytes[i]);
    for (const reloc of fn.relocations) {
      pendingRelocs.push({ caller: fn.name, patchOff: paddedOff + reloc.offset, reloc });
    }
    linkedSymbols.push({ name: fn.name, vaddr: baseVaddr + paddedOff, size: fn.bytes.length });
  }

  // Append Valdevra zero-libc runtime helper only if referenced
  if (needsPrintI32) {
    const helperOff = alignTo(codeBytes.length, 16);
    while (codeBytes.length < helperOff) {
      if (arch === 'arm64') codeBytes.push(...u32le(0xd503201f));
      else codeBytes.push(0x90);
    }
    const helperBytes: number[] = [];
    if (arch === 'arm64') {
      for (const w of PRINT_I32_ARM64_WORDS) helperBytes.push(...u32le(w));
    } else {
      helperBytes.push(...PRINT_I32_X86_64);
    }
    symbolOffsets.set('__valdevra_print_i32', helperOff);
    codeBytes.push(...helperBytes);
    linkedSymbols.push({ name: '__valdevra_print_i32', vaddr: baseVaddr + helperOff, size: helperBytes.length });
  }
  if (needsReadI32) {
    const helperOff = alignTo(codeBytes.length, 16);
    while (codeBytes.length < helperOff) {
      if (arch === 'arm64') codeBytes.push(...u32le(0xd503201f));
      else codeBytes.push(0x90);
    }
    const helperBytes: number[] = [];
    if (arch === 'arm64') {
      for (const w of READ_I32_ARM64_WORDS) helperBytes.push(...u32le(w));
    } else {
      helperBytes.push(...READ_I32_X86_64);
    }
    symbolOffsets.set('__valdevra_read_i32', helperOff);
    codeBytes.push(...helperBytes);
    linkedSymbols.push({ name: '__valdevra_read_i32', vaddr: baseVaddr + helperOff, size: helperBytes.length });
  }

  // Pack read-only .rodata strings (page-aligned after .text for strict PF_R segment separation)
  const rodataBytes: number[] = [];
  const strInfo = new Map<string, { offset: number; length: number }>();
  if (vlir.strings && vlir.strings.length > 0) {
    for (const s of vlir.strings) {
      const encoded = encodeUtf8Bytes(s.value);
      const offset = rodataBytes.length;
      rodataBytes.push(...encoded);
      rodataBytes.push(0); // NUL terminator for compatibility
      strInfo.set(`__str:${s.id}`, { offset, length: encoded.length });
    }
  }
  const rodataFileOff = rodataBytes.length > 0 ? alignTo(CODE_FILE_OFF + codeBytes.length, 0x1000) : 0;
  const rodataVaddr = rodataBytes.length > 0 ? BASE_VADDR + rodataFileOff : 0;

  // Patch inter-function calls & .rodata string relocations
  for (const { caller, patchOff, reloc } of pendingRelocs) {
    if (reloc.symbol.startsWith('__str:')) {
      const info = strInfo.get(reloc.symbol);
      if (!info) {
        return {
          ok: false,
          skippedFunctions,
          diagnostics: [
            {
              code: 'LNK-003',
              severity: 'error',
              category: 'compatibility',
              message: `Unresolved string literal "${reloc.symbol}" referenced by "${caller}".`,
            },
          ],
        };
      }
      const targetVaddr = rodataVaddr + info.offset;
      const patchVaddr = baseVaddr + patchOff;
      if (reloc.kind === 'x86_64-pc32') {
        const disp = (targetVaddr + reloc.addend - patchVaddr) | 0;
        const b = u32le(disp);
        for (let i = 0; i < 4; i++) codeBytes[patchOff + i] = b[i];
      } else if (reloc.kind === 'x86_64-rodata-len') {
        const b = u32le(info.length);
        for (let i = 0; i < 4; i++) codeBytes[patchOff + i] = b[i];
      } else if (reloc.kind === 'arm64-adrp') {
        const pcPage = Math.floor(patchVaddr / 4096) * 4096;
        const targetPage = Math.floor(targetVaddr / 4096) * 4096;
        const pageDelta = (targetPage - pcPage) / 4096;
        const immlo = pageDelta & 0x3;
        const immhi = (pageDelta >>> 2) & 0x7ffff;
        const insn = (0x90000001 | (immlo << 29) | (immhi << 5)) >>> 0;
        const b = u32le(insn);
        for (let i = 0; i < 4; i++) codeBytes[patchOff + i] = b[i];
      } else if (reloc.kind === 'arm64-add-lo12') {
        const lo12 = targetVaddr & 0xfff;
        const insn = (0x91000021 | (lo12 << 10)) >>> 0;
        const b = u32le(insn);
        for (let i = 0; i < 4; i++) codeBytes[patchOff + i] = b[i];
      } else if (reloc.kind === 'arm64-rodata-len') {
        const insn = (0xd2800002 | ((info.length & 0xffff) << 5)) >>> 0;
        const b = u32le(insn);
        for (let i = 0; i < 4; i++) codeBytes[patchOff + i] = b[i];
      }
      continue;
    }

    const targetOff = symbolOffsets.get(reloc.symbol);
    if (targetOff === undefined) {
      return {
        ok: false,
        skippedFunctions,
        diagnostics: [
          {
            code: 'LNK-003',
            severity: 'error',
            category: 'compatibility',
            message: `Unresolved symbol "${reloc.symbol}" referenced by "${caller}".`,
            explanation: `Available linked symbols: ${Array.from(symbolOffsets.keys()).join(', ') || 'none'}.`,
          },
        ],
      };
    }

    if (reloc.kind === 'x86_64-pc32') {
      const disp = (targetOff + reloc.addend - patchOff) | 0;
      const b = u32le(disp);
      for (let i = 0; i < 4; i++) codeBytes[patchOff + i] = b[i];
    } else if (reloc.kind === 'arm64-call26') {
      const delta = targetOff - patchOff;
      if (delta % 4 !== 0 || delta < -0x8000000 || delta > 0x7fffffc) {
        return {
          ok: false,
          skippedFunctions,
          diagnostics: [
            {
              code: 'LNK-004',
              severity: 'error',
              category: 'compatibility',
              message: `ARM64 bl relocation from "${caller}" to "${reloc.symbol}" out of range or unaligned (delta=${delta}).`,
            },
          ],
        };
      }
      const insn = (0x94000000 | ((delta >>> 2) & 0x03ffffff)) >>> 0;
      const b = u32le(insn);
      for (let i = 0; i < 4; i++) codeBytes[patchOff + i] = b[i];
    }
  }

  return { ok: true, codeBytes, rodataBytes, rodataFileOff, entryOffset, linkedSymbols, skippedFunctions };
}

// =============================================================================
// Windows PE32+ (.exe) Static Executable Linker & Structural Validator
// =============================================================================

const PE_IMAGE_BASE = 0x140000000;
const PE_SECTION_ALIGN = 0x1000;
const PE_FILE_ALIGN = 0x0200;
const PE_TEXT_RVA = 0x1000;
const PE_TEXT_FILE_OFF = 0x0200;
const PE_MACHINE_AMD64 = 0x8664;
const PE_MACHINE_ARM64 = 0xaa64;
const PE_OPT_MAGIC_PE32_PLUS = 0x020b;
const PE_SCN_MEM_EXECUTE = 0x20000000;
const PE_SCN_MEM_READ = 0x40000000;
const PE_SCN_MEM_WRITE = 0x80000000;
const PE_SCN_CNT_CODE = 0x00000020;

/**
 * Statically links a VLIR v1.0 module into a structurally valid Windows PE32+
 * console executable (`.exe`) for `x86-64` or `arm64` with strict W^X/DEP flags.
 *
 * Honesty note: Zero-import stub returns entry exit code in eax/w0 (`ret`);
 * full Win32 IAT `kernel32!ExitProcess` import thunks and Authenticode signing
 * remain planned.
 */
export function linkPe32PlusExecutable(
  vlir: VlirModule,
  options?: { entryName?: string; arch?: NativeArch }
): ExecutableLinkResult {
  const arch: NativeArch = options?.arch ?? 'x86-64';
  const requestedEntry = options?.entryName ?? 'main';
  const prepared = prepareEncodedSection(vlir, requestedEntry, arch, PE_IMAGE_BASE + PE_TEXT_RVA, 'pe32+');
  if (!prepared.ok) {
    return {
      ok: false,
      format: 'pe32+',
      arch,
      bytes: new Uint8Array(0),
      byteLength: 0,
      entryPoint: 0,
      entrySymbol: requestedEntry,
      linkedSymbols: [],
      skippedFunctions: prepared.skippedFunctions,
      diagnostics: prepared.diagnostics,
      note: `PE32+ (${arch}) static link failed for entry "${requestedEntry}".`,
    };
  }

  const { codeBytes, entryOffset, linkedSymbols, skippedFunctions } = prepared;
  let trampoline: number[];
  if (arch === 'arm64') {
    // AArch64 PE32+ _start: stp x29, x30, [sp, #-16]!; bl <entry>; ldp x29, x30, [sp], #16; ret
    const imm26 = ((entryOffset - 4) >>> 2) & 0x03ffffff;
    trampoline = [
      ...u32le(0xa9bf7bfd),
      ...u32le((0x94000000 | imm26) >>> 0),
      ...u32le(0xa8c17bfd),
      ...u32le(0xd65f03c0),
    ];
  } else {
    // x86-64 PE32+ _start: sub rsp, 40; call rel32 <entry>; add rsp, 40; ret
    const rel32 = (entryOffset - (4 + 5)) | 0;
    trampoline = [
      0x48, 0x83, 0xec, 0x28,
      0xe8, ...u32le(rel32),
      0x48, 0x83, 0xc4, 0x28,
      0xc3,
      0x90, 0x90,
    ];
  }
  for (let i = 0; i < trampoline.length; i++) codeBytes[i] = trampoline[i];

  const dosStub = new Uint8Array(0x80);
  dosStub[0] = 0x4d; // 'M'
  dosStub[1] = 0x5a; // 'Z'
  // e_lfanew at 0x3c -> 0x80
  dosStub.set(u32le(0x80), 0x3c);

  const peSig = [0x50, 0x45, 0x00, 0x00]; // 'PE\0\0'
  const machine = arch === 'arm64' ? PE_MACHINE_ARM64 : PE_MACHINE_AMD64;
  const coffHeader: number[] = [
    ...u16le(machine),
    ...u16le(1), // NumberOfSections (.text)
    ...u32le(0), // TimeDateStamp (deterministic 0)
    ...u32le(0), // PointerToSymbolTable
    ...u32le(0), // NumberOfSymbols
    ...u16le(240), // SizeOfOptionalHeader (PE32+ with 16 data directories)
    ...u16le(0x0022), // IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE
  ];

  const rawTextSize = alignTo(codeBytes.length, PE_FILE_ALIGN);
  const sizeOfImage = PE_TEXT_RVA + alignTo(codeBytes.length, PE_SECTION_ALIGN);
  const dllCharacteristics = 0x8160; // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE

  const optHeader: number[] = [
    ...u16le(PE_OPT_MAGIC_PE32_PLUS),
    1, 0, // Linker version 1.0 (Valdevra)
    ...u32le(rawTextSize), // SizeOfCode
    ...u32le(0), // SizeOfInitializedData
    ...u32le(0), // SizeOfUninitializedData
    ...u32le(PE_TEXT_RVA), // AddressOfEntryPoint
    ...u32le(PE_TEXT_RVA), // BaseOfCode
    ...u64le(PE_IMAGE_BASE), // ImageBase
    ...u32le(PE_SECTION_ALIGN),
    ...u32le(PE_FILE_ALIGN),
    ...u16le(6), ...u16le(0), // Major/Minor OS version
    ...u16le(1), ...u16le(0), // Major/Minor Image version
    ...u16le(6), ...u16le(0), // Major/Minor Subsystem version
    ...u32le(0), // Win32VersionValue
    ...u32le(sizeOfImage),
    ...u32le(PE_TEXT_FILE_OFF), // SizeOfHeaders
    ...u32le(0), // CheckSum (unsigned dev image)
    ...u16le(3), // IMAGE_SUBSYSTEM_WINDOWS_CUI
    ...u16le(dllCharacteristics),
    ...u64le(0x100000), // SizeOfStackReserve
    ...u64le(0x1000), // SizeOfStackCommit
    ...u64le(0x100000), // SizeOfHeapReserve
    ...u64le(0x1000), // SizeOfHeapCommit
    ...u32le(0), // LoaderFlags
    ...u32le(16), // NumberOfRvaAndSizes
    ...new Array<number>(16 * 8).fill(0), // DataDirectories
  ];

  const sectionHeader: number[] = [
    ...padFixed('.text', 8),
    ...u32le(codeBytes.length), // VirtualSize
    ...u32le(PE_TEXT_RVA), // VirtualAddress
    ...u32le(rawTextSize), // SizeOfRawData
    ...u32le(PE_TEXT_FILE_OFF), // PointerToRawData
    ...u32le(0), // PointerToRelocations
    ...u32le(0), // PointerToLinenumbers
    ...u16le(0), // NumberOfRelocations
    ...u16le(0), // NumberOfLinenumbers
    ...u32le(PE_SCN_CNT_CODE | PE_SCN_MEM_EXECUTE | PE_SCN_MEM_READ), // R+X strictly (no MEM_WRITE)
  ];

  const totalSize = PE_TEXT_FILE_OFF + rawTextSize;
  const out = new Uint8Array(totalSize);
  out.set(dosStub, 0);
  out.set(peSig, 0x80);
  out.set(coffHeader, 0x84);
  out.set(optHeader, 0x98);
  out.set(sectionHeader, 0x98 + 240);
  out.set(codeBytes, PE_TEXT_FILE_OFF);

  const check = inspectPe32PlusExecutable(out);
  return {
    ok: check.valid,
    format: 'pe32+',
    arch,
    bytes: out,
    byteLength: out.byteLength,
    entryPoint: PE_IMAGE_BASE + PE_TEXT_RVA,
    entrySymbol: requestedEntry,
    linkedSymbols,
    skippedFunctions,
    diagnostics: [],
    note: `Linked unsigned Windows ${arch} PE32+ executable (${out.byteLength} bytes, R+X/DEP, zero-import stub returning via ret; Win32 IAT ExitProcess & Authenticode signing planned).`,
  };
}

/**
 * Independent zero-dependency Windows PE32+ executable structural validator.
 */
export function inspectPe32PlusExecutable(bytes: Uint8Array): Pe32PlusExecutableInspection {
  const fail = (error: string): Pe32PlusExecutableInspection => ({
    valid: false,
    format: 'unknown',
    arch: 'unknown',
    imageBase: 0,
    entryRva: 0,
    subsystem: 0,
    dllCharacteristics: 0,
    sections: [],
    byteLength: bytes.length,
    error,
  });
  if (bytes.length < 0x100) return fail('Buffer shorter than minimum PE32+ header.');
  if (bytes[0] !== 0x4d || bytes[1] !== 0x5a) return fail('Invalid MZ DOS header magic.');
  const peOff = readU32le(bytes, 0x3c);
  if (peOff + 24 > bytes.length) return fail('e_lfanew points outside file bounds.');
  if (bytes[peOff] !== 0x50 || bytes[peOff + 1] !== 0x45 || bytes[peOff + 2] !== 0 || bytes[peOff + 3] !== 0) {
    return fail('Invalid PE\\0\\0 signature.');
  }
  const coffOff = peOff + 4;
  const machine = readU16le(bytes, coffOff);
  const arch: NativeArch | 'unknown' =
    machine === PE_MACHINE_AMD64 ? 'x86-64' : machine === PE_MACHINE_ARM64 ? 'arm64' : 'unknown';
  const numSections = readU16le(bytes, coffOff + 2);
  const optSize = readU16le(bytes, coffOff + 16);
  const optOff = coffOff + 20;
  if (optSize < 112 || optOff + optSize > bytes.length) return fail('Optional header truncated or invalid.');
  const optMagic = readU16le(bytes, optOff);
  if (optMagic !== PE_OPT_MAGIC_PE32_PLUS) return fail(`Expected PE32+ magic 0x020b, found 0x${optMagic.toString(16)}.`);

  const entryRva = readU32le(bytes, optOff + 16);
  const imageBase = readU64le(bytes, optOff + 24);
  const subsystem = readU16le(bytes, optOff + 68);
  const dllCharacteristics = readU16le(bytes, optOff + 70);

  const secTableOff = optOff + optSize;
  if (secTableOff + numSections * 40 > bytes.length) return fail('Section header table out of bounds.');
  const sections: Pe32PlusExecutableInspection['sections'] = [];
  let entryValid = false;
  for (let i = 0; i < numSections; i++) {
    const s = secTableOff + i * 40;
    const name = readFixedAscii(bytes, s, 8);
    const virtualSize = readU32le(bytes, s + 8);
    const virtualAddress = readU32le(bytes, s + 12);
    const rawSize = readU32le(bytes, s + 16);
    const rawOffset = readU32le(bytes, s + 20);
    const characteristics = readU32le(bytes, s + 36);
    if (rawOffset + rawSize > bytes.length) return fail(`Section "${name}" exceeds file bounds.`);
    if ((characteristics & PE_SCN_MEM_EXECUTE) !== 0 && (characteristics & PE_SCN_MEM_WRITE) !== 0) {
      return fail(`Section "${name}" violates W^X (both MEM_EXECUTE and MEM_WRITE set).`);
    }
    if (entryRva >= virtualAddress && entryRva < virtualAddress + Math.max(virtualSize, rawSize) && (characteristics & PE_SCN_MEM_EXECUTE) !== 0) {
      entryValid = true;
    }
    sections.push({ name, virtualAddress, virtualSize, rawOffset, rawSize, characteristics });
  }
  if (!entryValid) return fail(`Entry RVA 0x${entryRva.toString(16)} is not inside an executable section.`);
  return {
    valid: arch !== 'unknown' && sections.length >= 1,
    format: 'pe32+-exec',
    arch,
    imageBase,
    entryRva,
    subsystem,
    dllCharacteristics,
    sections,
    byteLength: bytes.length,
  };
}

// =============================================================================
// macOS Mach-O 64 (MH_EXECUTE) Static Executable Linker & Validator
// =============================================================================

const MACHO_TEXT_VMADDR = 0x100000000;
const MACHO_TEXT_FILE_OFF = 0x1000;
const MACHO_PAGE_SIZE = 0x4000; // 16 KB alignment (Apple Silicon safe)
const LC_SEGMENT_64 = 0x19;
const LC_SYMTAB = 0x02;
const LC_MAIN = 0x80000028;

/**
 * Statically links a VLIR v1.0 module into a structurally valid unsigned macOS
 * Mach-O 64 (`MH_EXECUTE`) executable with `__PAGEZERO`, R+X `__TEXT`,
 * `LC_MAIN`, and `LC_SYMTAB`.
 *
 * Honesty note: unsigned binary — execution on macOS (especially Apple Silicon
 * ARM64) requires external `codesign` authorization per Policy §12.
 */
export function linkMachO64Executable(
  vlir: VlirModule,
  options?: { entryName?: string; arch?: NativeArch }
): ExecutableLinkResult {
  const arch: NativeArch = options?.arch ?? 'x86-64';
  const requestedEntry = options?.entryName ?? 'main';
  const prepared = prepareEncodedSection(vlir, requestedEntry, arch, MACHO_TEXT_VMADDR + MACHO_TEXT_FILE_OFF, 'macho64');
  if (!prepared.ok) {
    return {
      ok: false,
      format: 'macho64',
      arch,
      bytes: new Uint8Array(0),
      byteLength: 0,
      entryPoint: 0,
      entrySymbol: requestedEntry,
      linkedSymbols: [],
      skippedFunctions: prepared.skippedFunctions,
      diagnostics: prepared.diagnostics,
      note: `Mach-O 64 (${arch}) static link failed for entry "${requestedEntry}".`,
    };
  }

  const { codeBytes, entryOffset, linkedSymbols, skippedFunctions } = prepared;
  let trampoline: number[];
  if (arch === 'arm64') {
    // AArch64 Darwin _start: bl <entry>; mov x16, #1 (SYS_exit); svc #0x80; nop
    const imm26 = (entryOffset >>> 2) & 0x03ffffff;
    trampoline = [
      ...u32le((0x94000000 | imm26) >>> 0),
      ...u32le(0xd2800030), // mov x16, #1
      ...u32le(0xd4001001), // svc #0x80
      ...u32le(0xd503201f), // nop
    ];
  } else {
    // x86-64 Darwin _start: call rel32 <entry>; mov edi, eax; mov eax, 0x02000001; syscall; nop; nop
    const rel32 = (entryOffset - 5) | 0;
    trampoline = [
      0xe8, ...u32le(rel32),
      0x89, 0xc7,
      0xb8, 0x01, 0x00, 0x00, 0x02,
      0x0f, 0x05,
      0x90, 0x90,
    ];
  }
  for (let i = 0; i < trampoline.length; i++) codeBytes[i] = trampoline[i];

  const cputype = arch === 'x86-64' ? 0x01000007 : 0x0100000c;
  const cpusubtype = arch === 'x86-64' ? 3 : 0;
  const headerSize = 32;
  const pagezeroCmdSize = 72;
  const textSegCmdSize = 72 + 80;
  const mainCmdSize = 24;
  const symtabCmdSize = 24;
  const sizeOfCmds = pagezeroCmdSize + textSegCmdSize + mainCmdSize + symtabCmdSize;

  const textSegSize = alignTo(Math.max(MACHO_PAGE_SIZE, MACHO_TEXT_FILE_OFF + codeBytes.length), MACHO_PAGE_SIZE);
  const symOff = textSegSize;

  const strtab: number[] = [0];
  const nlist: number[] = [];
  const emitSym = (name: string, nSect: number, nValue: number) => {
    const strx = strtab.length;
    strtab.push(...cStringBytes(name));
    nlist.push(...u32le(strx), 0x0f, nSect, ...u16le(0), ...u64le(nValue));
  };
  emitSym('__mh_execute_header', 1, MACHO_TEXT_VMADDR);
  for (const sym of linkedSymbols) {
    emitSym(`_${sym.name}`, 1, sym.vaddr);
  }
  const symCount = 1 + linkedSymbols.length;
  const strOff = symOff + nlist.length;

  const header: number[] = [
    ...u32le(0xfeedfacf), // MH_MAGIC_64
    ...u32le(cputype),
    ...u32le(cpusubtype),
    ...u32le(2), // MH_EXECUTE
    ...u32le(4), // ncmds
    ...u32le(sizeOfCmds),
    ...u32le(0x00200085), // MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE
    ...u32le(0),
  ];

  const pageZeroCmd: number[] = [
    ...u32le(LC_SEGMENT_64),
    ...u32le(pagezeroCmdSize),
    ...padFixed('__PAGEZERO', 16),
    ...u64le(0),
    ...u64le(MACHO_TEXT_VMADDR),
    ...u64le(0),
    ...u64le(0),
    ...u32le(0), // maxprot = NONE
    ...u32le(0), // initprot = NONE
    ...u32le(0), // nsects
    ...u32le(0),
  ];

  const textSegCmd: number[] = [
    ...u32le(LC_SEGMENT_64),
    ...u32le(textSegCmdSize),
    ...padFixed('__TEXT', 16),
    ...u64le(MACHO_TEXT_VMADDR),
    ...u64le(textSegSize),
    ...u64le(0),
    ...u64le(textSegSize),
    ...u32le(5), // maxprot = R | X
    ...u32le(5), // initprot = R | X (strictly no W)
    ...u32le(1), // nsects
    ...u32le(0),
  ];

  const textSect: number[] = [
    ...padFixed('__text', 16),
    ...padFixed('__TEXT', 16),
    ...u64le(MACHO_TEXT_VMADDR + MACHO_TEXT_FILE_OFF),
    ...u64le(codeBytes.length),
    ...u32le(MACHO_TEXT_FILE_OFF),
    ...u32le(4), // align = 16 bytes
    ...u32le(0),
    ...u32le(0),
    ...u32le(0x80000400), // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
    ...u32le(0), ...u32le(0), ...u32le(0),
  ];

  const mainCmd: number[] = [
    ...u32le(LC_MAIN),
    ...u32le(mainCmdSize),
    ...u64le(MACHO_TEXT_FILE_OFF), // entryoff relative to __TEXT
    ...u64le(0), // stacksize
  ];

  const symtabCmd: number[] = [
    ...u32le(LC_SYMTAB),
    ...u32le(symtabCmdSize),
    ...u32le(symOff),
    ...u32le(symCount),
    ...u32le(strOff),
    ...u32le(strtab.length),
  ];

  const totalSize = strOff + strtab.length;
  const out = new Uint8Array(totalSize);
  let cursor = 0;
  out.set(header, cursor); cursor += headerSize;
  out.set(pageZeroCmd, cursor); cursor += pagezeroCmdSize;
  out.set(textSegCmd, cursor); cursor += 72;
  out.set(textSect, cursor); cursor += 80;
  out.set(mainCmd, cursor); cursor += mainCmdSize;
  out.set(symtabCmd, cursor); cursor += symtabCmdSize;
  out.set(codeBytes, MACHO_TEXT_FILE_OFF);
  out.set(nlist, symOff);
  out.set(strtab, strOff);

  const check = inspectMachO64Executable(out);
  return {
    ok: check.valid,
    format: 'macho64',
    arch,
    bytes: out,
    byteLength: out.byteLength,
    entryPoint: MACHO_TEXT_VMADDR + MACHO_TEXT_FILE_OFF,
    entrySymbol: requestedEntry,
    linkedSymbols,
    skippedFunctions,
    diagnostics: [],
    note: `Linked unsigned macOS ${arch} Mach-O 64 executable (${out.byteLength} bytes, __PAGEZERO + R+X __TEXT, LC_MAIN -> ${requestedEntry}; Apple codesign required for OS execution).`,
  };
}

/**
 * Independent zero-dependency macOS Mach-O 64 executable validator.
 */
export function inspectMachO64Executable(bytes: Uint8Array): MachO64ExecutableInspection {
  const fail = (error: string): MachO64ExecutableInspection => ({
    valid: false,
    format: 'unknown',
    arch: 'unknown',
    fileType: 0,
    flags: 0,
    hasPageZero: false,
    entryOffset: 0,
    segments: [],
    symbolCount: 0,
    byteLength: bytes.length,
    error,
  });
  if (bytes.length < 32) return fail('Buffer shorter than 32-byte mach_header_64.');
  if (readU32le(bytes, 0) !== 0xfeedfacf) return fail('Invalid MH_MAGIC_64 header.');
  const cputype = readU32le(bytes, 4);
  const arch: NativeArch | 'unknown' =
    cputype === 0x01000007 ? 'x86-64' : cputype === 0x0100000c ? 'arm64' : 'unknown';
  const fileType = readU32le(bytes, 12);
  if (fileType !== 2) return fail(`Expected MH_EXECUTE (2), found filetype=${fileType}.`);
  const ncmds = readU32le(bytes, 16);
  const sizeOfCmds = readU32le(bytes, 20);
  const flags = readU32le(bytes, 24);
  if (32 + sizeOfCmds > bytes.length) return fail('Load commands exceed file bounds.');

  const segments: MachO64ExecutableInspection['segments'] = [];
  let hasPageZero = false;
  let entryOffset = 0;
  let hasMain = false;
  let symbolCount = 0;
  let cursor = 32;

  for (let i = 0; i < ncmds; i++) {
    if (cursor + 8 > bytes.length) return fail(`Load command ${i} truncated.`);
    const cmd = readU32le(bytes, cursor);
    const cmdsize = readU32le(bytes, cursor + 4);
    if (cmdsize < 8 || cursor + cmdsize > bytes.length) return fail(`Load command ${i} exceeds bounds.`);
    if (cmd === LC_SEGMENT_64 && cmdsize >= 72) {
      const name = readFixedAscii(bytes, cursor + 8, 16);
      const vmaddr = readU64le(bytes, cursor + 24);
      const vmsize = readU64le(bytes, cursor + 32);
      const fileoff = readU64le(bytes, cursor + 40);
      const filesize = readU64le(bytes, cursor + 48);
      const maxprot = readU32le(bytes, cursor + 56);
      const initprot = readU32le(bytes, cursor + 60);
      if (fileoff + filesize > bytes.length) return fail(`Segment "${name}" exceeds file bounds.`);
      if ((initprot & 2) !== 0 && (initprot & 4) !== 0) {
        return fail(`Segment "${name}" violates W^X (both VM_PROT_WRITE and VM_PROT_EXECUTE set).`);
      }
      if (name === '__PAGEZERO') hasPageZero = true;
      segments.push({ name, vmaddr, vmsize, fileoff, filesize, maxprot, initprot });
    } else if (cmd === LC_MAIN && cmdsize >= 24) {
      entryOffset = readU64le(bytes, cursor + 8);
      hasMain = true;
    } else if (cmd === LC_SYMTAB && cmdsize >= 24) {
      const symoff = readU32le(bytes, cursor + 8);
      symbolCount = readU32le(bytes, cursor + 12);
      const stroff = readU32le(bytes, cursor + 16);
      const strsize = readU32le(bytes, cursor + 20);
      if (symoff + symbolCount * 16 > bytes.length || stroff + strsize > bytes.length) {
        return fail('LC_SYMTAB tables exceed file bounds.');
      }
    }
    cursor += cmdsize;
  }

  if (!hasPageZero) return fail('Missing required __PAGEZERO segment.');
  if (!hasMain || entryOffset >= bytes.length) return fail('Missing or out-of-bounds LC_MAIN entryoff.');

  return {
    valid: arch !== 'unknown' && segments.length >= 2,
    format: 'macho64-exec',
    arch,
    fileType,
    flags,
    hasPageZero,
    entryOffset,
    segments,
    symbolCount,
    byteLength: bytes.length,
  };
}

/**
 * Unified internal static executable linker dispatcher supporting ELF64, PE32+,
 * and Mach-O 64 across x86-64 and ARM64.
 */
export function linkExecutable(
  vlir: VlirModule,
  options?: { format?: ExecutableFormat; entryName?: string; arch?: NativeArch }
): ExecutableLinkResult {
  const format: ExecutableFormat = options?.format ?? 'elf64';
  if (format === 'pe32+') return linkPe32PlusExecutable(vlir, options);
  if (format === 'macho64') return linkMachO64Executable(vlir, options);
  return { ...linkElf64Executable(vlir, options), format: 'elf64' };
}

