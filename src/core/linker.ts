/**
 * Valdevra Internal Static Linker Engine (ELF64, PE32+, Mach-O 64).
 * 100% Valdevra-owned, zero-dependency, browser-safe static linker.
 *
 * Links Valdevra-encoded x86-64 / ARM64 machine-code functions into standalone
 * executable images with strict R+X (non-W+X) code segments:
 * - Linux ELF64 `ET_EXEC` (`_start` -> SYS_exit)
 * - Windows PE32+ `.exe` (`.text` R+X, `.idata` KERNEL32.DLL!ExitProcess IAT, NX_COMPAT / DYNAMIC_BASE / HIGH_ENTROPY_VA)
 * - macOS Mach-O 64 `MH_EXECUTE` (`__PAGEZERO`, `__TEXT`, `LC_MAIN`, `LC_SYMTAB`)
 *
 * Security & Honesty Rules:
 * - Zero external linker (`ld`/`lld`/`link.exe`/`gcc`/`clang`) delegation.
 * - Strict W^X enforcement: code sections/segments are always R+X, never W+X.
 * - Full dynamic linking, Win32 WriteFile console I/O & Authenticode signing,
 *   Apple codesign signing, and PE/Mach-O multi-object relocation linking remain
 *   explicitly planned.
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
  importDirectoryRva: number;
  iatDirectoryRva: number;
  importedDlls: string[];
  importedFunctions: Array<{ dll: string; name: string; hint: number; iatRva: number }>;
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

// PE32+ Win64 ABI helper: __valdevra_write_str(edi=fd, rsi=ptr, edx=len)
// Calls KERNEL32.DLL!GetStdHandle(fd==2 ? -12 : -11) and WriteFile(h, ptr, len, &written, NULL).
// Patch offsets for call qword ptr [rip + disp32] immediates: GetStdHandle @ 0x1e, WriteFile @ 0x3b.
const WRITE_STR_PE32_X86_64: number[] = [
  0x56,                                         // 0x00: push rsi
  0x57,                                         // 0x01: push rdi
  0x41, 0x54,                                   // 0x02: push r12
  0x48, 0x83, 0xec, 0x30,                       // 0x04: sub rsp, 0x30 (32 shadow + lpOverlapped + DWORD written)
  0x49, 0x89, 0xf4,                             // 0x08: mov r12, rsi
  0x89, 0xd6,                                   // 0x0b: mov esi, edx
  0xb9, 0xf5, 0xff, 0xff, 0xff,                 // 0x0d: mov ecx, -11 (STD_OUTPUT_HANDLE)
  0x83, 0xff, 0x02,                             // 0x12: cmp edi, 2
  0x75, 0x05,                                   // 0x15: jne +5 (-> 0x1c)
  0xb9, 0xf4, 0xff, 0xff, 0xff,                 // 0x17: mov ecx, -12 (STD_ERROR_HANDLE)
  0xff, 0x15, 0x00, 0x00, 0x00, 0x00,           // 0x1c: call [rip + disp32] (GetStdHandle)
  0x48, 0x89, 0xc1,                             // 0x22: mov rcx, rax
  0x4c, 0x89, 0xe2,                             // 0x25: mov rdx, r12
  0x41, 0x89, 0xf0,                             // 0x28: mov r8d, esi
  0x4c, 0x8d, 0x4c, 0x24, 0x28,                 // 0x2b: lea r9, [rsp + 0x28]
  0x48, 0xc7, 0x44, 0x24, 0x20, 0, 0, 0, 0,     // 0x30: mov qword [rsp + 0x20], 0 (lpOverlapped = NULL)
  0xff, 0x15, 0x00, 0x00, 0x00, 0x00,           // 0x39: call [rip + disp32] (WriteFile)
  0x48, 0x83, 0xc4, 0x30,                       // 0x3f: add rsp, 0x30
  0x41, 0x5c,                                   // 0x43: pop r12
  0x5f,                                         // 0x45: pop rdi
  0x5e,                                         // 0x46: pop rsi
  0xc3,                                         // 0x47: ret
];
const WRITE_STR_PE32_X86_64_GETSTDHANDLE_PATCH = 0x1e;
const WRITE_STR_PE32_X86_64_WRITEFILE_PATCH = 0x3b;

// PE32+ ARM64 AAPCS64 helper: __valdevra_write_str(x0=fd, x1=ptr, x2=len)
// adrp/ldr x16 pairs patched at byte offsets 0x24 (GetStdHandle) and 0x40 (WriteFile).
const WRITE_STR_PE32_ARM64_WORDS: number[] = [
  0xa9bd7bfd, // 0x00: stp x29, x30, [sp, #-48]!
  0x910003fd, // 0x04: mov x29, sp
  0xa90153f3, // 0x08: stp x19, x20, [sp, #16]
  0xaa0103f3, // 0x0c: mov x19, x1
  0x2a0203f4, // 0x10: mov w20, w2
  0x7100081f, // 0x14: cmp w0, #2
  0x92800140, // 0x18: mov x0, #-11 (STD_OUTPUT_HANDLE)
  0x54000041, // 0x1c: b.ne +8 (-> 0x24)
  0x92800160, // 0x20: mov x0, #-12 (STD_ERROR_HANDLE)
  0x90000010, // 0x24: adrp x16, <GetStdHandle page>
  0xf9400210, // 0x28: ldr x16, [x16, #<GetStdHandle lo12>]
  0xd63f0200, // 0x2c: blr x16
  0xaa1303e1, // 0x30: mov x1, x19
  0x2a1403e2, // 0x34: mov w2, w20
  0x910083e3, // 0x38: add x3, sp, #32
  0xaa1f03e4, // 0x3c: mov x4, xzr
  0x90000010, // 0x40: adrp x16, <WriteFile page>
  0xf9400210, // 0x44: ldr x16, [x16, #<WriteFile lo12>]
  0xd63f0200, // 0x48: blr x16
  0xa94153f3, // 0x4c: ldp x19, x20, [sp, #16]
  0xa8c37bfd, // 0x50: ldp x29, x30, [sp], #48
  0xd65f03c0, // 0x54: ret
];
const WRITE_STR_PE32_ARM64_GETSTDHANDLE_OFF = 0x24;
const WRITE_STR_PE32_ARM64_WRITEFILE_OFF = 0x40;

const PRINT_I32_PE32_X86_64_PREFIX = PRINT_I32_X86_64.slice(0, -17);
const PRINT_I32_PE32_X86_64: number[] = [
  ...PRINT_I32_PE32_X86_64_PREFIX,
  0xbf, 0x01, 0x00, 0x00, 0x00, // mov edi, 1 (stdout)
  0xe8, 0x00, 0x00, 0x00, 0x00, // call __valdevra_write_str
  0x48, 0x89, 0xec,             // mov rsp, rbp
  0x5d,                         // pop rbp
  0xc3,                         // ret
];
const PRINT_I32_PE32_X86_64_CALL_PATCH = PRINT_I32_PE32_X86_64_PREFIX.length + 6;

const PRINT_I32_PE32_ARM64_PREFIX = PRINT_I32_ARM64_WORDS.slice(0, -4);
const PRINT_I32_PE32_ARM64_WORDS: number[] = [
  ...PRINT_I32_PE32_ARM64_PREFIX,
  0x94000000, // bl __valdevra_write_str
  0xa8c37bfd, // ldp x29, x30, [sp], #48
  0xd65f03c0, // ret
];
const PRINT_I32_PE32_ARM64_CALL_PATCH = PRINT_I32_PE32_ARM64_PREFIX.length * 4;

// PE32+ Win64 ABI helper: __valdevra_read_byte() -> eax = 0..255 or -1 on EOF/error
// Calls KERNEL32.DLL!GetStdHandle(-10) and ReadFile(h, &ch, 1, &nRead, NULL).
const READ_BYTE_PE32_X86_64: number[] = [
  0x48, 0x83, 0xec, 0x38,                       // 0x00: sub rsp, 0x38
  0xb9, 0xf6, 0xff, 0xff, 0xff,                 // 0x04: mov ecx, -10 (STD_INPUT_HANDLE)
  0xff, 0x15, 0x00, 0x00, 0x00, 0x00,           // 0x09: call [rip + disp32] (GetStdHandle)
  0x48, 0x89, 0xc1,                             // 0x0f: mov rcx, rax
  0x48, 0x8d, 0x54, 0x24, 0x2c,                 // 0x12: lea rdx, [rsp + 0x2c]
  0x41, 0xb8, 0x01, 0x00, 0x00, 0x00,           // 0x17: mov r8d, 1
  0x4c, 0x8d, 0x4c, 0x24, 0x28,                 // 0x1d: lea r9, [rsp + 0x28]
  0xc7, 0x44, 0x24, 0x28, 0, 0, 0, 0,           // 0x22: mov dword [rsp + 0x28], 0
  0x48, 0xc7, 0x44, 0x24, 0x20, 0, 0, 0, 0,     // 0x2a: mov qword [rsp + 0x20], 0
  0xff, 0x15, 0x00, 0x00, 0x00, 0x00,           // 0x33: call [rip + disp32] (ReadFile)
  0x85, 0xc0,                                   // 0x39: test eax, eax
  0x74, 0x11,                                   // 0x3b: jz .eof (+0x11 -> 0x4e)
  0x83, 0x7c, 0x24, 0x28, 0x01,                 // 0x3d: cmp dword [rsp + 0x28], 1
  0x75, 0x0a,                                   // 0x42: jne .eof (+0x0a -> 0x4e)
  0x0f, 0xb6, 0x44, 0x24, 0x2c,                 // 0x44: movzx eax, byte [rsp + 0x2c]
  0x48, 0x83, 0xc4, 0x38,                       // 0x49: add rsp, 0x38
  0xc3,                                         // 0x4d: ret
  0xb8, 0xff, 0xff, 0xff, 0xff,                 // 0x4e: .eof: mov eax, -1
  0x48, 0x83, 0xc4, 0x38,                       // 0x53: add rsp, 0x38
  0xc3,                                         // 0x57: ret
];
const READ_BYTE_PE32_X86_64_GETSTDHANDLE_PATCH = 0x0b;
const READ_BYTE_PE32_X86_64_READFILE_PATCH = 0x35;

const READ_BYTE_PE32_ARM64_WORDS: number[] = [
  0xa9bd7bfd, // 0x00: stp x29, x30, [sp, #-48]!
  0x910003fd, // 0x04: mov x29, sp
  0xb90023ff, // 0x08: str wzr, [sp, #32]
  0x92800120, // 0x0c: mov x0, #-10 (STD_INPUT_HANDLE)
  0x90000010, // 0x10: adrp x16, <GetStdHandle page>
  0xf9400210, // 0x14: ldr x16, [x16, #<GetStdHandle lo12>]
  0xd63f0200, // 0x18: blr x16
  0x910093e1, // 0x1c: add x1, sp, #36
  0x52800022, // 0x20: mov w2, #1
  0x910083e3, // 0x24: add x3, sp, #32
  0xaa1f03e4, // 0x28: mov x4, xzr
  0x90000010, // 0x2c: adrp x16, <ReadFile page>
  0xf9400210, // 0x30: ldr x16, [x16, #<ReadFile lo12>]
  0xd63f0200, // 0x34: blr x16
  0x340000c0, // 0x38: cbz w0, .eof (+6 -> 0x50)
  0xb94023e9, // 0x3c: ldr w9, [sp, #32]
  0x7100053f, // 0x40: cmp w9, #1
  0x54000061, // 0x44: b.ne .eof (+3 -> 0x50)
  0x394093e0, // 0x48: ldrb w0, [sp, #36]
  0x14000002, // 0x4c: b .ret (+2 -> 0x54)
  0x12800000, // 0x50: .eof: mov w0, #-1
  0xa8c37bfd, // 0x54: .ret: ldp x29, x30, [sp], #48
  0xd65f03c0, // 0x58: ret
];
const READ_BYTE_PE32_ARM64_GETSTDHANDLE_OFF = 0x10;
const READ_BYTE_PE32_ARM64_READFILE_OFF = 0x2c;

const READ_I32_PE32_X86_64: number[] = [
  0x55,                                         // 0x00: push rbp
  0x48, 0x89, 0xe5,                             // 0x01: mov rbp, rsp
  0x48, 0x83, 0xec, 0x10,                       // 0x04: sub rsp, 16
  0xc7, 0x45, 0xf8, 0x00, 0x00, 0x00, 0x00,     // 0x08: mov dword [rbp-8], 0
  0xc7, 0x45, 0xf4, 0x00, 0x00, 0x00, 0x00,     // 0x0f: mov dword [rbp-12], 0
  0xe8, 0x00, 0x00, 0x00, 0x00,                 // 0x16: .skip_ws: call __valdevra_read_byte
  0x85, 0xc0,                                   // 0x1b: test eax, eax
  0x78, 0x36,                                   // 0x1d: js .done (0x1f + 0x36 = 0x55)
  0x83, 0xf8, 0x20,                             // 0x1f: cmp eax, 0x20
  0x7e, 0xf2,                                   // 0x22: jle .skip_ws (0x24 - 14 = 0x16)
  0x83, 0xf8, 0x2d,                             // 0x24: cmp eax, '-'
  0x74, 0x07,                                   // 0x27: je .is_neg (0x29 + 7 = 0x30)
  0x83, 0xf8, 0x2b,                             // 0x29: cmp eax, '+'
  0x74, 0x09,                                   // 0x2c: je .read_digit (0x2e + 9 = 0x37)
  0xeb, 0x10,                                   // 0x2e: jmp .digit_check (0x30 + 0x10 = 0x40)
  0xc7, 0x45, 0xf4, 0x01, 0x00, 0x00, 0x00,     // 0x30: .is_neg: mov dword [rbp-12], 1
  0xe8, 0x00, 0x00, 0x00, 0x00,                 // 0x37: .read_digit: call __valdevra_read_byte
  0x85, 0xc0,                                   // 0x3c: test eax, eax
  0x78, 0x15,                                   // 0x3e: js .done (0x40 + 0x15 = 0x55)
  0x83, 0xe8, 0x30,                             // 0x40: .digit_check: sub eax, '0'
  0x83, 0xf8, 0x09,                             // 0x43: cmp eax, 9
  0x77, 0x0d,                                   // 0x46: ja .done (0x48 + 0x0d = 0x55)
  0x8b, 0x4d, 0xf8,                             // 0x48: mov ecx, [rbp-8]
  0x6b, 0xc9, 0x0a,                             // 0x4b: imul ecx, ecx, 10
  0x01, 0xc1,                                   // 0x4e: add ecx, eax
  0x89, 0x4d, 0xf8,                             // 0x50: mov [rbp-8], ecx
  0xeb, 0xe2,                                   // 0x53: jmp .read_digit (0x55 - 30 = 0x37)
  0x8b, 0x45, 0xf8,                             // 0x55: .done: mov eax, [rbp-8]
  0x83, 0x7d, 0xf4, 0x00,                       // 0x58: cmp dword [rbp-12], 0
  0x74, 0x02,                                   // 0x5c: je .ret (0x5e + 2 = 0x60)
  0xf7, 0xd8,                                   // 0x5e: neg eax
  0x48, 0x89, 0xec,                             // 0x60: .ret: mov rsp, rbp
  0x5d,                                         // 0x63: pop rbp
  0xc3,                                         // 0x64: ret
];
const READ_I32_PE32_X86_64_CALL1_PATCH = 0x17;
const READ_I32_PE32_X86_64_CALL2_PATCH = 0x38;

const READ_I32_PE32_ARM64_WORDS: number[] = [
  0xa9bd7bfd, // 0:  stp x29, x30, [sp, #-48]!
  0x910003fd, // 1:  mov x29, sp
  0xa90153f3, // 2:  stp x19, x20, [sp, #16]
  0xf90013f5, // 3:  str x21, [sp, #32]
  0x52800013, // 4:  mov w19, #0 (acc)
  0x52800014, // 5:  mov w20, #0 (neg)
  0x52800155, // 6:  mov w21, #10
  0x94000000, // 7:  .skip_ws: bl __valdevra_read_byte
  0x37f80200, // 8:  tbnz w0, #31, .done (+16 -> 24)
  0x7100801f, // 9:  cmp w0, #0x20
  0x54ffffad, // 10: b.le .skip_ws (-3 -> 7)
  0x7100b41f, // 11: cmp w0, #0x2d ('-')
  0x54000080, // 12: b.eq .is_neg (+4 -> 16)
  0x7100ac1f, // 13: cmp w0, #0x2b ('+')
  0x54000060, // 14: b.eq .read_digit (+3 -> 17)
  0x14000004, // 15: b .digit_check (+4 -> 19)
  0x52800034, // 16: .is_neg: mov w20, #1
  0x94000000, // 17: .read_digit: bl __valdevra_read_byte
  0x37f800c0, // 18: tbnz w0, #31, .done (+6 -> 24)
  0x5100c009, // 19: .digit_check: sub w9, w0, #0x30
  0x7100253f, // 20: cmp w9, #9
  0x54000068, // 21: b.hi .done (+3 -> 24)
  0x1b152673, // 22: madd w19, w19, w21, w9
  0x17fffffa, // 23: b .read_digit (-6 -> 17)
  0x34000054, // 24: .done: cbz w20, +2 (-> 26)
  0x4b1303f3, // 25: sub w19, wzr, w19
  0x2a1303e0, // 26: mov w0, w19
  0xf94013f5, // 27: ldr x21, [sp, #32]
  0xa94153f3, // 28: ldp x19, x20, [sp, #16]
  0xa8c37bfd, // 29: ldp x29, x30, [sp], #48
  0xd65f03c0, // 30: ret
];
const READ_I32_PE32_ARM64_CALL1_PATCH = 7 * 4;
const READ_I32_PE32_ARM64_CALL2_PATCH = 17 * 4;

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
      needsConsoleIo: boolean;
      needsReadIo: boolean;
      peWriteStrOff: number;
      peReadByteOff: number;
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
    const encoded =
      arch === 'arm64'
        ? encodeArm64FunctionWithRelocs(fn, targetAbi)
        : encodeX86_64FunctionWithRelocs(fn, targetAbi);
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
  const needsDirectWriteStr = encodedList.some((f) =>
    f.relocations.some((r) => r.symbol === '__valdevra_write_str')
  );
  const needsPeWriteStr = targetAbi === 'pe32+' && (needsDirectWriteStr || needsPrintI32);
  const needsPeReadByte = targetAbi === 'pe32+' && needsReadI32;
  const needsRodata =
    (vlir.strings?.length ?? 0) > 0 ||
    encodedList.some((f) => f.relocations.some((r) => r.symbol.startsWith('__str:')));
  if (targetAbi === 'macho64' && (needsPrintI32 || needsReadI32 || needsRodata)) {
    return {
      ok: false,
      skippedFunctions,
      diagnostics: [
        {
          code: 'LNK-005',
          severity: 'error',
          category: 'compatibility',
          message: 'Target "macho64" does not yet support macOS libSystem stdio .rodata intrinsics.',
          explanation: 'Use --format elf64 on Linux or --format pe32+ on Windows for zero-libc console I/O.',
        },
      ],
    };
  }

  const trampolineSize = targetAbi === 'pe32+' ? 32 : 16;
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

  // Append Valdevra zero-libc runtime helpers only if referenced
  let peWriteStrOff = -1;
  if (needsPeWriteStr) {
    const helperOff = alignTo(codeBytes.length, 16);
    while (codeBytes.length < helperOff) {
      if (arch === 'arm64') codeBytes.push(...u32le(0xd503201f));
      else codeBytes.push(0x90);
    }
    const helperBytes: number[] = [];
    if (arch === 'arm64') {
      for (const w of WRITE_STR_PE32_ARM64_WORDS) helperBytes.push(...u32le(w));
    } else {
      helperBytes.push(...WRITE_STR_PE32_X86_64);
    }
    peWriteStrOff = helperOff;
    symbolOffsets.set('__valdevra_write_str', helperOff);
    codeBytes.push(...helperBytes);
    linkedSymbols.push({ name: '__valdevra_write_str', vaddr: baseVaddr + helperOff, size: helperBytes.length });
  }
  if (needsPrintI32) {
    const helperOff = alignTo(codeBytes.length, 16);
    while (codeBytes.length < helperOff) {
      if (arch === 'arm64') codeBytes.push(...u32le(0xd503201f));
      else codeBytes.push(0x90);
    }
    const helperBytes: number[] = [];
    if (targetAbi === 'pe32+') {
      if (arch === 'arm64') {
        for (const w of PRINT_I32_PE32_ARM64_WORDS) helperBytes.push(...u32le(w));
        pendingRelocs.push({
          caller: '__valdevra_print_i32',
          patchOff: helperOff + PRINT_I32_PE32_ARM64_CALL_PATCH,
          reloc: {
            offset: PRINT_I32_PE32_ARM64_CALL_PATCH,
            symbol: '__valdevra_write_str',
            kind: 'arm64-call26',
            addend: 0,
          },
        });
      } else {
        helperBytes.push(...PRINT_I32_PE32_X86_64);
        pendingRelocs.push({
          caller: '__valdevra_print_i32',
          patchOff: helperOff + PRINT_I32_PE32_X86_64_CALL_PATCH,
          reloc: {
            offset: PRINT_I32_PE32_X86_64_CALL_PATCH,
            symbol: '__valdevra_write_str',
            kind: 'x86_64-pc32',
            addend: -4,
          },
        });
      }
    } else if (arch === 'arm64') {
      for (const w of PRINT_I32_ARM64_WORDS) helperBytes.push(...u32le(w));
    } else {
      helperBytes.push(...PRINT_I32_X86_64);
    }
    symbolOffsets.set('__valdevra_print_i32', helperOff);
    codeBytes.push(...helperBytes);
    linkedSymbols.push({ name: '__valdevra_print_i32', vaddr: baseVaddr + helperOff, size: helperBytes.length });
  }
  let peReadByteOff = -1;
  if (needsPeReadByte) {
    const helperOff = alignTo(codeBytes.length, 16);
    while (codeBytes.length < helperOff) {
      if (arch === 'arm64') codeBytes.push(...u32le(0xd503201f));
      else codeBytes.push(0x90);
    }
    const helperBytes: number[] = [];
    if (arch === 'arm64') {
      for (const w of READ_BYTE_PE32_ARM64_WORDS) helperBytes.push(...u32le(w));
    } else {
      helperBytes.push(...READ_BYTE_PE32_X86_64);
    }
    peReadByteOff = helperOff;
    symbolOffsets.set('__valdevra_read_byte', helperOff);
    codeBytes.push(...helperBytes);
    linkedSymbols.push({ name: '__valdevra_read_byte', vaddr: baseVaddr + helperOff, size: helperBytes.length });
  }
  if (needsReadI32) {
    const helperOff = alignTo(codeBytes.length, 16);
    while (codeBytes.length < helperOff) {
      if (arch === 'arm64') codeBytes.push(...u32le(0xd503201f));
      else codeBytes.push(0x90);
    }
    const helperBytes: number[] = [];
    if (targetAbi === 'pe32+') {
      if (arch === 'arm64') {
        for (const w of READ_I32_PE32_ARM64_WORDS) helperBytes.push(...u32le(w));
        for (const patch of [READ_I32_PE32_ARM64_CALL1_PATCH, READ_I32_PE32_ARM64_CALL2_PATCH]) {
          pendingRelocs.push({
            caller: '__valdevra_read_i32',
            patchOff: helperOff + patch,
            reloc: { offset: patch, symbol: '__valdevra_read_byte', kind: 'arm64-call26', addend: 0 },
          });
        }
      } else {
        helperBytes.push(...READ_I32_PE32_X86_64);
        for (const patch of [READ_I32_PE32_X86_64_CALL1_PATCH, READ_I32_PE32_X86_64_CALL2_PATCH]) {
          pendingRelocs.push({
            caller: '__valdevra_read_i32',
            patchOff: helperOff + patch,
            reloc: { offset: patch, symbol: '__valdevra_read_byte', kind: 'x86_64-pc32', addend: -4 },
          });
        }
      }
    } else if (arch === 'arm64') {
      for (const w of READ_I32_ARM64_WORDS) helperBytes.push(...u32le(w));
    } else {
      helperBytes.push(...READ_I32_X86_64);
    }
    symbolOffsets.set('__valdevra_read_i32', helperOff);
    codeBytes.push(...helperBytes);
    linkedSymbols.push({ name: '__valdevra_read_i32', vaddr: baseVaddr + helperOff, size: helperBytes.length });
  }

  // Pack read-only .rodata strings (page-aligned after .text for strict R-only separation)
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
  const rodataVaddr =
    rodataBytes.length > 0
      ? targetAbi === 'pe32+'
        ? baseVaddr + alignTo(codeBytes.length, PE_SECTION_ALIGN)
        : BASE_VADDR + rodataFileOff
      : 0;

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

  return {
    ok: true,
    codeBytes,
    rodataBytes,
    rodataFileOff,
    entryOffset,
    linkedSymbols,
    skippedFunctions,
    needsConsoleIo: needsPeWriteStr,
    needsReadIo: needsPeReadByte,
    peWriteStrOff,
    peReadByteOff,
  };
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
const PE_SCN_CNT_INITIALIZED_DATA = 0x00000040;

/**
 * Builds a deterministic read-only `.idata` section importing `KERNEL32.DLL!ExitProcess`
 * and (when console I/O is referenced) `GetStdHandle` + `WriteFile`.
 */
function buildPe32PlusIdata(
  idataRva: number,
  includeWriteIo: boolean,
  includeReadIo: boolean
): {
  bytes: Uint8Array;
  importDirRva: number;
  importDirSize: number;
  iatRva: number;
  iatSize: number;
  exitProcessIatRva: number;
  getStdHandleIatRva: number;
  writeFileIatRva: number;
  readFileIatRva: number;
} {
  const fnNames: string[] = ['ExitProcess'];
  if (includeWriteIo || includeReadIo) fnNames.push('GetStdHandle');
  if (includeWriteIo) fnNames.push('WriteFile');
  if (includeReadIo) fnNames.push('ReadFile');
  const slotCount = fnNames.length + 1; // +1 null terminator thunk
  const iltOff = 0x28;
  const iatOff = iltOff + slotCount * 8;
  let cursor = iatOff + slotCount * 8;
  const hintNameOffs: number[] = [];
  for (const name of fnNames) {
    hintNameOffs.push(cursor);
    cursor += alignTo(2 + name.length + 1, 2);
  }
  const dllName = 'KERNEL32.DLL';
  const dllNameOff = cursor;
  cursor += alignTo(dllName.length + 1, 8);
  const idata = new Uint8Array(cursor);

  // IMAGE_IMPORT_DESCRIPTOR for KERNEL32.DLL
  idata.set(u32le(idataRva + iltOff), 0x00); // OriginalFirstThunk (ILT)
  idata.set(u32le(0), 0x04); // TimeDateStamp
  idata.set(u32le(0), 0x08); // ForwarderChain
  idata.set(u32le(idataRva + dllNameOff), 0x0c); // Name
  idata.set(u32le(idataRva + iatOff), 0x10); // FirstThunk (IAT)
  // 0x14..0x27 remain zero (null terminator descriptor)

  for (let i = 0; i < fnNames.length; i++) {
    const hnOff = hintNameOffs[i];
    const hnRva = u64le(idataRva + hnOff);
    idata.set(hnRva, iltOff + i * 8);
    idata.set(hnRva, iatOff + i * 8);
    idata.set(u16le(0), hnOff);
    idata.set(cStringBytes(fnNames[i]), hnOff + 2);
  }
  idata.set(cStringBytes(dllName), dllNameOff);

  const iatRva = idataRva + iatOff;
  const rvaOf = (name: string) => {
    const idx = fnNames.indexOf(name);
    return idx >= 0 ? iatRva + idx * 8 : 0;
  };
  return {
    bytes: idata,
    importDirRva: idataRva,
    importDirSize: 40,
    iatRva,
    iatSize: slotCount * 8,
    exitProcessIatRva: rvaOf('ExitProcess'),
    getStdHandleIatRva: rvaOf('GetStdHandle'),
    writeFileIatRva: rvaOf('WriteFile'),
    readFileIatRva: rvaOf('ReadFile'),
  };
}

function patchArm64AdrpLdr(codeBytes: number[], patchOff: number, pcAddr: number, targetAddr: number): void {
  const pcPage = Math.floor(pcAddr / 4096) * 4096;
  const targetPage = Math.floor(targetAddr / 4096) * 4096;
  const pageDelta = (targetPage - pcPage) / 4096;
  const immlo = pageDelta & 0x3;
  const immhi = (pageDelta >> 2) & 0x7ffff;
  const adrpInsn = (0x90000010 | (immlo << 29) | (immhi << 5)) >>> 0;
  const ldrImm12 = (targetAddr & 0xfff) >>> 3;
  const ldrInsn = (0xf9400210 | (ldrImm12 << 10)) >>> 0;
  const aBytes = u32le(adrpInsn);
  const lBytes = u32le(ldrInsn);
  for (let i = 0; i < 4; i++) {
    codeBytes[patchOff + i] = aBytes[i];
    codeBytes[patchOff + 4 + i] = lBytes[i];
  }
}

/**
 * Statically links a VLIR v1.0 module into a structurally valid Windows PE32+
 * console executable (`.exe`) for `x86-64` or `arm64` with strict W^X/DEP flags,
 * optional R-only `.rodata` string section, and `.idata` importing
 * `KERNEL32.DLL!ExitProcess` plus `GetStdHandle`/`WriteFile` for console output.
 *
 * Honesty note: unsigned dev image; Win32 `ReadFile` stdin and Authenticode
 * signing remain planned.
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

  const {
    codeBytes,
    rodataBytes,
    entryOffset,
    linkedSymbols,
    skippedFunctions,
    needsConsoleIo,
    needsReadIo,
    peWriteStrOff,
    peReadByteOff,
  } = prepared;
  const hasRodata = rodataBytes.length > 0;
  const rawTextSize = alignTo(codeBytes.length, PE_FILE_ALIGN);
  const rodataRva = hasRodata ? PE_TEXT_RVA + alignTo(codeBytes.length, PE_SECTION_ALIGN) : 0;
  const rodataFileOff = hasRodata ? PE_TEXT_FILE_OFF + rawTextSize : 0;
  const rawRodataSize = hasRodata ? alignTo(rodataBytes.length, PE_FILE_ALIGN) : 0;
  const idataRva = hasRodata
    ? rodataRva + alignTo(rodataBytes.length, PE_SECTION_ALIGN)
    : PE_TEXT_RVA + alignTo(codeBytes.length, PE_SECTION_ALIGN);
  const idataFileOff = hasRodata ? rodataFileOff + rawRodataSize : PE_TEXT_FILE_OFF + rawTextSize;
  const idata = buildPe32PlusIdata(idataRva, needsConsoleIo, needsReadIo);
  const rawIdataSize = alignTo(idata.bytes.length, PE_FILE_ALIGN);

  // Patch __valdevra_write_str IAT calls for Win32 GetStdHandle & WriteFile
  if (needsConsoleIo && peWriteStrOff >= 0) {
    if (arch === 'arm64') {
      patchArm64AdrpLdr(
        codeBytes,
        peWriteStrOff + WRITE_STR_PE32_ARM64_GETSTDHANDLE_OFF,
        PE_IMAGE_BASE + PE_TEXT_RVA + peWriteStrOff + WRITE_STR_PE32_ARM64_GETSTDHANDLE_OFF,
        PE_IMAGE_BASE + idata.getStdHandleIatRva
      );
      patchArm64AdrpLdr(
        codeBytes,
        peWriteStrOff + WRITE_STR_PE32_ARM64_WRITEFILE_OFF,
        PE_IMAGE_BASE + PE_TEXT_RVA + peWriteStrOff + WRITE_STR_PE32_ARM64_WRITEFILE_OFF,
        PE_IMAGE_BASE + idata.writeFileIatRva
      );
    } else {
      const gshDisp = (idata.getStdHandleIatRva - (PE_TEXT_RVA + peWriteStrOff + WRITE_STR_PE32_X86_64_GETSTDHANDLE_PATCH + 4)) | 0;
      const wfDisp = (idata.writeFileIatRva - (PE_TEXT_RVA + peWriteStrOff + WRITE_STR_PE32_X86_64_WRITEFILE_PATCH + 4)) | 0;
      const gshBytes = u32le(gshDisp);
      const wfBytes = u32le(wfDisp);
      for (let i = 0; i < 4; i++) {
        codeBytes[peWriteStrOff + WRITE_STR_PE32_X86_64_GETSTDHANDLE_PATCH + i] = gshBytes[i];
        codeBytes[peWriteStrOff + WRITE_STR_PE32_X86_64_WRITEFILE_PATCH + i] = wfBytes[i];
      }
    }
  }

  // Patch __valdevra_read_byte IAT calls for Win32 GetStdHandle & ReadFile
  if (needsReadIo && peReadByteOff >= 0) {
    if (arch === 'arm64') {
      patchArm64AdrpLdr(
        codeBytes,
        peReadByteOff + READ_BYTE_PE32_ARM64_GETSTDHANDLE_OFF,
        PE_IMAGE_BASE + PE_TEXT_RVA + peReadByteOff + READ_BYTE_PE32_ARM64_GETSTDHANDLE_OFF,
        PE_IMAGE_BASE + idata.getStdHandleIatRva
      );
      patchArm64AdrpLdr(
        codeBytes,
        peReadByteOff + READ_BYTE_PE32_ARM64_READFILE_OFF,
        PE_IMAGE_BASE + PE_TEXT_RVA + peReadByteOff + READ_BYTE_PE32_ARM64_READFILE_OFF,
        PE_IMAGE_BASE + idata.readFileIatRva
      );
    } else {
      const gshDisp = (idata.getStdHandleIatRva - (PE_TEXT_RVA + peReadByteOff + READ_BYTE_PE32_X86_64_GETSTDHANDLE_PATCH + 4)) | 0;
      const rfDisp = (idata.readFileIatRva - (PE_TEXT_RVA + peReadByteOff + READ_BYTE_PE32_X86_64_READFILE_PATCH + 4)) | 0;
      const gshBytes = u32le(gshDisp);
      const rfBytes = u32le(rfDisp);
      for (let i = 0; i < 4; i++) {
        codeBytes[peReadByteOff + READ_BYTE_PE32_X86_64_GETSTDHANDLE_PATCH + i] = gshBytes[i];
        codeBytes[peReadByteOff + READ_BYTE_PE32_X86_64_READFILE_PATCH + i] = rfBytes[i];
      }
    }
  }

  let trampoline: number[];
  if (arch === 'arm64') {
    // AArch64 PE32+ _start (28 bytes, fits in 32-byte slot):
    //   stp x29, x30, [sp, #-16]!
    //   mov x29, sp
    //   bl <entry>
    //   adrp x16, <iat_page>
    //   ldr x16, [x16, #<iat_lo12>]
    //   blr x16                       ; w0/x0 holds entry exit code
    //   brk #0
    const imm26 = ((entryOffset - 8) >>> 2) & 0x03ffffff;
    trampoline = [
      ...u32le(0xa9bf7bfd),
      ...u32le(0x910003fd),
      ...u32le((0x94000000 | imm26) >>> 0),
      ...u32le(0x90000010),
      ...u32le(0xf9400210),
      ...u32le(0xd63f0200),
      ...u32le(0xd4200000),
      ...u32le(0xd503201f),
    ];
    for (let i = 0; i < trampoline.length; i++) codeBytes[i] = trampoline[i];
    patchArm64AdrpLdr(codeBytes, 12, PE_IMAGE_BASE + PE_TEXT_RVA + 12, PE_IMAGE_BASE + idata.exitProcessIatRva);
  } else {
    // x86-64 PE32+ _start (18 bytes, fits in 32-byte slot):
    //   sub rsp, 40                   ; 16-byte align + 32-byte Win64 shadow space
    //   call rel32 <entry>
    //   mov ecx, eax                  ; uExitCode
    //   call qword ptr [rip + disp32] ; KERNEL32.DLL!ExitProcess
    //   int3
    const callEntryRel32 = (entryOffset - (4 + 5)) | 0;
    const callExitRel32 = (idata.exitProcessIatRva - (PE_TEXT_RVA + 17)) | 0;
    trampoline = [
      0x48, 0x83, 0xec, 0x28,
      0xe8, ...u32le(callEntryRel32),
      0x89, 0xc1,
      0xff, 0x15, ...u32le(callExitRel32),
      0xcc,
    ];
    for (let i = 0; i < trampoline.length; i++) codeBytes[i] = trampoline[i];
  }

  const dosStub = new Uint8Array(0x80);
  dosStub[0] = 0x4d; // 'M'
  dosStub[1] = 0x5a; // 'Z'
  // e_lfanew at 0x3c -> 0x80
  dosStub.set(u32le(0x80), 0x3c);

  const peSig = [0x50, 0x45, 0x00, 0x00]; // 'PE\0\0'
  const machine = arch === 'arm64' ? PE_MACHINE_ARM64 : PE_MACHINE_AMD64;
  const numSections = hasRodata ? 3 : 2;
  const coffHeader: number[] = [
    ...u16le(machine),
    ...u16le(numSections),
    ...u32le(0), // TimeDateStamp (deterministic 0)
    ...u32le(0), // PointerToSymbolTable
    ...u32le(0), // NumberOfSymbols
    ...u16le(240), // SizeOfOptionalHeader (PE32+ with 16 data directories)
    ...u16le(0x0022), // IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE
  ];

  const sizeOfImage = idataRva + alignTo(idata.bytes.length, PE_SECTION_ALIGN);
  const dllCharacteristics = 0x8160; // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE

  const dataDirectories = new Array<number>(16 * 8).fill(0);
  // DataDirectory[1] = IMAGE_DIRECTORY_ENTRY_IMPORT
  const impDirBytes = [...u32le(idata.importDirRva), ...u32le(idata.importDirSize)];
  for (let i = 0; i < impDirBytes.length; i++) dataDirectories[1 * 8 + i] = impDirBytes[i];
  // DataDirectory[12] = IMAGE_DIRECTORY_ENTRY_IAT
  const iatDirBytes = [...u32le(idata.iatRva), ...u32le(idata.iatSize)];
  for (let i = 0; i < iatDirBytes.length; i++) dataDirectories[12 * 8 + i] = iatDirBytes[i];

  const optHeader: number[] = [
    ...u16le(PE_OPT_MAGIC_PE32_PLUS),
    1, 0, // Linker version 1.0 (Valdevra)
    ...u32le(rawTextSize), // SizeOfCode
    ...u32le(rawRodataSize + rawIdataSize), // SizeOfInitializedData (.rodata + .idata)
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
    ...dataDirectories,
  ];

  const textSectionHeader: number[] = [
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

  const rodataSectionHeader: number[] = [
    ...padFixed('.rodata', 8),
    ...u32le(rodataBytes.length),
    ...u32le(rodataRva),
    ...u32le(rawRodataSize),
    ...u32le(rodataFileOff),
    ...u32le(0),
    ...u32le(0),
    ...u16le(0),
    ...u16le(0),
    ...u32le(PE_SCN_CNT_INITIALIZED_DATA | PE_SCN_MEM_READ), // R-only (no MEM_EXECUTE, no MEM_WRITE)
  ];

  const idataSectionHeader: number[] = [
    ...padFixed('.idata', 8),
    ...u32le(idata.bytes.length), // VirtualSize
    ...u32le(idataRva), // VirtualAddress
    ...u32le(rawIdataSize), // SizeOfRawData
    ...u32le(idataFileOff), // PointerToRawData
    ...u32le(0), // PointerToRelocations
    ...u32le(0), // PointerToLinenumbers
    ...u16le(0), // NumberOfRelocations
    ...u16le(0), // NumberOfLinenumbers
    ...u32le(PE_SCN_CNT_INITIALIZED_DATA | PE_SCN_MEM_READ), // R-only (no MEM_EXECUTE)
  ];

  const totalSize = idataFileOff + rawIdataSize;
  const out = new Uint8Array(totalSize);
  out.set(dosStub, 0);
  out.set(peSig, 0x80);
  out.set(coffHeader, 0x84);
  out.set(optHeader, 0x98);
  out.set(textSectionHeader, 0x98 + 240);
  if (hasRodata) {
    out.set(rodataSectionHeader, 0x98 + 240 + 40);
    out.set(idataSectionHeader, 0x98 + 240 + 80);
  } else {
    out.set(idataSectionHeader, 0x98 + 240 + 40);
  }
  out.set(codeBytes, PE_TEXT_FILE_OFF);
  if (hasRodata) out.set(rodataBytes, rodataFileOff);
  out.set(idata.bytes, idataFileOff);

  const check = inspectPe32PlusExecutable(out);
  const importList = ['ExitProcess'];
  if (needsConsoleIo || needsReadIo) importList.push('GetStdHandle');
  if (needsConsoleIo) importList.push('WriteFile');
  if (needsReadIo) importList.push('ReadFile');
  const importsLabel = `KERNEL32.DLL!${importList.join(', ')} IAT`;
  const sectionsLabel = hasRodata ? '.text R+X/DEP, .rodata R, .idata R' : '.text R+X/DEP, .idata R';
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
    note: `Linked unsigned Windows ${arch} PE32+ executable (${out.byteLength} bytes, ${sectionsLabel}, ${importsLabel}; Authenticode signing planned).`,
  };
}

function peRvaToFileOffset(
  rva: number,
  sections: Pe32PlusExecutableInspection['sections']
): number {
  for (const s of sections) {
    const span = Math.max(s.virtualSize, s.rawSize);
    if (rva >= s.virtualAddress && rva < s.virtualAddress + span) {
      const delta = rva - s.virtualAddress;
      if (delta >= s.rawSize) return -1;
      return s.rawOffset + delta;
    }
  }
  return -1;
}

function readCStringBounded(bytes: Uint8Array, startOff: number, maxLen = 256): string | null {
  if (startOff < 0 || startOff >= bytes.length) return null;
  const limit = Math.min(bytes.length, startOff + maxLen);
  let end = startOff;
  while (end < limit && bytes[end] !== 0) end++;
  if (end === limit) return null;
  let str = '';
  for (let i = startOff; i < end; i++) str += String.fromCharCode(bytes[i]);
  return str;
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
    importDirectoryRva: 0,
    iatDirectoryRva: 0,
    importedDlls: [],
    importedFunctions: [],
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
  const numRvaAndSizes = readU32le(bytes, optOff + 108);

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

  const importDirectoryRva = numRvaAndSizes > 1 && optSize >= 128 ? readU32le(bytes, optOff + 112 + 8) : 0;
  const importDirectorySize = numRvaAndSizes > 1 && optSize >= 128 ? readU32le(bytes, optOff + 112 + 12) : 0;
  const iatDirectoryRva = numRvaAndSizes > 12 && optSize >= 216 ? readU32le(bytes, optOff + 112 + 12 * 8) : 0;
  const iatDirectorySize = numRvaAndSizes > 12 && optSize >= 216 ? readU32le(bytes, optOff + 112 + 12 * 8 + 4) : 0;

  if (iatDirectoryRva !== 0) {
    const iatOff = peRvaToFileOffset(iatDirectoryRva, sections);
    if (iatOff < 0 || iatOff + iatDirectorySize > bytes.length) {
      return fail(`IAT directory RVA 0x${iatDirectoryRva.toString(16)} is out of bounds.`);
    }
  }

  const importedDlls: string[] = [];
  const importedFunctions: Pe32PlusExecutableInspection['importedFunctions'] = [];
  if (importDirectoryRva !== 0) {
    const impOff = peRvaToFileOffset(importDirectoryRva, sections);
    if (impOff < 0 || (importDirectorySize > 0 && impOff + importDirectorySize > bytes.length)) {
      return fail(`Import directory RVA 0x${importDirectoryRva.toString(16)} is out of bounds.`);
    }
    const maxDescriptors = 64;
    for (let d = 0; d < maxDescriptors; d++) {
      const descOff = impOff + d * 20;
      if (descOff + 20 > bytes.length) return fail('Truncated IMAGE_IMPORT_DESCRIPTOR table.');
      const originalFirstThunk = readU32le(bytes, descOff);
      const nameRva = readU32le(bytes, descOff + 12);
      const firstThunk = readU32le(bytes, descOff + 16);
      if (originalFirstThunk === 0 && nameRva === 0 && firstThunk === 0) break;

      const nameOff = peRvaToFileOffset(nameRva, sections);
      const dllName = readCStringBounded(bytes, nameOff, 128);
      if (!dllName) return fail(`Invalid import DLL name RVA 0x${nameRva.toString(16)}.`);
      importedDlls.push(dllName);

      const thunkBaseRva = originalFirstThunk !== 0 ? originalFirstThunk : firstThunk;
      const thunkBaseOff = peRvaToFileOffset(thunkBaseRva, sections);
      if (thunkBaseOff < 0) return fail(`Import thunk table RVA 0x${thunkBaseRva.toString(16)} is out of bounds.`);
      const maxThunks = 256;
      for (let t = 0; t < maxThunks; t++) {
        const tOff = thunkBaseOff + t * 8;
        if (tOff + 8 > bytes.length) return fail(`Truncated import thunk entry for ${dllName}.`);
        const lo = readU32le(bytes, tOff);
        const hi = readU32le(bytes, tOff + 4);
        if (lo === 0 && hi === 0) break;
        if ((hi & 0x80000000) !== 0) {
          importedFunctions.push({ dll: dllName, name: `ordinal#${lo & 0xffff}`, hint: 0, iatRva: firstThunk + t * 8 });
          continue;
        }
        const hintNameOff = peRvaToFileOffset(lo, sections);
        if (hintNameOff < 0 || hintNameOff + 3 > bytes.length) {
          return fail(`Invalid IMAGE_IMPORT_BY_NAME RVA 0x${lo.toString(16)} for ${dllName}.`);
        }
        const hint = readU16le(bytes, hintNameOff);
        const fnName = readCStringBounded(bytes, hintNameOff + 2, 128);
        if (!fnName) return fail(`Unterminated imported function name in ${dllName}.`);
        importedFunctions.push({ dll: dllName, name: fnName, hint, iatRva: firstThunk + t * 8 });
      }
    }
  }

  return {
    valid: arch !== 'unknown' && sections.length >= 1,
    format: 'pe32+-exec',
    arch,
    imageBase,
    entryRva,
    subsystem,
    dllCharacteristics,
    importDirectoryRva,
    iatDirectoryRva,
    importedDlls,
    importedFunctions,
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

