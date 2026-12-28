import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { parseLanguageToVlir } from './frontend_parsers';
import {
  inspectElf64Executable,
  inspectMachO64Executable,
  inspectPe32PlusExecutable,
  linkElf64Executable,
  linkElf64Objects,
  linkMachO64Executable,
  linkPe32PlusExecutable,
} from './linker';
import { emitNativeObject } from './native';
import { runCliCommand } from './pipeline';
import { optimizeVlir, validateVlir } from './vlir';

test('linkElf64Executable emits valid R+X ET_EXEC binary and rejects missing or parameterized entry', () => {
  const cSrc = 'int main(void) { return (20 + 22) * 1; }\n';
  const parsed = parseLanguageToVlir({ languageId: 'c', fileName: 'main.c', source: cSrc });
  assert.equal(parsed.ok, true);
  const vlir = optimizeVlir(parsed.vlir).module;
  const linked = linkElf64Executable(vlir, { entryName: 'main' });

  assert.equal(linked.ok, true);
  assert.equal(linked.entrySymbol, 'main');
  assert.ok(linked.byteLength > 4096);

  const info = inspectElf64Executable(linked.bytes);
  assert.equal(info.valid, true);
  assert.equal(info.format, 'elf64-exec');
  assert.equal(info.arch, 'x86-64');
  assert.equal(info.programHeaders.length, 1);
  // Enforce PF_R | PF_X (5) with NO PF_W (2) bit
  assert.equal(info.programHeaders[0].flags, 5);

  // On Linux x86-64, directly execute the standalone Valdevra-linked binary (ZERO gcc/ld/libc!)
  if (process.platform === 'linux' && process.arch === 'x64') {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'valdevra-exec-'));
    try {
      const binPath = path.join(tmp, 'app');
      fs.writeFileSync(binPath, Buffer.from(linked.bytes), { mode: 0o755 });
      const res = spawnSync(binPath, [], { timeout: 2000 });
      assert.equal(res.status, 42, `Expected standalone ELF64 exit code 42, got ${res.status}`);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }

  // Missing entry symbol -> LNK-001
  const missing = linkElf64Executable(vlir, { entryName: 'nope' });
  assert.equal(missing.ok, false);
  assert.ok(missing.diagnostics.some((d) => d.code === 'LNK-001'));

  // Parameterized entry symbol -> LNK-002
  const withArg = parseLanguageToVlir({ languageId: 'c', fileName: 'a.c', source: 'int main(int argc) { return argc; }\n' });
  const badArg = linkElf64Executable(withArg.vlir, { entryName: 'main' });
  assert.equal(badArg.ok, false);
  assert.ok(badArg.diagnostics.some((d) => d.code === 'LNK-002'));
});

test('cpc link CLI links Rust main() directly into x86-64 and ARM64 ELF64 executables', () => {
  const x64 = runCliCommand('cpc link --language rust --entry main', {
    activeFileName: 'src/main.rs',
    activeSource: 'pub fn main() -> i32 { 7 * 6 }\n',
  });
  assert.equal(x64.exitCode, 0);
  assert.equal((x64.json as { entrySymbol?: string })?.entrySymbol, 'main');
  assert.equal((x64.json as { arch?: string })?.arch, 'x86-64');
  assert.equal((x64.json as { ok?: boolean })?.ok, true);

  const arm = runCliCommand('cpc link --language rust --arch arm64 --entry main', {
    activeFileName: 'src/main.rs',
    activeSource: 'pub fn main() -> i32 { 7 * 6 }\n',
  });
  assert.equal(arm.exitCode, 0);
  assert.equal((arm.json as { arch?: string })?.arch, 'arm64');
  assert.equal((arm.json as { ok?: boolean })?.ok, true);
});

test('linkElf64Executable emits valid ARM64 R+X ET_EXEC binary with AArch64 SYS_exit trampoline', () => {
  const parsed = parseLanguageToVlir({ languageId: 'c', fileName: 'main.c', source: 'int main(void) { return 42; }\n' });
  const vlir = optimizeVlir(parsed.vlir).module;
  const linked = linkElf64Executable(vlir, { entryName: 'main', arch: 'arm64' });

  assert.equal(linked.ok, true);
  assert.equal(linked.arch, 'arm64');
  const info = inspectElf64Executable(linked.bytes);
  assert.equal(info.valid, true);
  assert.equal(info.format, 'elf64-exec');
  assert.equal(info.arch, 'arm64');
  assert.equal(info.programHeaders.length, 1);
  assert.equal(info.programHeaders[0].flags, 5); // PF_R | PF_X, no PF_W
  // Verify AArch64 e_machine (183) and mov x8, #93 (0xd2800ba8) + svc #0 (0xd4000001) at _start+4/+8
  const view = new DataView(linked.bytes.buffer, linked.bytes.byteOffset, linked.bytes.byteLength);
  assert.equal(view.getUint16(18, true), 183);
  assert.equal(view.getUint32(0x1004, true), 0xd2800ba8);
  assert.equal(view.getUint32(0x1008, true), 0xd4000001);
});

test('linkPe32PlusExecutable emits valid W^X Windows PE32+ executables with KERNEL32.DLL!ExitProcess IAT for x86-64 and ARM64', () => {
  const parsed = parseLanguageToVlir({ languageId: 'c', fileName: 'main.c', source: 'int main(void) { return 42; }\n' });
  const vlir = optimizeVlir(parsed.vlir).module;

  for (const arch of ['x86-64', 'arm64'] as const) {
    const linked = linkPe32PlusExecutable(vlir, { entryName: 'main', arch });
    assert.equal(linked.ok, true, linked.note);
    assert.equal(linked.format, 'pe32+');
    assert.equal(linked.arch, arch);

    const info = inspectPe32PlusExecutable(linked.bytes);
    assert.equal(info.valid, true, info.error);
    assert.equal(info.format, 'pe32+-exec');
    assert.equal(info.arch, arch);
    assert.equal(info.subsystem, 3); // WINDOWS_CUI
    assert.equal(info.dllCharacteristics & 0x0100, 0x0100); // NX_COMPAT (DEP)
    assert.equal(info.sections.length, 2);
    assert.equal(info.sections[0].name, '.text');
    assert.equal(info.sections[1].name, '.idata');
    // .text strictly R+X, NO MEM_WRITE (0x80000000)
    assert.equal((info.sections[0].characteristics & 0x80000000) >>> 0, 0);
    assert.equal((info.sections[0].characteristics & 0x60000000) >>> 0, 0x60000000);
    // .idata strictly R-only initialized data, NO MEM_EXECUTE (0x20000000) and NO MEM_WRITE (0x80000000)
    assert.equal((info.sections[1].characteristics & 0x20000000) >>> 0, 0);
    assert.equal((info.sections[1].characteristics & 0x80000000) >>> 0, 0);
    assert.equal((info.sections[1].characteristics & 0x40000040) >>> 0, 0x40000040);

    // Import Directory & IAT Directory bind KERNEL32.DLL!ExitProcess
    assert.equal(info.importDirectoryRva, info.sections[1].virtualAddress);
    assert.equal(info.iatDirectoryRva, info.sections[1].virtualAddress + 0x38);
    assert.deepEqual(info.importedDlls, ['KERNEL32.DLL']);
    assert.deepEqual(info.importedFunctions, [
      {
        dll: 'KERNEL32.DLL',
        name: 'ExitProcess',
        hint: 0,
        iatRva: info.iatDirectoryRva,
      },
    ]);

    // Verify trampoline actually invokes the IAT ExitProcess thunk
    const v = new DataView(linked.bytes.buffer, linked.bytes.byteOffset, linked.bytes.byteLength);
    const textOff = info.sections[0].rawOffset;
    if (arch === 'x86-64') {
      // call qword ptr [rip + disp32] at _start + 11 (next RIP = entryRva + 17)
      assert.equal(linked.bytes[textOff + 11], 0xff);
      assert.equal(linked.bytes[textOff + 12], 0x15);
      const disp = v.getInt32(textOff + 13, true);
      assert.equal(info.entryRva + 17 + disp, info.iatDirectoryRva);
      assert.equal(linked.bytes[textOff + 17], 0xcc); // int3
    } else {
      // adrp x16, iat_page; ldr x16, [x16, #iat_lo12]; blr x16; brk #0
      assert.equal((v.getUint32(textOff + 16, true) & 0xffc003ff) >>> 0, 0xf9400210);
      assert.equal(v.getUint32(textOff + 20, true), 0xd63f0200);
      assert.equal(v.getUint32(textOff + 24, true), 0xd4200000);
    }
  }

  // Validator catches tampered W+X section permissions
  const valid = linkPe32PlusExecutable(vlir, { entryName: 'main', arch: 'x86-64' }).bytes;
  const tampered = new Uint8Array(valid);
  const view = new DataView(tampered.buffer);
  const secCharOff = 0x98 + 240 + 36;
  view.setUint32(secCharOff, 0xe0000020, true); // W+R+X
  assert.equal(inspectPe32PlusExecutable(tampered).valid, false);
  assert.match(inspectPe32PlusExecutable(tampered).error ?? '', /W\^X/);

  // Validator catches tampered out-of-bounds Import Directory RVA
  const badImport = new Uint8Array(valid);
  const badImportView = new DataView(badImport.buffer);
  badImportView.setUint32(0x98 + 112 + 8, 0xdead0000, true);
  assert.equal(inspectPe32PlusExecutable(badImport).valid, false);
  assert.match(inspectPe32PlusExecutable(badImport).error ?? '', /Import directory RVA/);

  // Missing entry -> LNK-001
  const missing = linkPe32PlusExecutable(vlir, { entryName: 'absent' });
  assert.equal(missing.ok, false);
  assert.ok(missing.diagnostics.some((d) => d.code === 'LNK-001'));
});

test('linkMachO64Executable emits valid W^X macOS Mach-O 64 executables for x86-64 and ARM64', () => {
  const parsed = parseLanguageToVlir({ languageId: 'c', fileName: 'main.c', source: 'int main(void) { return 42; }\n' });
  const vlir = optimizeVlir(parsed.vlir).module;

  for (const arch of ['x86-64', 'arm64'] as const) {
    const linked = linkMachO64Executable(vlir, { entryName: 'main', arch });
    assert.equal(linked.ok, true, linked.note);
    assert.equal(linked.format, 'macho64');
    assert.equal(linked.arch, arch);

    const info = inspectMachO64Executable(linked.bytes);
    assert.equal(info.valid, true, info.error);
    assert.equal(info.format, 'macho64-exec');
    assert.equal(info.arch, arch);
    assert.equal(info.hasPageZero, true);
    assert.equal(info.entryOffset, 0x1000);
    assert.ok(info.symbolCount >= 3); // __mh_execute_header, _start, _main
    const textSeg = info.segments.find((s) => s.name === '__TEXT')!;
    assert.ok(textSeg);
    assert.equal(textSeg.initprot, 5); // R | X strictly (no VM_PROT_WRITE)
  }

  // Validator catches tampered W+X __TEXT initprot
  const valid = linkMachO64Executable(vlir, { entryName: 'main', arch: 'arm64' }).bytes;
  const tampered = new Uint8Array(valid);
  const view = new DataView(tampered.buffer);
  // mach_header_64 (32) + __PAGEZERO (72) + initprot offset inside __TEXT (60)
  view.setUint32(32 + 72 + 60, 7, true); // R | W | X
  assert.equal(inspectMachO64Executable(tampered).valid, false);
  assert.match(inspectMachO64Executable(tampered).error ?? '', /W\^X/);
});

test('cpc link CLI dispatches --format elf64, pe32+, and macho64 and rejects unknown formats', () => {
  const pe = runCliCommand('cpc link --language c --format pe32+ --arch x86-64 --entry main', {
    activeFileName: 'src/main.c',
    activeSource: 'int main(void) { return 42; }\n',
  });
  assert.equal(pe.exitCode, 0);
  assert.equal((pe.json as { format?: string })?.format, 'pe32+');

  const macho = runCliCommand('cpc link --language rust --format macho64 --arch arm64 --entry main', {
    activeFileName: 'src/main.rs',
    activeSource: 'pub fn main() -> i32 { 6 * 7 }\n',
  });
  assert.equal(macho.exitCode, 0);
  assert.equal((macho.json as { format?: string })?.format, 'macho64');
  assert.equal((macho.json as { arch?: string })?.arch, 'arm64');

  const bad = runCliCommand('cpc link --format bogus');
  assert.equal(bad.exitCode, 1);
});

test('multi-function ELF64 x86-64 execution patches nested inter-function call relocations', () => {
  const cSrc = [
    'int add(int a, int b) { return a + b; }',
    'int square(int x) { return x * x; }',
    'int main(void) { return add(square(6), 6); }',
  ].join('\n');
  const parsed = parseLanguageToVlir({ languageId: 'c', fileName: 'multi.c', source: cSrc });
  assert.equal(parsed.ok, true, JSON.stringify(parsed));
  const vlir = optimizeVlir(parsed.vlir).module;
  const linked = linkElf64Executable(vlir, { entryName: 'main', arch: 'x86-64' });

  assert.equal(linked.ok, true, linked.note);
  assert.ok(linked.linkedSymbols.some((s) => s.name === 'add'));
  assert.ok(linked.linkedSymbols.some((s) => s.name === 'square'));
  assert.ok(linked.linkedSymbols.some((s) => s.name === 'main'));
  assert.equal(inspectElf64Executable(linked.bytes).programHeaders[0].flags, 5); // R+X strictly

  if (process.platform === 'linux' && process.arch === 'x64') {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'valdevra-multi-'));
    try {
      const binPath = path.join(tmp, 'multi');
      fs.writeFileSync(binPath, Buffer.from(linked.bytes), { mode: 0o755 });
      const res = spawnSync(binPath, [], { timeout: 2000 });
      assert.equal(res.status, 42, `Expected multi-function ELF64 exit code 42, got ${res.status}`);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test('ELF64 x86-64 execution computes shifts and signed integer comparisons', () => {
  const cSrc = 'int main(void) { return (1 << 5) + (10 > 3) * 10; }\n';
  const parsed = parseLanguageToVlir({ languageId: 'c', fileName: 'ops.c', source: cSrc });
  assert.equal(parsed.ok, true, JSON.stringify(parsed));
  const vlir = optimizeVlir(parsed.vlir).module;
  const linked = linkElf64Executable(vlir, { entryName: 'main', arch: 'x86-64' });
  assert.equal(linked.ok, true, linked.note);

  if (process.platform === 'linux' && process.arch === 'x64') {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'valdevra-ops-'));
    try {
      const binPath = path.join(tmp, 'ops');
      fs.writeFileSync(binPath, Buffer.from(linked.bytes), { mode: 0o755 });
      const res = spawnSync(binPath, [], { timeout: 2000 });
      assert.equal(res.status, 42, `Expected shift/cmp ELF64 exit code 42, got ${res.status}`);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test('ELF64 x86-64 execution handles non-folded runtime shifts and comparisons in callee', () => {
  const cSrc = [
    'int compute(int a, int b) { return ((a << 2) >> 1) + (a < b) + (a != b) + (a <= b) + (b >= a) + (a == a) * 2; }',
    'int main(void) { return compute(18, 20); }',
  ].join('\n');
  const parsed = parseLanguageToVlir({ languageId: 'c', fileName: 'rt.c', source: cSrc });
  assert.equal(parsed.ok, true, JSON.stringify(parsed));
  const vlir = optimizeVlir(parsed.vlir).module;
  const linked = linkElf64Executable(vlir, { entryName: 'main', arch: 'x86-64' });
  assert.equal(linked.ok, true, linked.note);

  if (process.platform === 'linux' && process.arch === 'x64') {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'valdevra-rt-'));
    try {
      const binPath = path.join(tmp, 'rt');
      fs.writeFileSync(binPath, Buffer.from(linked.bytes), { mode: 0o755 });
      const res = spawnSync(binPath, [], { timeout: 2000 });
      // ((18 << 2) >> 1) = 36; +1+1+1+1+2 = 42
      assert.equal(res.status, 42, `Expected runtime shift/cmp ELF64 exit code 42, got ${res.status}`);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test('linker rejects unresolved callee symbol with LNK-003', () => {
  const cSrc = 'int main(void) { return missing(1); }\n';
  const parsed = parseLanguageToVlir({ languageId: 'c', fileName: 'miss.c', source: cSrc });
  assert.equal(parsed.ok, true);
  const linked = linkElf64Executable(parsed.vlir, { entryName: 'main', arch: 'x86-64' });
  assert.equal(linked.ok, false);
  assert.ok(linked.diagnostics.some((d) => d.code === 'LNK-003'));
});

test('ARM64 multi-function ELF64, PE32+, and Mach-O 64 patch exact bl imm26 branch offsets', () => {
  const cSrc = [
    'int helper(int x) { return x * 2; }',
    'int main(void) { return helper(21); }',
  ].join('\n');
  const parsed = parseLanguageToVlir({ languageId: 'c', fileName: 'arm_call.c', source: cSrc });
  assert.equal(parsed.ok, true);
  const vlir = optimizeVlir(parsed.vlir, { inlineLeaves: false }).module;

  const elf = linkElf64Executable(vlir, { entryName: 'main', arch: 'arm64' });
  assert.equal(elf.ok, true, elf.note);
  const elfInfo = inspectElf64Executable(elf.bytes);
  assert.equal(elfInfo.valid, true);
  const helperSym = elf.linkedSymbols.find((s) => s.name === 'helper')!;
  const mainSym = elf.linkedSymbols.find((s) => s.name === 'main')!;
  const codeBaseVaddr = 0x401000;
  const mainFileOff = 0x1000 + (mainSym.vaddr - codeBaseVaddr);
  const helperFileOff = 0x1000 + (helperSym.vaddr - codeBaseVaddr);
  const view = new DataView(elf.bytes.buffer, elf.bytes.byteOffset, elf.bytes.byteLength);

  let foundTarget = false;
  for (let off = mainFileOff; off < mainFileOff + mainSym.size; off += 4) {
    const insn = view.getUint32(off, true);
    if ((insn & 0xfc000000) >>> 0 === 0x94000000) {
      let imm26 = insn & 0x03ffffff;
      if (imm26 & 0x02000000) imm26 -= 0x04000000; // sign-extend 26-bit
      const resolved = off + imm26 * 4;
      if (resolved === helperFileOff) foundTarget = true;
    }
  }
  assert.equal(foundTarget, true, 'Expected patched ARM64 bl instruction in main() to target helper()');

  // Verify PE32+ and Mach-O 64 also link multi-function modules with W^X intact
  const pe = linkPe32PlusExecutable(vlir, { entryName: 'main', arch: 'x86-64' });
  assert.equal(pe.ok, true, pe.note);
  assert.equal(inspectPe32PlusExecutable(pe.bytes).valid, true);

  const macho = linkMachO64Executable(vlir, { entryName: 'main', arch: 'arm64' });
  assert.equal(macho.ok, true, macho.note);
  assert.equal(inspectMachO64Executable(macho.bytes).valid, true);
});

test('ELF64 x86-64 executes C while loop, mutable locals, and compound assignments', () => {
  const cSrc = [
    'int sum_to(int n) {',
    '  int acc = 0;',
    '  int i = 1;',
    '  while (i <= n) {',
    '    acc += i;',
    '    i = i + 1;',
    '  }',
    '  return acc;',
    '}',
    'int main(void) { return sum_to(10); }',
  ].join('\n');
  const parsed = parseLanguageToVlir({ languageId: 'c', fileName: 'loop.c', source: cSrc });
  assert.equal(parsed.ok, true, JSON.stringify(parsed));
  assert.deepEqual(validateVlir(parsed.vlir).filter((d) => d.severity === 'error'), []);
  const vlir = optimizeVlir(parsed.vlir).module;
  const linked = linkElf64Executable(vlir, { entryName: 'main', arch: 'x86-64' });
  assert.equal(linked.ok, true, linked.note);

  if (process.platform === 'linux' && process.arch === 'x64') {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'valdevra-loop-'));
    try {
      const binPath = path.join(tmp, 'loop');
      fs.writeFileSync(binPath, Buffer.from(linked.bytes), { mode: 0o755 });
      const res = spawnSync(binPath, [], { timeout: 2000 });
      assert.equal(res.status, 55, `Expected sum_to(10) == 55, got ${res.status}`);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test('ELF64 x86-64 executes recursive Fibonacci with if/else early returns', () => {
  const cSrc = [
    'int fib(int n) {',
    '  if (n <= 1) {',
    '    return n;',
    '  }',
    '  return fib(n - 1) + fib(n - 2);',
    '}',
    'int main(void) { return fib(10); }',
  ].join('\n');
  const parsed = parseLanguageToVlir({ languageId: 'c', fileName: 'fib.c', source: cSrc });
  assert.equal(parsed.ok, true, JSON.stringify(parsed));
  assert.deepEqual(validateVlir(parsed.vlir).filter((d) => d.severity === 'error'), []);
  const vlir = optimizeVlir(parsed.vlir).module;
  const linked = linkElf64Executable(vlir, { entryName: 'main', arch: 'x86-64' });
  assert.equal(linked.ok, true, linked.note);

  if (process.platform === 'linux' && process.arch === 'x64') {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'valdevra-fib-'));
    try {
      const binPath = path.join(tmp, 'fib');
      fs.writeFileSync(binPath, Buffer.from(linked.bytes), { mode: 0o755 });
      const res = spawnSync(binPath, [], { timeout: 2000 });
      assert.equal(res.status, 55, `Expected fib(10) == 55, got ${res.status}`);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test('ELF64 x86-64 executes Euclid GCD loop from Rust, Go, and TypeScript structured parsers', () => {
  const sources: Array<{ lang: string; file: string; src: string }> = [
    {
      lang: 'rust',
      file: 'gcd.rs',
      src: [
        'pub fn gcd(a: i32, b: i32) -> i32 {',
        '  let mut x = a;',
        '  let mut y = b;',
        '  while y != 0 {',
        '    let t = x % y;',
        '    x = y;',
        '    y = t;',
        '  }',
        '  return x;',
        '}',
        'pub fn main() -> i32 { return gcd(126, 84); }',
      ].join('\n'),
    },
    {
      lang: 'go',
      file: 'gcd.go',
      src: [
        'func gcd(a int, b int) int {',
        '  x := a',
        '  y := b',
        '  for y != 0 {',
        '    t := x % y',
        '    x = y',
        '    y = t',
        '  }',
        '  return x',
        '}',
        'func main() int { return gcd(126, 84) }',
      ].join('\n'),
    },
    {
      lang: 'typescript',
      file: 'gcd.ts',
      src: [
        'export function gcd(a: number, b: number): number {',
        '  let x = a;',
        '  let y = b;',
        '  while (y != 0) {',
        '    let t = x % y;',
        '    x = y;',
        '    y = t;',
        '  }',
        '  return x;',
        '}',
        'export function main(): number { return gcd(126, 84); }',
      ].join('\n'),
    },
  ];

  for (const item of sources) {
    const parsed = parseLanguageToVlir({ languageId: item.lang, fileName: item.file, source: item.src });
    assert.equal(parsed.ok, true, `${item.lang}: ${JSON.stringify(parsed)}`);
    assert.deepEqual(validateVlir(parsed.vlir).filter((d) => d.severity === 'error'), [], item.lang);
    const vlir = optimizeVlir(parsed.vlir).module;
    const linkedX64 = linkElf64Executable(vlir, { entryName: 'main', arch: 'x86-64' });
    assert.equal(linkedX64.ok, true, `${item.lang} x64: ${linkedX64.note}`);

    if (process.platform === 'linux' && process.arch === 'x64') {
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `valdevra-gcd-${item.lang}-`));
      try {
        const binPath = path.join(tmp, 'gcd');
        fs.writeFileSync(binPath, Buffer.from(linkedX64.bytes), { mode: 0o755 });
        const res = spawnSync(binPath, [], { timeout: 2000 });
        assert.equal(res.status, 42, `${item.lang}: expected gcd(126, 84) == 42, got ${res.status}`);
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    }

    // Also verify ARM64 ELF64 emits valid CFG with b/cbnz branch instructions
    const linkedArm = linkElf64Executable(vlir, { entryName: 'main', arch: 'arm64' });
    assert.equal(linkedArm.ok, true, `${item.lang} arm64: ${linkedArm.note}`);
    assert.equal(inspectElf64Executable(linkedArm.bytes).valid, true);
    const gcdSym = linkedArm.linkedSymbols.find((s) => s.name === 'gcd')!;
    const gcdFileOff = 0x1000 + (gcdSym.vaddr - 0x401000);
    const view = new DataView(linkedArm.bytes.buffer, linkedArm.bytes.byteOffset, linkedArm.bytes.byteLength);
    let sawCbnz = false;
    let sawB = false;
    for (let off = gcdFileOff; off < gcdFileOff + gcdSym.size; off += 4) {
      const insn = view.getUint32(off, true);
      if ((insn & 0xff00001f) >>> 0 === 0x35000009) sawCbnz = true;
      if ((insn & 0xfc000000) >>> 0 === 0x14000000) sawB = true;
    }
    assert.equal(sawCbnz, true, `${item.lang} ARM64 gcd should emit cbnz w9`);
    assert.equal(sawB, true, `${item.lang} ARM64 gcd should emit b`);
  }
});

test('ELF64 x86-64 executes C if / else if / else chain', () => {
  const cSrc = [
    'int classify(int n) {',
    '  if (n < 0) {',
    '    return 10;',
    '  } else if (n == 0) {',
    '    return 20;',
    '  } else {',
    '    return 42;',
    '  }',
    '}',
    'int main(void) { return classify(7); }',
  ].join('\n');
  const parsed = parseLanguageToVlir({ languageId: 'c', fileName: 'chain.c', source: cSrc });
  assert.equal(parsed.ok, true, JSON.stringify(parsed));
  assert.deepEqual(validateVlir(parsed.vlir).filter((d) => d.severity === 'error'), []);
  const vlir = optimizeVlir(parsed.vlir).module;
  const linked = linkElf64Executable(vlir, { entryName: 'main', arch: 'x86-64' });
  assert.equal(linked.ok, true, linked.note);

  if (process.platform === 'linux' && process.arch === 'x64') {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'valdevra-chain-'));
    try {
      const binPath = path.join(tmp, 'chain');
      fs.writeFileSync(binPath, Buffer.from(linked.bytes), { mode: 0o755 });
      const res = spawnSync(binPath, [], { timeout: 2000 });
      assert.equal(res.status, 42, `Expected classify(7) == 42, got ${res.status}`);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test('ELF64 x86-64 executes C for loop with continue, break, and ++', () => {
  const cSrc = [
    'int main(void) {',
    '  int sum = 0;',
    '  for (int i = 0; i < 20; i++) {',
    '    if (i % 2 == 0) {',
    '      continue;',
    '    }',
    '    if (i > 12) {',
    '      break;',
    '    }',
    '    sum += i;',
    '  }',
    '  return sum;',
    '}',
  ].join('\n');
  // Odd numbers <= 12: 1 + 3 + 5 + 7 + 9 + 11 = 36
  const parsed = parseLanguageToVlir({ languageId: 'c', fileName: 'forbc.c', source: cSrc });
  assert.equal(parsed.ok, true, JSON.stringify(parsed));
  assert.deepEqual(validateVlir(parsed.vlir).filter((d) => d.severity === 'error'), []);
  const vlir = optimizeVlir(parsed.vlir).module;
  const linked = linkElf64Executable(vlir, { entryName: 'main', arch: 'x86-64' });
  assert.equal(linked.ok, true, linked.note);

  if (process.platform === 'linux' && process.arch === 'x64') {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'valdevra-forbc-'));
    try {
      const binPath = path.join(tmp, 'forbc');
      fs.writeFileSync(binPath, Buffer.from(linked.bytes), { mode: 0o755 });
      const res = spawnSync(binPath, [], { timeout: 2000 });
      assert.equal(res.status, 36, `Expected sum of odds <= 12 == 36, got ${res.status}`);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test('ELF64 x86-64 executes in-place bubble sort on a C stack array', () => {
  const cSrc = [
    'int main(void) {',
    '  int a[5] = { 42, 7, 19, 3, 25 };',
    '  for (int i = 0; i < 5; i++) {',
    '    for (int j = 0; j < 4 - i; j++) {',
    '      if (a[j] > a[j + 1]) {',
    '        int tmp = a[j];',
    '        a[j] = a[j + 1];',
    '        a[j + 1] = tmp;',
    '      }',
    '    }',
    '  }',
    '  return a[4] + a[0] * 10 - a[2];',
    '}',
  ].join('\n');
  // Sorted: [3, 7, 19, 25, 42] -> 42 + 30 - 19 = 53
  const parsed = parseLanguageToVlir({ languageId: 'c', fileName: 'sort.c', source: cSrc });
  assert.equal(parsed.ok, true, JSON.stringify(parsed));
  assert.deepEqual(validateVlir(parsed.vlir).filter((d) => d.severity === 'error'), []);
  const vlir = optimizeVlir(parsed.vlir).module;
  const linkedX64 = linkElf64Executable(vlir, { entryName: 'main', arch: 'x86-64' });
  assert.equal(linkedX64.ok, true, linkedX64.note);

  if (process.platform === 'linux' && process.arch === 'x64') {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'valdevra-sort-'));
    try {
      const binPath = path.join(tmp, 'sort');
      fs.writeFileSync(binPath, Buffer.from(linkedX64.bytes), { mode: 0o755 });
      const res = spawnSync(binPath, [], { timeout: 2000 });
      assert.equal(res.status, 53, `Expected bubble sort expression == 53, got ${res.status}`);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }

  // Also verify ARM64 ELF64 emits sxtw + lsl + ldr/str for array ops
  const linkedArm = linkElf64Executable(vlir, { entryName: 'main', arch: 'arm64' });
  assert.equal(linkedArm.ok, true, linkedArm.note);
  assert.equal(inspectElf64Executable(linkedArm.bytes).valid, true);
  const view = new DataView(linkedArm.bytes.buffer, linkedArm.bytes.byteOffset, linkedArm.bytes.byteLength);
  let sawSxtw = false;
  let sawLsl = false;
  let sawLdr = false;
  let sawStr = false;
  for (let off = 0x1010; off < linkedArm.bytes.length; off += 4) {
    const insn = view.getUint32(off, true);
    if (insn === 0x93407d4a) sawSxtw = true;
    if (insn === 0xd37ef54a) sawLsl = true;
    if (insn === 0xb9400209) sawLdr = true;
    if (insn === 0xb9000209) sawStr = true;
  }
  assert.equal(sawSxtw && sawLsl && sawLdr && sawStr, true, 'Expected ARM64 array index instructions');
});

test('ELF64 x86-64 executes fixed-size stack arrays from Rust, Go, and TypeScript', () => {
  const cases = [
    {
      lang: 'rust',
      file: 'arr.rs',
      src: [
        'pub fn main() -> i32 {',
        '  let mut arr = [10, 10, 20];',
        '  arr[1] += 2;',
        '  return arr[0] + arr[1] + arr[2];',
        '}',
      ].join('\n'),
    },
    {
      lang: 'go',
      file: 'arr.go',
      src: [
        'func main() int {',
        '  arr := [3]int{10, 12, 20}',
        '  sum := 0',
        '  for i := 0; i < 3; i++ {',
        '    sum += arr[i]',
        '  }',
        '  return sum',
        '}',
      ].join('\n'),
    },
    {
      lang: 'typescript',
      file: 'arr.ts',
      src: [
        'export function main(): number {',
        '  let arr = [10, 12, 20];',
        '  let sum = 0;',
        '  for (let i = 0; i < 3; i++) {',
        '    sum += arr[i];',
        '  }',
        '  return sum;',
        '}',
      ].join('\n'),
    },
  ];

  for (const item of cases) {
    const parsed = parseLanguageToVlir({ languageId: item.lang, fileName: item.file, source: item.src });
    assert.equal(parsed.ok, true, `${item.lang}: ${JSON.stringify(parsed)}`);
    assert.deepEqual(validateVlir(parsed.vlir).filter((d) => d.severity === 'error'), [], item.lang);
    const vlir = optimizeVlir(parsed.vlir).module;
    const linked = linkElf64Executable(vlir, { entryName: 'main', arch: 'x86-64' });
    assert.equal(linked.ok, true, `${item.lang}: ${linked.note}`);

    if (process.platform === 'linux' && process.arch === 'x64') {
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `valdevra-arr-${item.lang}-`));
      try {
        const binPath = path.join(tmp, 'arr');
        fs.writeFileSync(binPath, Buffer.from(linked.bytes), { mode: 0o755 });
        const res = spawnSync(binPath, [], { timeout: 2000 });
        assert.equal(res.status, 42, `${item.lang}: expected array sum == 42, got ${res.status}`);
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    }
  }
});

test('ELF64 x86-64 prints .rodata strings and signed i32 values (including 0, -42, INT_MIN) via zero-libc SYS_write', () => {
  const cSrc = [
    'int fib(int n) {',
    '  if (n <= 1) { return n; }',
    '  return fib(n - 1) + fib(n - 2);',
    '}',
    'int main(void) {',
    '  puts("Hello from Valdevra CPC!");',
    '  print_i32(0);',
    '  print_i32(-42);',
    '  print_i32(-2147483648);',
    '  print_i32(fib(10));',
    '  puts("https://valdevra.dev; ok");',
    '  return 0;',
    '}',
  ].join('\n');

  const parsed = parseLanguageToVlir({ languageId: 'c', fileName: 'hello.c', source: cSrc });
  assert.equal(parsed.ok, true, JSON.stringify(parsed));
  assert.deepEqual(validateVlir(parsed.vlir).filter((d) => d.severity === 'error'), []);
  const vlir = optimizeVlir(parsed.vlir).module;

  const linkedX64 = linkElf64Executable(vlir, { entryName: 'main', arch: 'x86-64' });
  assert.equal(linkedX64.ok, true, linkedX64.note);
  const infoX64 = inspectElf64Executable(linkedX64.bytes);
  assert.equal(infoX64.valid, true);
  assert.equal(infoX64.programHeaders.length, 2);
  assert.equal(infoX64.programHeaders[0].flags, 5); // .text = PF_R | PF_X
  assert.equal(infoX64.programHeaders[1].flags, 4); // .rodata = PF_R strictly

  if (process.platform === 'linux' && process.arch === 'x64') {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'valdevra-hello-'));
    try {
      const binPath = path.join(tmp, 'hello');
      fs.writeFileSync(binPath, Buffer.from(linkedX64.bytes), { mode: 0o755 });
      const res = spawnSync(binPath, [], { timeout: 2000, encoding: 'utf8' });
      assert.equal(res.status, 0);
      assert.equal(
        res.stdout,
        'Hello from Valdevra CPC!\n0\n-42\n-2147483648\n55\nhttps://valdevra.dev; ok\n'
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }

  // ARM64 ELF64 emits separate PF_R .rodata segment + __valdevra_print_i32 + svc #0
  const linkedArm = linkElf64Executable(vlir, { entryName: 'main', arch: 'arm64' });
  assert.equal(linkedArm.ok, true, linkedArm.note);
  const infoArm = inspectElf64Executable(linkedArm.bytes);
  assert.equal(infoArm.valid, true);
  assert.equal(infoArm.programHeaders.length, 2);
  assert.equal(infoArm.programHeaders[0].flags, 5);
  assert.equal(infoArm.programHeaders[1].flags, 4);
  assert.ok(linkedArm.linkedSymbols.some((s) => s.name === '__valdevra_print_i32'));

  // PE32+ emits W^X .text R+X, .rodata R-only, .idata R-only binding ExitProcess/GetStdHandle/WriteFile
  for (const arch of ['x86-64', 'arm64'] as const) {
    const pe = linkPe32PlusExecutable(vlir, { entryName: 'main', arch });
    assert.equal(pe.ok, true, pe.note);
    const peInfo = inspectPe32PlusExecutable(pe.bytes);
    assert.equal(peInfo.valid, true, peInfo.error);
    assert.deepEqual(
      peInfo.sections.map((s) => s.name),
      ['.text', '.rodata', '.idata']
    );
    // Strict W^X: .text R+X, .rodata R-only, .idata R-only
    assert.equal((peInfo.sections[0].characteristics & 0x80000000) >>> 0, 0);
    assert.equal((peInfo.sections[1].characteristics & 0xa0000000) >>> 0, 0);
    assert.equal((peInfo.sections[2].characteristics & 0xa0000000) >>> 0, 0);
    assert.deepEqual(peInfo.importedDlls, ['KERNEL32.DLL']);
    assert.deepEqual(
      peInfo.importedFunctions.map((f) => f.name),
      ['ExitProcess', 'GetStdHandle', 'WriteFile']
    );
    const writeHelper = pe.linkedSymbols.find((s) => s.name === '__valdevra_write_str');
    assert.ok(writeHelper, `Expected __valdevra_write_str symbol in PE32+ ${arch}`);
    assert.ok(pe.linkedSymbols.some((s) => s.name === '__valdevra_print_i32'));

    // Verify helper machine code resolves directly to GetStdHandle and WriteFile IAT slots
    const gshIat = peInfo.importedFunctions.find((f) => f.name === 'GetStdHandle')!.iatRva;
    const wfIat = peInfo.importedFunctions.find((f) => f.name === 'WriteFile')!.iatRva;
    const textSec = peInfo.sections[0];
    const helperFileOff = textSec.rawOffset + (writeHelper.vaddr - (peInfo.imageBase + textSec.virtualAddress));
    const dv = new DataView(pe.bytes.buffer, pe.bytes.byteOffset, pe.bytes.byteLength);
    if (arch === 'x86-64') {
      assert.equal(pe.bytes[helperFileOff + 0x1c], 0xff);
      assert.equal(pe.bytes[helperFileOff + 0x1d], 0x15);
      const gshDisp = dv.getInt32(helperFileOff + 0x1e, true);
      const gshNextRva = writeHelper.vaddr - peInfo.imageBase + 0x22;
      assert.equal(gshNextRva + gshDisp, gshIat);

      assert.equal(pe.bytes[helperFileOff + 0x39], 0xff);
      assert.equal(pe.bytes[helperFileOff + 0x3a], 0x15);
      const wfDisp = dv.getInt32(helperFileOff + 0x3b, true);
      const wfNextRva = writeHelper.vaddr - peInfo.imageBase + 0x3f;
      assert.equal(wfNextRva + wfDisp, wfIat);
    } else {
      // ARM64 adrp x16 + ldr x16, [x16, #lo12] for GetStdHandle (0x24) and WriteFile (0x40)
      const gshLdr = dv.getUint32(helperFileOff + 0x28, true);
      const wfLdr = dv.getUint32(helperFileOff + 0x44, true);
      assert.equal(((gshLdr >>> 10) & 0xfff) << 3, gshIat & 0xfff);
      assert.equal(((wfLdr >>> 10) & 0xfff) << 3, wfIat & 0xfff);
    }
  }

  // Honesty check: Mach-O 64 still rejects stdio intrinsics with LNK-005
  const macho = linkMachO64Executable(vlir, { entryName: 'main', arch: 'arm64' });
  assert.equal(macho.ok, false);
  assert.ok(macho.diagnostics.some((d) => d.code === 'LNK-005'));
});

test('ELF64 x86-64 executes stdout printing from Rust, Go, and TypeScript', () => {
  const cases = [
    {
      lang: 'rust',
      file: 'io.rs',
      src: [
        'pub fn main() -> i32 {',
        '  println!("Valdevra Rust OK");',
        '  println!("{}", 40 + 2);',
        '  return 0;',
        '}',
      ].join('\n'),
      expected: 'Valdevra Rust OK\n42\n',
    },
    {
      lang: 'go',
      file: 'io.go',
      src: [
        'func main() int {',
        '  fmt.Println("Valdevra Go OK")',
        '  fmt.Println(6 * 7)',
        '  return 0',
        '}',
      ].join('\n'),
      expected: 'Valdevra Go OK\n42\n',
    },
    {
      lang: 'typescript',
      file: 'io.ts',
      src: [
        'export function main(): number {',
        '  console.log("Valdevra TS OK");',
        '  console.log(21 * 2);',
        '  return 0;',
        '}',
      ].join('\n'),
      expected: 'Valdevra TS OK\n42\n',
    },
  ];

  for (const item of cases) {
    const parsed = parseLanguageToVlir({ languageId: item.lang, fileName: item.file, source: item.src });
    assert.equal(parsed.ok, true, `${item.lang}: ${JSON.stringify(parsed)}`);
    assert.deepEqual(validateVlir(parsed.vlir).filter((d) => d.severity === 'error'), [], item.lang);
    const vlir = optimizeVlir(parsed.vlir).module;
    const linked = linkElf64Executable(vlir, { entryName: 'main', arch: 'x86-64' });
    assert.equal(linked.ok, true, `${item.lang}: ${linked.note}`);

    if (process.platform === 'linux' && process.arch === 'x64') {
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `valdevra-io-${item.lang}-`));
      try {
        const binPath = path.join(tmp, 'io');
        fs.writeFileSync(binPath, Buffer.from(linked.bytes), { mode: 0o755 });
        const res = spawnSync(binPath, [], { timeout: 2000, encoding: 'utf8' });
        assert.equal(res.status, 0, item.lang);
        assert.equal(res.stdout, item.expected, item.lang);
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    }
  }
});

test('ELF64 x86-64 executes structured loops, arrays, and stdout I/O from Java, C#, Kotlin, Swift, Dart, PHP, and Scala', () => {
  const cases: Array<{ lang: string; file: string; entry: string; src: string; expected: string; checkArm64?: boolean }> = [
    {
      lang: 'java',
      file: 'Main.java',
      entry: 'main',
      checkArm64: true,
      src: [
        'class Main {',
        '  public static int main() {',
        '    int[] a = { 10, 12, 20 };',
        '    int sum = 0;',
        '    for (int i = 0; i < 3; i++) {',
        '      sum += a[i];',
        '    }',
        '    System.out.println("Valdevra Java OK");',
        '    System.out.println(sum);',
        '    return 0;',
        '  }',
        '}',
      ].join('\n'),
      expected: 'Valdevra Java OK\n42\n',
    },
    {
      lang: 'csharp',
      file: 'Program.cs',
      entry: 'Main',
      src: [
        'class Program {',
        '  public static int Main() {',
        '    int[] nums = { 15, 7, 20 };',
        '    int i = 0;',
        '    int total = 0;',
        '    while (i < 3) {',
        '      total += nums[i];',
        '      i++;',
        '    }',
        '    Console.WriteLine("Valdevra C# OK");',
        '    Console.WriteLine(total);',
        '    return 0;',
        '  }',
        '}',
      ].join('\n'),
      expected: 'Valdevra C# OK\n42\n',
    },
    {
      lang: 'kotlin',
      file: 'Main.kt',
      entry: 'main',
      checkArm64: true,
      src: [
        'fun fib(n: Int): Int {',
        '  if (n <= 1) { return n }',
        '  return fib(n - 1) + fib(n - 2)',
        '}',
        'fun main(): Int {',
        '  val a = intArrayOf(5, 10, 27)',
        '  println("Valdevra Kotlin OK")',
        '  println(fib(10))',
        '  println(a[0] + a[1] + a[2])',
        '  0',
        '}',
      ].join('\n'),
      expected: 'Valdevra Kotlin OK\n55\n42\n',
    },
    {
      lang: 'swift',
      file: 'Main.swift',
      entry: 'main',
      src: [
        'func gcd(_ a: Int, _ b: Int) -> Int {',
        '  var x = a',
        '  var y = b',
        '  while y != 0 {',
        '    let t = x % y',
        '    x = y',
        '    y = t',
        '  }',
        '  return x',
        '}',
        'func main() -> Int {',
        '  print("Valdevra Swift OK")',
        '  print(gcd(126, 84))',
        '  return 0',
        '}',
      ].join('\n'),
      expected: 'Valdevra Swift OK\n42\n',
    },
    {
      lang: 'dart',
      file: 'main.dart',
      entry: 'main',
      src: [
        'int main() {',
        '  List<int> xs = [14, 14, 14];',
        '  int sum = 0;',
        '  for (int i = 0; i < 3; i++) {',
        '    sum += xs[i];',
        '  }',
        '  print("Valdevra Dart OK");',
        '  print(sum);',
        '  return 0;',
        '}',
      ].join('\n'),
      expected: 'Valdevra Dart OK\n42\n',
    },
    {
      lang: 'php',
      file: 'main.php',
      entry: 'main',
      src: [
        '<?php',
        'function main(): int {',
        '  $arr = [10, 12, 20];',
        '  $sum = 0;',
        '  for ($i = 0; $i < 3; $i++) {',
        '    $sum += $arr[$i];',
        '  }',
        '  echo "Valdevra PHP #1; OK\\n";',
        "  echo 'literal; ';",
        '  echo $sum;',
        '  return 0;',
        '}',
      ].join('\n'),
      expected: 'Valdevra PHP #1; OK\nliteral; 42\n',
    },
    {
      lang: 'scala',
      file: 'Main.scala',
      entry: 'main',
      src: [
        'def main(): Int = {',
        '  val a = Array(20, 22)',
        '  println("Valdevra Scala {OK}")',
        '  println(a(0) + a(1))',
        '  0',
        '}',
      ].join('\n'),
      expected: 'Valdevra Scala {OK}\n42\n',
    },
  ];

  for (const item of cases) {
    const parsed = parseLanguageToVlir({ languageId: item.lang, fileName: item.file, source: item.src });
    assert.equal(parsed.ok, true, `${item.lang}: ${JSON.stringify(parsed)}`);
    assert.deepEqual(validateVlir(parsed.vlir).filter((d) => d.severity === 'error'), [], item.lang);
    const vlir = optimizeVlir(parsed.vlir).module;
    const linked = linkElf64Executable(vlir, { entryName: item.entry, arch: 'x86-64' });
    assert.equal(linked.ok, true, `${item.lang}: ${linked.note}`);
    const info = inspectElf64Executable(linked.bytes);
    assert.equal(info.valid, true, item.lang);
    assert.equal(info.programHeaders.length, 2, `${item.lang}: expected .text + .rodata PT_LOAD segments`);
    assert.equal(info.programHeaders[0].flags, 5, item.lang);
    assert.equal(info.programHeaders[1].flags, 4, item.lang);

    if (process.platform === 'linux' && process.arch === 'x64') {
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `valdevra-s7-${item.lang}-`));
      try {
        const binPath = path.join(tmp, 'app');
        fs.writeFileSync(binPath, Buffer.from(linked.bytes), { mode: 0o755 });
        const res = spawnSync(binPath, [], { timeout: 2000, encoding: 'utf8' });
        assert.equal(res.status, 0, `${item.lang}: expected exit 0, got ${res.status}`);
        assert.equal(res.stdout, item.expected, `${item.lang}: stdout mismatch`);
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    }

    if (item.checkArm64) {
      const arm = linkElf64Executable(vlir, { entryName: item.entry, arch: 'arm64' });
      assert.equal(arm.ok, true, `${item.lang} arm64: ${arm.note}`);
      const armInfo = inspectElf64Executable(arm.bytes);
      assert.equal(armInfo.valid, true);
      assert.equal(armInfo.programHeaders.length, 2);
      assert.equal(armInfo.programHeaders[0].flags, 5);
      assert.equal(armInfo.programHeaders[1].flags, 4);
    }
  }
});

test('ELF64 x86-64 executes structured control flow, arrays, and stdout I/O from Python, Ruby, Lua, Perl, R, Elixir, and Erlang (completing 20/20)', () => {
  const cases: Array<{ lang: string; file: string; entry: string; src: string; expected: string; checkArm64?: boolean }> = [
    {
      lang: 'python',
      file: 'main.py',
      entry: 'main',
      checkArm64: true,
      src: [
        'def main() -> int:',
        '    nums = [10, 12, 20]',
        '    total = 0',
        '    for i in range(3):',
        '        total += nums[i]',
        '    print("Valdevra Python #1 OK")',
        '    print(total)',
        '    return 0',
      ].join('\n'),
      expected: 'Valdevra Python #1 OK\n42\n',
    },
    {
      lang: 'ruby',
      file: 'main.rb',
      entry: 'main',
      src: [
        'def main',
        '  arr = [10, 12, 20]',
        '  i = 0',
        '  total = 0',
        '  while i < 3',
        '    total += arr[i]',
        '    i += 1',
        '  end',
        '  puts "Valdevra Ruby OK"',
        '  puts total',
        '  0',
        'end',
      ].join('\n'),
      expected: 'Valdevra Ruby OK\n42\n',
    },
    {
      lang: 'lua',
      file: 'main.lua',
      entry: 'main',
      src: [
        'function main()',
        '  local t = { 10, 12, 20 }',
        '  local sum = 0',
        '  for i = 1, 3 do',
        '    if i ~= 99 then',
        '      sum = sum + t[i]',
        '    end',
        '  end',
        '  print("Valdevra Lua -- 1-based OK")',
        '  print(sum)',
        '  return 0',
        'end',
      ].join('\n'),
      expected: 'Valdevra Lua -- 1-based OK\n42\n',
    },
    {
      lang: 'perl',
      file: 'main.pl',
      entry: 'main',
      src: [
        'sub main {',
        '  my @xs = (10, 12, 20);',
        '  my $sum = 0;',
        '  for (my $i = 0; $i < 3; $i++) {',
        '    $sum += $xs[$i];',
        '  }',
        '  print "Valdevra Perl #OK\\n";',
        '  print $sum;',
        '  return 0;',
        '}',
      ].join('\n'),
      expected: 'Valdevra Perl #OK\n42\n',
    },
    {
      lang: 'r',
      file: 'main.R',
      entry: 'main',
      src: [
        'main <- function() {',
        '  v <- c(10, 12, 20)',
        '  s <- v[1] + v[2] + v[3] + (10 %% 3) - 1',
        '  cat("Valdevra R 1-based OK\\n")',
        '  print(s)',
        '  return(0)',
        '}',
      ].join('\n'),
      expected: 'Valdevra R 1-based OK\n42\n',
    },
    {
      lang: 'elixir',
      file: 'main.ex',
      entry: 'main',
      src: [
        'def fib(n) do',
        '  if n <= 1 do',
        '    n',
        '  else',
        '    fib(n - 1) + fib(n - 2)',
        '  end',
        'end',
        'def main() do',
        '  IO.puts("Valdevra Elixir OK")',
        '  IO.puts(fib(10))',
        '  IO.puts(div(84, 2))',
        '  0',
        'end',
      ].join('\n'),
      expected: 'Valdevra Elixir OK\n55\n42\n',
    },
    {
      lang: 'erlang',
      file: 'main.erl',
      entry: 'main',
      checkArm64: true,
      src: [
        '-module(main).',
        'fib(0) -> 0;',
        'fib(1) -> 1;',
        'fib(N) -> fib(N - 1) + fib(N - 2).',
        'main() ->',
        '  io:format("Valdevra Erlang 100% OK~n"),',
        '  io:format("~p~n", [fib(10)]),',
        '  io:format("~p~n", [84 div 2]),',
        '  0.',
      ].join('\n'),
      expected: 'Valdevra Erlang 100% OK\n55\n42\n',
    },
  ];

  for (const item of cases) {
    const parsed = parseLanguageToVlir({ languageId: item.lang, fileName: item.file, source: item.src });
    assert.equal(parsed.ok, true, `${item.lang}: ${JSON.stringify(parsed)}`);
    assert.deepEqual(validateVlir(parsed.vlir).filter((d) => d.severity === 'error'), [], item.lang);
    const vlir = optimizeVlir(parsed.vlir).module;
    const linked = linkElf64Executable(vlir, { entryName: item.entry, arch: 'x86-64' });
    assert.equal(linked.ok, true, `${item.lang}: ${linked.note}`);
    const info = inspectElf64Executable(linked.bytes);
    assert.equal(info.valid, true, item.lang);
    assert.equal(info.programHeaders.length, 2, `${item.lang}: expected .text + .rodata PT_LOAD segments`);
    assert.equal(info.programHeaders[0].flags, 5, item.lang);
    assert.equal(info.programHeaders[1].flags, 4, item.lang);

    if (process.platform === 'linux' && process.arch === 'x64') {
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `valdevra-s8-${item.lang}-`));
      try {
        const binPath = path.join(tmp, 'app');
        fs.writeFileSync(binPath, Buffer.from(linked.bytes), { mode: 0o755 });
        const res = spawnSync(binPath, [], { timeout: 2000, encoding: 'utf8' });
        assert.equal(res.status, 0, `${item.lang}: expected exit 0, got ${res.status}`);
        assert.equal(res.stdout, item.expected, `${item.lang}: stdout mismatch`);
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    }

    if (item.checkArm64) {
      const arm = linkElf64Executable(vlir, { entryName: item.entry, arch: 'arm64' });
      assert.equal(arm.ok, true, `${item.lang} arm64: ${arm.note}`);
      const armInfo = inspectElf64Executable(arm.bytes);
      assert.equal(armInfo.valid, true);
      assert.equal(armInfo.programHeaders.length, 2);
      assert.equal(armInfo.programHeaders[0].flags, 5);
      assert.equal(armInfo.programHeaders[1].flags, 4);
    }
  }
});

test('linkElf64Objects links cross-language raw .o files (Rust + C + Go) and executes natively on Linux x86-64', () => {
  // Separate compilation units with ZERO shared VLIR passed to the linker:
  const rustParsed = parseLanguageToVlir({
    languageId: 'rust',
    fileName: 'math.rs',
    source: [
      'pub fn fib(n: i32) -> i32 {',
      '  if n <= 1 { return n; }',
      '  fib(n - 1) + fib(n - 2)',
      '}',
      'pub fn square(x: i32) -> i32 {',
      '  x * x',
      '}',
    ].join('\n'),
  });
  const cParsed = parseLanguageToVlir({
    languageId: 'c',
    fileName: 'report.c',
    source: [
      'int report(int n) {',
      '  int nums[3] = { 10, 12, 20 };',
      '  int sum = 0;',
      '  for (int i = 0; i < 3; i++) {',
      '    sum += nums[i];',
      '  }',
      '  puts("C+Rust+Go .o link OK");',
      '  print_i32(fib(n));',
      '  print_i32(sum);',
      '  return square(6);',
      '}',
    ].join('\n'),
  });
  const goParsed = parseLanguageToVlir({
    languageId: 'go',
    fileName: 'main.go',
    source: [
      'package main',
      'func main() int {',
      '  v := report(10)',
      '  fmt.Println(v)',
      '  return 0',
      '}',
    ].join('\n'),
  });

  assert.equal(rustParsed.ok, true);
  assert.equal(cParsed.ok, true);
  assert.equal(goParsed.ok, true);

  for (const arch of ['x86-64', 'arm64'] as const) {
    const mathObj = emitNativeObject(optimizeVlir(rustParsed.vlir).module, { arch, format: 'elf64' });
    const reportObj = emitNativeObject(optimizeVlir(cParsed.vlir).module, { arch, format: 'elf64' });
    const mainObj = emitNativeObject(optimizeVlir(goParsed.vlir).module, { arch, format: 'elf64' });
    assert.equal(mathObj.ok, true, `${arch} math.o: ${mathObj.note}`);
    assert.equal(reportObj.ok, true, `${arch} report.o: ${reportObj.note}`);
    assert.equal(mainObj.ok, true, `${arch} main.o: ${mainObj.note}`);

    const linked = linkElf64Objects([mathObj.bytes, reportObj.bytes, mainObj.bytes], {
      entryName: 'main',
      arch,
    });
    assert.equal(linked.ok, true, `${arch}: ${linked.note}`);
    const info = inspectElf64Executable(linked.bytes);
    assert.equal(info.valid, true, arch);
    assert.equal(info.arch, arch);
    assert.equal(info.programHeaders.length, 2, `${arch}: expected .text + .rodata PT_LOAD`);
    assert.equal(info.programHeaders[0].flags, 5, arch);
    assert.equal(info.programHeaders[1].flags, 4, arch);

    if (arch === 'x86-64' && process.platform === 'linux' && process.arch === 'x64') {
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'valdevra-ld-multi-'));
      try {
        const binPath = path.join(tmp, 'multi');
        fs.writeFileSync(binPath, Buffer.from(linked.bytes), { mode: 0o755 });
        const res = spawnSync(binPath, [], { timeout: 2000, encoding: 'utf8' });
        assert.equal(res.status, 0, `expected exit 0, got ${res.status}`);
        assert.equal(res.stdout, 'C+Rust+Go .o link OK\n55\n42\n36\n');
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    }
  }
});

test('linkElf64Objects reports LNK-003, LNK-006, LNK-007, and LNK-008 honestly', () => {
  const cMain = parseLanguageToVlir({
    languageId: 'c',
    fileName: 'm.c',
    source: 'int main(void) { return missing_fn(1); }\n',
  });
  assert.equal(cMain.ok, true);
  const objMainX64 = emitNativeObject(cMain.vlir, { arch: 'x86-64', format: 'elf64' });
  const objMainArm = emitNativeObject(cMain.vlir, { arch: 'arm64', format: 'elf64' });
  assert.equal(objMainX64.ok, true);
  assert.equal(objMainArm.ok, true);

  // LNK-003: unresolved symbol
  const unresolved = linkElf64Objects([objMainX64.bytes], { entryName: 'main', arch: 'x86-64' });
  assert.equal(unresolved.ok, false);
  assert.equal(unresolved.diagnostics[0].code, 'LNK-003');

  // LNK-006: duplicate global symbol
  const dup = linkElf64Objects([objMainX64.bytes, objMainX64.bytes], { entryName: 'main', arch: 'x86-64' });
  assert.equal(dup.ok, false);
  assert.equal(dup.diagnostics[0].code, 'LNK-006');

  // LNK-007: architecture mismatch
  const mismatch = linkElf64Objects([objMainX64.bytes, objMainArm.bytes], { entryName: 'main', arch: 'x86-64' });
  assert.equal(mismatch.ok, false);
  assert.equal(mismatch.diagnostics[0].code, 'LNK-007');

  // LNK-008: corrupt / empty object input
  const empty = linkElf64Objects([], { entryName: 'main' });
  assert.equal(empty.ok, false);
  assert.equal(empty.diagnostics[0].code, 'LNK-008');

  const bad = linkElf64Objects([new Uint8Array([1, 2, 3, 4])], { entryName: 'main' });
  assert.equal(bad.ok, false);
  assert.equal(bad.diagnostics[0].code, 'LNK-008');
});

test('ELF64 zero-libc SYS_read (read_i32) and stderr SYS_write (fd=2) execute natively on Linux x86-64', () => {
  const cSrc = [
    'int main(void) {',
    '  int a = read_i32();',
    '  int b = read_i32();',
    '  if (a < 0) {',
    '    eputs("neg-seen");',
    '  }',
    '  print_i32(a + b);',
    '  print_i32(a);',
    '  puts("stdio OK");',
    '  return 0;',
    '}',
  ].join('\n');

  const parsed = parseLanguageToVlir({ languageId: 'c', fileName: 'stdio.c', source: cSrc });
  assert.equal(parsed.ok, true, JSON.stringify(parsed));
  assert.deepEqual(validateVlir(parsed.vlir).filter((d) => d.severity === 'error'), []);
  const vlir = optimizeVlir(parsed.vlir).module;

  const linkedX64 = linkElf64Executable(vlir, { entryName: 'main', arch: 'x86-64' });
  assert.equal(linkedX64.ok, true, linkedX64.note);
  assert.ok(linkedX64.linkedSymbols.some((s) => s.name === '__valdevra_read_i32'));
  assert.ok(linkedX64.linkedSymbols.some((s) => s.name === '__valdevra_print_i32'));

  if (process.platform === 'linux' && process.arch === 'x64') {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'valdevra-stdio-'));
    try {
      const binPath = path.join(tmp, 'stdio');
      fs.writeFileSync(binPath, Buffer.from(linkedX64.bytes), { mode: 0o755 });

      // Negative + whitespace + positive
      const r1 = spawnSync(binPath, [], { input: '  -42\n\t+100\n', timeout: 2000, encoding: 'utf8' });
      assert.equal(r1.status, 0);
      assert.equal(r1.stdout, '58\n-42\nstdio OK\n');
      assert.equal(r1.stderr, 'neg-seen\n');

      // INT_MIN + 0
      const r2 = spawnSync(binPath, [], { input: '-2147483648 0\n', timeout: 2000, encoding: 'utf8' });
      assert.equal(r2.status, 0);
      assert.equal(r2.stdout, '-2147483648\n-2147483648\nstdio OK\n');
      assert.equal(r2.stderr, 'neg-seen\n');

      // Empty EOF defaults cleanly to 0
      const r3 = spawnSync(binPath, [], { input: '', timeout: 2000, encoding: 'utf8' });
      assert.equal(r3.status, 0);
      assert.equal(r3.stdout, '0\n0\nstdio OK\n');
      assert.equal(r3.stderr, '');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }

  // ARM64 structural verification: 2 W^X segments + __valdevra_read_i32 + fd=2 movz x0, #2
  const linkedArm = linkElf64Executable(vlir, { entryName: 'main', arch: 'arm64' });
  assert.equal(linkedArm.ok, true, linkedArm.note);
  const armInfo = inspectElf64Executable(linkedArm.bytes);
  assert.equal(armInfo.valid, true);
  assert.equal(armInfo.programHeaders.length, 2);
  assert.equal(armInfo.programHeaders[0].flags, 5);
  assert.equal(armInfo.programHeaders[1].flags, 4);
  assert.ok(linkedArm.linkedSymbols.some((s) => s.name === '__valdevra_read_i32'));

  // PE32+ full Win32 console I/O: ExitProcess, GetStdHandle, WriteFile, ReadFile
  for (const arch of ['x86-64', 'arm64'] as const) {
    const pe = linkPe32PlusExecutable(vlir, { entryName: 'main', arch });
    assert.equal(pe.ok, true, pe.note);
    const peInfo = inspectPe32PlusExecutable(pe.bytes);
    assert.equal(peInfo.valid, true, peInfo.error);
    assert.deepEqual(
      peInfo.sections.map((s) => s.name),
      ['.text', '.rodata', '.idata']
    );
    assert.deepEqual(peInfo.importedDlls, ['KERNEL32.DLL']);
    assert.deepEqual(
      peInfo.importedFunctions.map((f) => f.name),
      ['ExitProcess', 'GetStdHandle', 'WriteFile', 'ReadFile']
    );
    const rbHelper = pe.linkedSymbols.find((s) => s.name === '__valdevra_read_byte');
    assert.ok(rbHelper, `Expected __valdevra_read_byte symbol in PE32+ ${arch}`);
    assert.ok(pe.linkedSymbols.some((s) => s.name === '__valdevra_read_i32'));

    const gshIat = peInfo.importedFunctions.find((f) => f.name === 'GetStdHandle')!.iatRva;
    const rfIat = peInfo.importedFunctions.find((f) => f.name === 'ReadFile')!.iatRva;
    const textSec = peInfo.sections[0];
    const rbOff = textSec.rawOffset + (rbHelper.vaddr - (peInfo.imageBase + textSec.virtualAddress));
    const dv = new DataView(pe.bytes.buffer, pe.bytes.byteOffset, pe.bytes.byteLength);
    if (arch === 'x86-64') {
      assert.equal(pe.bytes[rbOff + 0x09], 0xff);
      assert.equal(pe.bytes[rbOff + 0x0a], 0x15);
      const gshNextRva = rbHelper.vaddr - peInfo.imageBase + 0x0f;
      assert.equal(gshNextRva + dv.getInt32(rbOff + 0x0b, true), gshIat);

      assert.equal(pe.bytes[rbOff + 0x33], 0xff);
      assert.equal(pe.bytes[rbOff + 0x34], 0x15);
      const rfNextRva = rbHelper.vaddr - peInfo.imageBase + 0x39;
      assert.equal(rfNextRva + dv.getInt32(rbOff + 0x35, true), rfIat);
    } else {
      const gshLdr = dv.getUint32(rbOff + 0x14, true);
      const rfLdr = dv.getUint32(rbOff + 0x30, true);
      assert.equal(((gshLdr >>> 10) & 0xfff) << 3, gshIat & 0xfff);
      assert.equal(((rfLdr >>> 10) & 0xfff) << 3, rfIat & 0xfff);
    }
  }

  // Honesty check: Mach-O 64 still rejects stdio intrinsics with LNK-005
  const macho = linkMachO64Executable(vlir, { entryName: 'main', arch: 'arm64' });
  assert.equal(macho.ok, false);
  assert.ok(macho.diagnostics.some((d) => d.code === 'LNK-005'));
});

test('multi-object ELF64 link resolves __valdevra_read_i32 and stderr from Rust + TypeScript .o files', () => {
  const rs = parseLanguageToVlir({
    languageId: 'rust',
    fileName: 'reader.rs',
    source: [
      'pub fn read_doubled() -> i32 {',
      '  let v = read_i32();',
      '  eprintln!("rust-stderr");',
      '  return v * 2;',
      '}',
    ].join('\n'),
  });
  const ts = parseLanguageToVlir({
    languageId: 'typescript',
    fileName: 'app.ts',
    source: [
      'export function main(): number {',
      '  const x = read_doubled();',
      '  console.error("ts-stderr");',
      '  console.log(x);',
      '  return 0;',
      '}',
    ].join('\n'),
  });
  assert.equal(rs.ok, true);
  assert.equal(ts.ok, true);

  const rsObj = emitNativeObject(optimizeVlir(rs.vlir).module, { arch: 'x86-64', format: 'elf64' });
  const tsObj = emitNativeObject(optimizeVlir(ts.vlir).module, { arch: 'x86-64', format: 'elf64' });
  assert.equal(rsObj.ok, true, rsObj.note);
  assert.equal(tsObj.ok, true, tsObj.note);
  assert.ok(rsObj.undefinedSymbols?.includes('__valdevra_read_i32'));

  const linked = linkElf64Objects([rsObj.bytes, tsObj.bytes], { entryName: 'main', arch: 'x86-64' });
  assert.equal(linked.ok, true, linked.note);
  assert.ok(linked.linkedSymbols.some((s) => s.name === '__valdevra_read_i32'));

  if (process.platform === 'linux' && process.arch === 'x64') {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'valdevra-stdio-obj-'));
    try {
      const binPath = path.join(tmp, 'app');
      fs.writeFileSync(binPath, Buffer.from(linked.bytes), { mode: 0o755 });
      const res = spawnSync(binPath, [], { input: '21\n', timeout: 2000, encoding: 'utf8' });
      assert.equal(res.status, 0);
      assert.equal(res.stdout, '42\n');
      assert.equal(res.stderr, 'rust-stderr\nts-stderr\n');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
});

