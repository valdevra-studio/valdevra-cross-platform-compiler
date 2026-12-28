import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { parseLanguageToVlir } from './frontend_parsers';
import { inspectElf64Executable, linkElf64Executable } from './linker';
import { runCliCommand } from './pipeline';
import { optimizeVlir } from './vlir';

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
