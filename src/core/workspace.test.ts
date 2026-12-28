import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildProjectConfigJson,
  createStarterContent,
  exportWorkspaceSnapshot,
  inferLanguageFromFileName,
  normalizeWorkspacePath,
  parseWorkspaceSnapshot,
  validateWorkspaceFileName,
} from './workspace';

test('normalizeWorkspacePath strips leading slashes and normalizes separators', () => {
  assert.equal(normalizeWorkspacePath('  /src\\utils//helper.ts '), 'src/utils/helper.ts');
});

test('validateWorkspaceFileName rejects invalid and duplicate paths', () => {
  assert.match(validateWorkspaceFileName('', []) ?? '', /Enter a file path/);
  assert.match(validateWorkspaceFileName('../secret.ts', []) ?? '', /traversal/);
  assert.match(validateWorkspaceFileName('.env', []) ?? '', /traversal/);
  assert.match(validateWorkspaceFileName('src/.env.ts', []) ?? '', /traversal/);
  assert.match(validateWorkspaceFileName('src/noext', []) ?? '', /extension/);
  assert.match(validateWorkspaceFileName('src/app.ts', ['src/app.ts']) ?? '', /already exists/);
  assert.match(validateWorkspaceFileName('src/bad name.ts', []) ?? '', /letters, numbers/);
  assert.equal(validateWorkspaceFileName('src/helper.ts', ['src/app.ts']), null);
});

test('inferLanguageFromFileName detects web, native, and scripting languages accurately', () => {
  assert.equal(inferLanguageFromFileName('src/helper.ts').languageId, 'typescript');
  assert.equal(inferLanguageFromFileName('native/math.c').languageId, 'c');
  assert.equal(inferLanguageFromFileName('native/core.cpp').languageId, 'cpp');
  assert.equal(inferLanguageFromFileName('scripts/run.py').group, 'scripting');
  assert.equal(inferLanguageFromFileName('ios/View.swift').defaultTarget, 'ios-arm64');
  assert.equal(inferLanguageFromFileName('analytics/stats.R').languageId, 'r');
  assert.equal(inferLanguageFromFileName('config/mod.cts').languageId, 'typescript');
  assert.equal(inferLanguageFromFileName('config/mod.cjs').languageId, 'javascript');
  assert.equal(inferLanguageFromFileName('views/home.phtml').languageId, 'php');
  assert.equal(inferLanguageFromFileName('build.gradle.kts').languageId, 'kotlin');
  assert.equal(inferLanguageFromFileName('stubs/api.pyi').languageId, 'python');
  assert.equal(inferLanguageFromFileName('include/types.hrl').languageId, 'erlang');
  assert.equal(inferLanguageFromFileName('lib/Helper.pm').languageId, 'perl');
});

test('createStarterContent produces valid language-appropriate code', () => {
  assert.match(createStarterContent('c', 'native/calc.c'), /#include <stdio\.h>/);
  assert.match(createStarterContent('typescript', 'src/math.ts'), /export function describeMath/);
  assert.match(createStarterContent('html', 'public/about.html'), /<!doctype html>/i);
  assert.match(createStarterContent('ruby', 'scripts/task.rb'), /^# scripts\/task\.rb/);
  assert.match(createStarterContent('elixir', 'lib/app.ex'), /defmodule App/);
  assert.match(createStarterContent('erlang', 'src/srv.erl'), /-module\(srv\)\./);
  assert.match(createStarterContent('lua', 'scripts/mod.lua'), /^-- scripts\/mod\.lua/);
  assert.match(createStarterContent('r', 'stats/calc.R'), /calc_summary <- function/);
  assert.match(createStarterContent('java', 'Main.java'), /public class Main/);
  assert.match(createStarterContent('kotlin', 'Main.kt'), /fun main\(\)/);
  assert.match(createStarterContent('c', 'native/123-math.c'), /int mod_123_math_compute/);
  assert.match(createStarterContent('java', '01App.java'), /public class Mod_01App/);
});

test('exportWorkspaceSnapshot computes deterministic digests and project config', () => {
  const files = [
    {
      id: 'ts-app',
      fileName: 'src/app.ts',
      languageId: 'typescript',
      defaultTarget: 'web',
      label: 'TypeScript',
      group: 'web-project' as const,
      content: 'export const x = 1;\n',
    },
    {
      id: 'c-main',
      fileName: 'native/main.c',
      languageId: 'c',
      defaultTarget: 'linux-x64',
      label: 'C',
      group: 'native-and-vm' as const,
      content: 'int main(void) { return 0; }\n',
    },
  ];
  const buffers = {
    'ts-app': 'export const x = 42;\n',
  };

  const config = buildProjectConfigJson('my-app', files, true);
  assert.equal(config.fileCount, 2);
  assert.deepEqual(config.languages, ['c', 'typescript']);

  const snap = exportWorkspaceSnapshot('my-app', files, buffers, true);
  assert.equal(snap.schema, 'valdevra.workspace.v1');
  assert.equal(snap.fileCount, 2);
  assert.equal(snap.files[0].content, 'export const x = 42;\n');
  assert.equal(snap.files[0].digest.length, 64);
  assert.equal(snap.files[1].content, 'int main(void) { return 0; }\n');

  const roundTrip = parseWorkspaceSnapshot(JSON.stringify(snap));
  assert.equal(roundTrip.ok, true);
  assert.equal(roundTrip.files?.length, 2);
  assert.equal(roundTrip.files?.[0].content, 'export const x = 42;\n');
});

test('parseWorkspaceSnapshot rejects invalid JSON, wrong schema, and traversal paths', () => {
  assert.equal(parseWorkspaceSnapshot('{not-json').ok, false);
  assert.match(parseWorkspaceSnapshot('{"schema":"other"}').error ?? '', /Unsupported snapshot schema/);
  const traversal = JSON.stringify({
    schema: 'valdevra.workspace.v1',
    files: [{ fileName: '../etc/passwd', content: 'x' }],
  });
  assert.match(parseWorkspaceSnapshot(traversal).error ?? '', /unsafe file path/);
  const nestedHidden = JSON.stringify({
    schema: 'valdevra.workspace.v1',
    files: [{ fileName: 'src/.env', content: 'SECRET=1' }],
  });
  assert.match(parseWorkspaceSnapshot(nestedHidden).error ?? '', /unsafe file path/);
  const badChars = JSON.stringify({
    schema: 'valdevra.workspace.v1',
    files: [{ fileName: 'src/<script>.ts', content: 'x' }],
  });
  assert.match(parseWorkspaceSnapshot(badChars).error ?? '', /unsafe file path/);
  const oversized = JSON.stringify({
    schema: 'valdevra.workspace.v1',
    files: [{ fileName: 'src/huge.ts', content: 'a'.repeat(512_001) }],
  });
  assert.match(parseWorkspaceSnapshot(oversized).error ?? '', /512 KB/);
  const unknownTarget = parseWorkspaceSnapshot(
    JSON.stringify({
      schema: 'valdevra.workspace.v1',
      files: [{ fileName: 'src/app.rs', languageId: 'rust', defaultTarget: 'mars-riscv', content: 'fn main() {}' }],
    })
  );
  assert.equal(unknownTarget.ok, true);
  assert.equal(unknownTarget.files?.[0]?.defaultTarget, 'linux-x64');
});
