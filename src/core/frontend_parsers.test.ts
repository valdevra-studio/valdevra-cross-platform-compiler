import test from 'node:test';
import assert from 'node:assert/strict';
import { SUPPORTED_FRONTEND_LANGUAGES, parseLanguageToVlir } from './frontend_parsers';
import { validateVlir } from './vlir';

test('parseLanguageToVlir handles all 20 registered programming languages with language-specific grammars', () => {
  const cases = [
    { languageId: 'typescript', fileName: 'calc.ts', source: 'export function sub(a: number, b: number): number { return a - b; }\n', expected: ['sub'] },
    { languageId: 'javascript', fileName: 'calc.js', source: 'export function add(a, b) { return a + b; }\n', expected: ['add'] },
    { languageId: 'php', fileName: 'Calc.php', source: '<?php\n# PHP comment\nfunction mul(int $a, int $b): int { return $a * $b; }\n', expected: ['mul'] },
    { languageId: 'python', fileName: 'math.py', source: '# Python comment\ndef div_floor(a: int, b: int) -> int:\n    return a // b\ndef main() -> int:\n    return 10 + 5\n', expected: ['div_floor', 'main'] },
    { languageId: 'java', fileName: 'Calc.java', source: 'public static int add(int a, int b) { return a + b; }\n', expected: ['add'] },
    { languageId: 'csharp', fileName: 'Calc.cs', source: 'public static int Mul(int a, int b) => a * b;\npublic static int Main() { return 7; }\n', expected: ['Mul', 'Main'] },
    { languageId: 'go', fileName: 'main.go', source: '// Go comment\nfunc Add(a int32, b int32) int32 { return a + b }\nfunc main() int32 { return 42 }\n', expected: ['Add', 'main'] },
    { languageId: 'rust', fileName: 'lib.rs', source: '// Rust comment\npub fn add(a: i32, b: i32) -> i32 { a + b }\npub fn main() -> i32 { 6 * 7 }\n', expected: ['add', 'main'] },
    { languageId: 'ruby', fileName: 'calc.rb', source: '# Ruby comment\ndef add(a, b)\n  a + b\nend\n', expected: ['add'] },
    { languageId: 'kotlin', fileName: 'Calc.kt', source: 'fun add(a: Int, b: Int): Int = a + b\n', expected: ['add'] },
    { languageId: 'swift', fileName: 'Calc.swift', source: 'func add(_ a: Int, _ b: Int) -> Int { return a + b }\n', expected: ['add'] },
    { languageId: 'dart', fileName: 'calc.dart', source: 'int add(int a, int b) => a + b;\n', expected: ['add'] },
    { languageId: 'c', fileName: 'calc.c', source: '/* C comment */\nint mix(int a, int b) { return (a ^ b) + (a & b); }\nint main(void) { return 99; }\n', expected: ['mix', 'main'] },
    { languageId: 'cpp', fileName: 'calc.cpp', source: 'inline int32_t sub(int32_t a, int32_t b) { return a - b; }\n', expected: ['sub'] },
    { languageId: 'scala', fileName: 'Calc.scala', source: 'def add(a: Int, b: Int): Int = a + b\n', expected: ['add'] },
    { languageId: 'elixir', fileName: 'calc.ex', source: '# Elixir comment\ndef add(a, b) do\n  a + b\nend\n', expected: ['add'] },
    { languageId: 'erlang', fileName: 'calc.erl', source: '% Erlang comment\nquot(A, B) -> A div B.\n', expected: ['quot'] },
    { languageId: 'lua', fileName: 'calc.lua', source: '-- Lua comment\nfunction idiv(a, b)\n  return a // b\nend\n', expected: ['idiv'] },
    { languageId: 'perl', fileName: 'calc.pl', source: '# Perl comment\nsub add { my ($a, $b) = @_; return $a + $b; }\n', expected: ['add'] },
    { languageId: 'r', fileName: 'calc.R', source: '# R comment\nadd <- function(a, b) { return(a + b) }\n', expected: ['add'] },
  ];

  assert.equal(SUPPORTED_FRONTEND_LANGUAGES.length, 20);
  assert.deepEqual(
    cases.map((c) => c.languageId).sort(),
    [...SUPPORTED_FRONTEND_LANGUAGES].sort()
  );

  for (const c of cases) {
    const res = parseLanguageToVlir({ languageId: c.languageId, fileName: c.fileName, source: c.source });
    assert.equal(res.ok, true, `${c.languageId} failed to parse`);
    assert.deepEqual(
      res.vlir.functions.map((f) => f.name),
      c.expected,
      `${c.languageId} mismatch`
    );
    assert.deepEqual(validateVlir(res.vlir), [], `${c.languageId} produced invalid VLIR`);
    assert.equal(res.vlir.metadata.owner, 'Valdevra Studio');
    assert.equal(res.vlir.metadata.thirdPartyDependencies, 0);
  }
});
