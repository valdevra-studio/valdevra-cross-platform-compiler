/**
 * Pure workspace file utilities for Valdevra Cross-Platform Compiler.
 * Handles custom file validation, extension-to-language inference, starter
 * templates, and reproducible workspace snapshot export. Zero DOM dependencies.
 */

import { deterministicDigest } from './digest';
import { getLanguageById, getTargetById } from './registry';
import type { SampleFile } from './samples';

export interface WorkspaceFile extends SampleFile {
  isCustom?: boolean;
}

export interface WorkspaceSnapshot {
  schema: 'valdevra.workspace.v1';
  projectName: string;
  exportedAt: string;
  fileCount: number;
  config: Record<string, unknown>;
  files: Array<{
    fileName: string;
    languageId: string;
    group: SampleFile['group'];
    defaultTarget: string;
    bytes: number;
    digest: string;
    content: string;
  }>;
}

const EXTENSION_MAP: Array<{ ext: string; languageId: string; label: string; group: SampleFile['group']; defaultTarget: string }> = [
  { ext: '.ts', languageId: 'typescript', label: 'TypeScript', group: 'web-project', defaultTarget: 'web' },
  { ext: '.tsx', languageId: 'typescript', label: 'TypeScript', group: 'web-project', defaultTarget: 'web' },
  { ext: '.mts', languageId: 'typescript', label: 'TypeScript', group: 'web-project', defaultTarget: 'web' },
  { ext: '.cts', languageId: 'typescript', label: 'TypeScript', group: 'web-project', defaultTarget: 'web' },
  { ext: '.js', languageId: 'javascript', label: 'JavaScript', group: 'web-project', defaultTarget: 'web' },
  { ext: '.jsx', languageId: 'javascript', label: 'JavaScript', group: 'web-project', defaultTarget: 'web' },
  { ext: '.mjs', languageId: 'javascript', label: 'JavaScript', group: 'web-project', defaultTarget: 'web' },
  { ext: '.cjs', languageId: 'javascript', label: 'JavaScript', group: 'web-project', defaultTarget: 'web' },
  { ext: '.html', languageId: 'html', label: 'HTML', group: 'web-project', defaultTarget: 'web' },
  { ext: '.htm', languageId: 'html', label: 'HTML', group: 'web-project', defaultTarget: 'web' },
  { ext: '.css', languageId: 'css', label: 'CSS', group: 'web-project', defaultTarget: 'web' },
  { ext: '.json', languageId: 'json', label: 'JSON', group: 'web-project', defaultTarget: 'web' },
  { ext: '.php', languageId: 'php', label: 'PHP', group: 'web-project', defaultTarget: 'linux-x64' },
  { ext: '.phtml', languageId: 'php', label: 'PHP', group: 'web-project', defaultTarget: 'linux-x64' },
  { ext: '.cpp', languageId: 'cpp', label: 'C++', group: 'native-and-vm', defaultTarget: 'linux-x64' },
  { ext: '.cc', languageId: 'cpp', label: 'C++', group: 'native-and-vm', defaultTarget: 'linux-x64' },
  { ext: '.cxx', languageId: 'cpp', label: 'C++', group: 'native-and-vm', defaultTarget: 'linux-x64' },
  { ext: '.hpp', languageId: 'cpp', label: 'C++', group: 'native-and-vm', defaultTarget: 'linux-x64' },
  { ext: '.c', languageId: 'c', label: 'C', group: 'native-and-vm', defaultTarget: 'linux-x64' },
  { ext: '.h', languageId: 'c', label: 'C', group: 'native-and-vm', defaultTarget: 'linux-x64' },
  { ext: '.rs', languageId: 'rust', label: 'Rust', group: 'native-and-vm', defaultTarget: 'linux-x64' },
  { ext: '.go', languageId: 'go', label: 'Go', group: 'native-and-vm', defaultTarget: 'linux-x64' },
  { ext: '.java', languageId: 'java', label: 'Java', group: 'native-and-vm', defaultTarget: 'linux-x64' },
  { ext: '.cs', languageId: 'csharp', label: 'C#', group: 'native-and-vm', defaultTarget: 'windows-x64' },
  { ext: '.kt', languageId: 'kotlin', label: 'Kotlin', group: 'native-and-vm', defaultTarget: 'android-arm64' },
  { ext: '.kts', languageId: 'kotlin', label: 'Kotlin', group: 'native-and-vm', defaultTarget: 'android-arm64' },
  { ext: '.swift', languageId: 'swift', label: 'Swift', group: 'native-and-vm', defaultTarget: 'ios-arm64' },
  { ext: '.dart', languageId: 'dart', label: 'Dart', group: 'native-and-vm', defaultTarget: 'android-arm64' },
  { ext: '.scala', languageId: 'scala', label: 'Scala', group: 'native-and-vm', defaultTarget: 'linux-x64' },
  { ext: '.py', languageId: 'python', label: 'Python', group: 'scripting', defaultTarget: 'linux-x64' },
  { ext: '.pyi', languageId: 'python', label: 'Python', group: 'scripting', defaultTarget: 'linux-x64' },
  { ext: '.rb', languageId: 'ruby', label: 'Ruby', group: 'scripting', defaultTarget: 'linux-x64' },
  { ext: '.ex', languageId: 'elixir', label: 'Elixir', group: 'scripting', defaultTarget: 'linux-x64' },
  { ext: '.exs', languageId: 'elixir', label: 'Elixir', group: 'scripting', defaultTarget: 'linux-x64' },
  { ext: '.erl', languageId: 'erlang', label: 'Erlang', group: 'scripting', defaultTarget: 'linux-x64' },
  { ext: '.hrl', languageId: 'erlang', label: 'Erlang', group: 'scripting', defaultTarget: 'linux-x64' },
  { ext: '.lua', languageId: 'lua', label: 'Lua', group: 'scripting', defaultTarget: 'linux-x64' },
  { ext: '.pl', languageId: 'perl', label: 'Perl', group: 'scripting', defaultTarget: 'linux-x64' },
  { ext: '.pm', languageId: 'perl', label: 'Perl', group: 'scripting', defaultTarget: 'linux-x64' },
  { ext: '.r', languageId: 'r', label: 'R', group: 'scripting', defaultTarget: 'linux-x64' },
];

export function normalizeWorkspacePath(raw: string): string {
  return raw.trim().replace(/\\/g, '/').replace(/^\/+/, '').replace(/\/{2,}/g, '/');
}

export function validateWorkspaceFileName(raw: string, existingFileNames: string[]): string | null {
  const cleaned = normalizeWorkspacePath(raw);
  if (!cleaned) {
    return 'Enter a file path such as src/helper.ts or native/math.c.';
  }
  if (cleaned.length > 96) {
    return 'File path must be 96 characters or fewer.';
  }
  if (cleaned.split('/').some((seg) => seg === '..' || seg.startsWith('.'))) {
    return 'Relative traversal and hidden dotfiles are not allowed.';
  }
  if (!/^[A-Za-z0-9_./-]+$/.test(cleaned)) {
    return 'Use only letters, numbers, slashes, dots, hyphens, or underscores.';
  }
  if (cleaned.endsWith('/')) {
    return 'Include a filename with an extension (for example, src/helper.ts).';
  }
  const baseName = cleaned.split('/').pop() ?? '';
  if (!baseName.includes('.') || baseName.endsWith('.')) {
    return 'Include a file extension so the compiler can detect the language.';
  }
  const exists = existingFileNames.some((n) => n.toLowerCase() === cleaned.toLowerCase());
  if (exists) {
    return `A file named "${cleaned}" already exists in the workspace.`;
  }
  return null;
}

export function inferLanguageFromFileName(fileName: string): {
  languageId: string;
  label: string;
  group: SampleFile['group'];
  defaultTarget: string;
} {
  const lower = fileName.toLowerCase();
  const matched = EXTENSION_MAP.find((entry) => lower.endsWith(entry.ext));
  if (matched) {
    return {
      languageId: matched.languageId,
      label: matched.label,
      group: matched.group,
      defaultTarget: matched.defaultTarget,
    };
  }
  return {
    languageId: 'typescript',
    label: 'TypeScript',
    group: 'web-project',
    defaultTarget: 'web',
  };
}

export function groupForLanguage(languageId: string): SampleFile['group'] {
  const match = EXTENSION_MAP.find((entry) => entry.languageId === languageId);
  return match?.group ?? 'native-and-vm';
}

export function defaultTargetForLanguage(languageId: string): string {
  const match = EXTENSION_MAP.find((entry) => entry.languageId === languageId);
  return match?.defaultTarget ?? 'linux-x64';
}

export function createStarterContent(languageId: string, fileName: string): string {
  const base = fileName.split('/').pop()?.replace(/\.[^.]+$/, '') || 'module';
  const rawIdent = base.replace(/[^A-Za-z0-9_]/g, '_') || 'module';
  const safeIdent = /^[0-9]/.test(rawIdent) ? `mod_${rawIdent}` : rawIdent;

  switch (languageId) {
    case 'typescript':
      return `export interface ModuleInfo {\n  name: string;\n  version: number;\n}\n\nexport function describe${safeIdent.charAt(0).toUpperCase()}${safeIdent.slice(1)}(): ModuleInfo {\n  const version = 1 + 0;\n  return { name: '${base}', version };\n}\n`;
    case 'javascript':
      return `export function run${safeIdent.charAt(0).toUpperCase()}${safeIdent.slice(1)}(value = 1) {\n  return value * 2;\n}\n`;
    case 'html':
      return `<!doctype html>\n<html lang="en">\n  <head>\n    <meta charset="UTF-8" />\n    <meta name="viewport" content="width=device-width, initial-scale=1.0" />\n    <title>${base}</title>\n    <meta name="description" content="Generated in Valdevra Compiler." />\n  </head>\n  <body>\n    <main>\n      <h1>${base}</h1>\n    </main>\n  </body>\n</html>\n`;
    case 'css':
      return `.${safeIdent} {\n  display: grid;\n  gap: 1rem;\n  padding: 1.5rem;\n}\n`;
    case 'json':
      return `{\n  "name": "${base}",\n  "version": "1.0.0"\n}\n`;
    case 'php':
      return `<?php\ndeclare(strict_types=1);\n\nfunction ${safeIdent}_status(): array\n{\n    return ['module' => '${base}', 'ok' => true];\n}\n`;
    case 'c':
      return `#include <stdio.h>\n\nint ${safeIdent}_compute(int x) {\n    return x * 2;\n}\n\nint main(void) {\n    printf("${base}: %d\\n", ${safeIdent}_compute(21));\n    return 0;\n}\n`;
    case 'cpp':
      return `#include <iostream>\n\nint ${safeIdent}_compute(int x) {\n    return x * 2;\n}\n\nint main() {\n    std::cout << "${base}: " << ${safeIdent}_compute(21) << std::endl;\n    return 0;\n}\n`;
    case 'rust':
      return `pub fn ${safeIdent}_value() -> i32 {\n    42\n}\n`;
    case 'go':
      return `package main\n\nimport "fmt"\n\nfunc main() {\n    fmt.Println("${base}")\n}\n`;
    case 'python':
      return `def ${safeIdent}_summary(value: int = 21) -> int:\n    return value * 2\n\n\nif __name__ == "__main__":\n    print(${safeIdent}_summary())\n`;
    case 'perl':
      return `use strict;\nuse warnings;\n\nprint "${base}\\n";\n`;
    case 'java':
      return `public class ${safeIdent.charAt(0).toUpperCase()}${safeIdent.slice(1)} {\n    public static void main(String[] args) {\n        System.out.println("${base}");\n    }\n}\n`;
    case 'csharp':
      return `using System;\n\npublic static class ${safeIdent.charAt(0).toUpperCase()}${safeIdent.slice(1)}\n{\n    public static void Main()\n    {\n        Console.WriteLine("${base}");\n    }\n}\n`;
    case 'kotlin':
      return `fun main() {\n    println("${base}")\n}\n`;
    case 'swift':
      return `import Foundation\n\nfunc ${safeIdent}Summary() -> String {\n    return "${base}"\n}\n`;
    case 'dart':
      return `void main() {\n  print('${base}');\n}\n`;
    case 'scala':
      return `object ${safeIdent.charAt(0).toUpperCase()}${safeIdent.slice(1)} {\n  def main(args: Array[String]): Unit = {\n    println("${base}")\n  }\n}\n`;
    case 'ruby':
      return `# ${fileName}\ndef ${safeIdent}_summary\n  "${base}"\nend\n`;
    case 'elixir':
      return `# ${fileName}\ndefmodule ${safeIdent.charAt(0).toUpperCase()}${safeIdent.slice(1)} do\n  def summary, do: "${base}"\nend\n`;
    case 'erlang':
      return `%% ${fileName}\n-module(${safeIdent.toLowerCase()}).\n-export([summary/0]).\n\nsummary() -> "${base}".\n`;
    case 'lua':
      return `-- ${fileName}\nlocal function ${safeIdent}_summary()\n  return "${base}"\nend\n`;
    case 'r':
      return `# ${fileName}\n${safeIdent}_summary <- function() {\n  return("${base}")\n}\n`;
    default: {
      const langName = getLanguageById(languageId)?.name ?? languageId;
      return `// ${fileName} (${langName})\n`;
    }
  }
}

export function buildProjectConfigJson(
  projectName: string,
  files: WorkspaceFile[],
  optimize: boolean
): Record<string, unknown> {
  const languages = Array.from(new Set(files.map((f) => f.languageId))).sort();
  const targets = Array.from(new Set(files.map((f) => f.defaultTarget))).sort();
  return {
    name: projectName,
    version: '1.0.0',
    profile: targets.includes('web') ? 'web-app' : 'native-cli',
    entry: files.find((f) => f.fileName === 'src/app.ts')?.fileName ?? files[0]?.fileName ?? 'src/app.ts',
    optimize,
    languages,
    targets,
    fileCount: files.length,
  };
}

export function exportWorkspaceSnapshot(
  projectName: string,
  files: WorkspaceFile[],
  buffers: Record<string, string>,
  optimize: boolean
): WorkspaceSnapshot {
  const entries = files.map((file) => {
    const content = buffers[file.id] ?? file.content;
    return {
      fileName: file.fileName,
      languageId: file.languageId,
      group: file.group,
      defaultTarget: file.defaultTarget,
      bytes: new TextEncoder().encode(content).byteLength,
      digest: deterministicDigest(content),
      content,
    };
  });

  return {
    schema: 'valdevra.workspace.v1',
    projectName,
    exportedAt: new Date().toISOString(),
    fileCount: entries.length,
    config: buildProjectConfigJson(projectName, files, optimize),
    files: entries,
  };
}

export interface ParsedSnapshotResult {
  ok: boolean;
  error?: string;
  projectName?: string;
  files?: Array<{
    fileName: string;
    languageId: string;
    group: SampleFile['group'];
    defaultTarget: string;
    content: string;
  }>;
}

export function parseWorkspaceSnapshot(rawJson: string): ParsedSnapshotResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return { ok: false, error: 'Selected file is not valid JSON.' };
  }

  if (!parsed || typeof parsed !== 'object') {
    return { ok: false, error: 'Workspace snapshot must be a JSON object.' };
  }

  const obj = parsed as Record<string, unknown>;
  if (obj.schema !== 'valdevra.workspace.v1') {
    return { ok: false, error: 'Unsupported snapshot schema (expected "valdevra.workspace.v1").' };
  }

  if (!Array.isArray(obj.files) || obj.files.length === 0) {
    return { ok: false, error: 'Workspace snapshot contains no files.' };
  }

  if (obj.files.length > 200) {
    return { ok: false, error: 'Workspace snapshot exceeds the 200-file import limit.' };
  }

  const validated: NonNullable<ParsedSnapshotResult['files']> = [];
  const seen = new Set<string>();

  for (const item of obj.files) {
    if (!item || typeof item !== 'object') {
      return { ok: false, error: 'Snapshot contains an invalid file entry.' };
    }
    const f = item as Record<string, unknown>;
    if (typeof f.fileName !== 'string' || typeof f.content !== 'string') {
      return { ok: false, error: 'Each snapshot file entry requires string fileName and content.' };
    }
    const cleanName = normalizeWorkspacePath(f.fileName);
    const hasUnsafeSegment = cleanName.split('/').some((seg) => !seg || seg === '..' || seg.startsWith('.'));
    if (
      !cleanName ||
      cleanName.length > 240 ||
      hasUnsafeSegment ||
      !/^[A-Za-z0-9_./-]+$/.test(cleanName)
    ) {
      return { ok: false, error: `Rejected unsafe file path: "${f.fileName}".` };
    }
    if (new TextEncoder().encode(f.content).byteLength > 512_000) {
      return { ok: false, error: `Snapshot file "${cleanName}" exceeds the 512 KB per-file limit.` };
    }
    const key = cleanName.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);

    const inferred = inferLanguageFromFileName(cleanName);
    const languageId =
      typeof f.languageId === 'string' && getLanguageById(f.languageId)
        ? f.languageId
        : inferred.languageId;
    const validGroup =
      f.group === 'web-project' || f.group === 'native-and-vm' || f.group === 'scripting'
        ? f.group
        : groupForLanguage(languageId);
    const defaultTarget =
      typeof f.defaultTarget === 'string' && getTargetById(f.defaultTarget)
        ? f.defaultTarget
        : defaultTargetForLanguage(languageId);

    validated.push({
      fileName: cleanName,
      languageId,
      group: validGroup,
      defaultTarget,
      content: f.content,
    });
  }

  return {
    ok: true,
    projectName: typeof obj.projectName === 'string' ? obj.projectName : 'valdevra-app',
    files: validated,
  };
}

