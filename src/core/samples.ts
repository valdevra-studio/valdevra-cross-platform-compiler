/**
 * Starter workspace files for the Web milestone project and authentic samples
 * for every one of the 20 required programming languages + HTML/CSS/JSON.
 */

export interface SampleFile {
  id: string;
  fileName: string;
  languageId: string;
  defaultTarget: string;
  label: string;
  group: 'web-project' | 'native-and-vm' | 'scripting';
  content: string;
}

export const SAMPLE_FILES: SampleFile[] = [
  {
    id: 'ts-app',
    fileName: 'src/app.ts',
    languageId: 'typescript',
    defaultTarget: 'web',
    label: 'TypeScript',
    group: 'web-project',
    content: `import { formatBytes } from './utils.js';

export interface BuildSummary {
  project: string;
  target: string;
  bytes: number;
}

export function createSummary(
  project: string,
  target: string
): BuildSummary {
  const baseOverhead = 128 + 256;
  const totalBytes = baseOverhead * 4;
  return {
    project,
    target,
    bytes: totalBytes,
  };
}

export function renderBanner(summary: BuildSummary): string {
  const size = formatBytes(summary.bytes);
  return \`\${summary.project} [\${summary.target}] — \${size}\`;
}
`,
  },
  {
    id: 'js-utils',
    fileName: 'src/utils.js',
    languageId: 'javascript',
    defaultTarget: 'web',
    label: 'JavaScript',
    group: 'web-project',
    content: `export function formatBytes(bytes) {
  const kb = bytes / 1024;
  return kb >= 1 ? kb.toFixed(1) + ' KB' : bytes + ' B';
}

export function computeChecksumLabel(name) {
  const multiplier = 16 * 2;
  return name.toLowerCase() + '-' + multiplier;
}
`,
  },
  {
    id: 'html-index',
    fileName: 'public/index.html',
    languageId: 'html',
    defaultTarget: 'web',
    label: 'HTML',
    group: 'web-project',
    content: `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <title>Valdevra Web Output</title>
    <meta name="description" content="Compiled with Valdevra Cross-Platform Compiler." />
    <link rel="stylesheet" href="./styles.css" />
  </head>
  <body>
    <main>
      <h1>Hello from Valdevra</h1>
      <script type="module" src="../src/app.js"></script>
    </main>
  </body>
</html>
`,
  },
  {
    id: 'css-styles',
    fileName: 'public/styles.css',
    languageId: 'css',
    defaultTarget: 'web',
    label: 'CSS',
    group: 'web-project',
    content: `:root {
  --ink: #0f172a;
  --surface: #ffffff;
}

body {
  font-family: "DM Sans", sans-serif;
  color: var(--ink);
  background: var(--surface);
  margin: 0;
}

main {
  max-width: 720px;
  margin: 4rem auto;
  padding: 0 1.5rem;
}
`,
  },
  {
    id: 'json-config',
    fileName: 'cpc.config.json',
    languageId: 'json',
    defaultTarget: 'web',
    label: 'JSON',
    group: 'web-project',
    content: `{
  "name": "valdevra-web-starter",
  "version": "1.0.0",
  "profile": "web-app",
  "entry": "src/app.ts",
  "targets": ["web", "linux-x64"],
  "optimize": true
}
`,
  },
  {
    id: 'php-api',
    fileName: 'api/HealthController.php',
    languageId: 'php',
    defaultTarget: 'linux-x64',
    label: 'PHP',
    group: 'web-project',
    content: `<?php
declare(strict_types=1);

namespace Valdevra\\Api;

use DateTimeImmutable;

final class HealthController
{
    public function status(): array
    {
        return [
            'service' => 'valdevra-api',
            'timestamp' => (new DateTimeImmutable())->format(DATE_ATOM),
            'runtime' => PHP_VERSION,
        ];
    }
}
`,
  },
  {
    id: 'c-main',
    fileName: 'native/main.c',
    languageId: 'c',
    defaultTarget: 'linux-x64',
    label: 'C',
    group: 'native-and-vm',
    content: `#include <stdio.h>

int add(int a, int b) {
    return a + b;
}

int main(void) {
    printf("Valdevra C target: %d\\n", add(19, 23));
    return 0;
}
`,
  },
  {
    id: 'cpp-main',
    fileName: 'native/engine.cpp',
    languageId: 'cpp',
    defaultTarget: 'linux-x64',
    label: 'C++',
    group: 'native-and-vm',
    content: `#include <iostream>
#include <vector>

class Accumulator {
public:
    int sum(const std::vector<int>& values) const {
        int total = 0;
        for (int v : values) total += v;
        return total;
    }
};

int main() {
    Accumulator acc;
    std::cout << "Sum: " << acc.sum({10, 20, 12}) << std::endl;
    return 0;
}
`,
  },
  {
    id: 'rust-lib',
    fileName: 'crates/core/src/lib.rs',
    languageId: 'rust',
    defaultTarget: 'linux-x64',
    label: 'Rust',
    group: 'native-and-vm',
    content: `#[no_mangle]
pub extern "C" fn valdevra_add(a: i32, b: i32) -> i32 {
    a.wrapping_add(b)
}

pub fn describe_target(arch: &str) -> String {
    format!("valdevra-rust::{}", arch)
}
`,
  },
  {
    id: 'go-main',
    fileName: 'cmd/server/main.go',
    languageId: 'go',
    defaultTarget: 'linux-x64',
    label: 'Go',
    group: 'native-and-vm',
    content: `package main

import "fmt"

func greet(target string) string {
    return fmt.Sprintf("Valdevra Go target: %s", target)
}

func main() {
    fmt.Println(greet("linux-x64"))
}
`,
  },
  {
    id: 'java-main',
    fileName: 'jvm/Main.java',
    languageId: 'java',
    defaultTarget: 'linux-x64',
    label: 'Java',
    group: 'native-and-vm',
    content: `package com.valdevra.cpc;

public final class Main {
    public static void main(String[] args) {
        System.out.println("Valdevra JVM target ready.");
    }
}
`,
  },
  {
    id: 'csharp-main',
    fileName: 'dotnet/Program.cs',
    languageId: 'csharp',
    defaultTarget: 'windows-x64',
    label: 'C#',
    group: 'native-and-vm',
    content: `namespace Valdevra.Compiler;

public static class Program
{
    public static void Main(string[] args)
    {
        Console.WriteLine("Valdevra .NET target ready.");
    }
}
`,
  },
  {
    id: 'kotlin-main',
    fileName: 'android/AppEntry.kt',
    languageId: 'kotlin',
    defaultTarget: 'android-arm64',
    label: 'Kotlin',
    group: 'native-and-vm',
    content: `package com.valdevra.mobile

data class BuildTarget(val os: String, val abi: String)

fun main() {
    val target = BuildTarget("android", "arm64-v8a")
    println("Target: \${target.os} (\${target.abi})")
}
`,
  },
  {
    id: 'swift-main',
    fileName: 'ios/AppEntry.swift',
    languageId: 'swift',
    defaultTarget: 'ios-arm64',
    label: 'Swift',
    group: 'native-and-vm',
    content: `import Foundation

protocol BuildTarget {
    var platform: String { get }
}

struct IOSTarget: BuildTarget {
    let platform = "ios-arm64"
}

let current = IOSTarget()
print("Valdevra Swift target: \\(current.platform)")
`,
  },
  {
    id: 'dart-main',
    fileName: 'mobile/main.dart',
    languageId: 'dart',
    defaultTarget: 'android-arm64',
    label: 'Dart',
    group: 'native-and-vm',
    content: `Future<String> fetchTargetLabel() async {
  return 'dart-aot';
}

void main() async {
  final label = await fetchTargetLabel();
  print('Valdevra target: $label');
}
`,
  },
  {
    id: 'scala-main',
    fileName: 'jvm/CompilerTask.scala',
    languageId: 'scala',
    defaultTarget: 'linux-x64',
    label: 'Scala',
    group: 'native-and-vm',
    content: `package com.valdevra

object CompilerTask:
  def describe(target: String): String = target match
    case "jvm" => "JVM 21 Bytecode"
    case other => s"Target: $other"
`,
  },
  {
    id: 'python-main',
    fileName: 'scripts/analyze.py',
    languageId: 'python',
    defaultTarget: 'linux-x64',
    label: 'Python',
    group: 'scripting',
    content: `from dataclasses import dataclass

@dataclass
class BuildMetric:
    target: str
    modules: int

def summarize(metric: BuildMetric) -> str:
    return f"{metric.target}: {metric.modules} modules"

if __name__ == "__main__":
    print(summarize(BuildMetric("linux-x64", 4)))
`,
  },
  {
    id: 'ruby-main',
    fileName: 'scripts/packager.rb',
    languageId: 'ruby',
    defaultTarget: 'linux-x64',
    label: 'Ruby',
    group: 'scripting',
    content: `module Valdevra
  class Packager
    def describe(target)
      "Ruby runtime target: #{target}"
    end
  end
end

puts Valdevra::Packager.new.describe("linux-x64")
`,
  },
  {
    id: 'elixir-main',
    fileName: 'beam/supervisor.ex',
    languageId: 'elixir',
    defaultTarget: 'linux-x64',
    label: 'Elixir',
    group: 'scripting',
    content: `defmodule Valdevra.Worker do
  def status(target) do
    {:ok, "beam-target:#{target}"}
  end
end
`,
  },
  {
    id: 'erlang-main',
    fileName: 'beam/valdevra_sup.erl',
    languageId: 'erlang',
    defaultTarget: 'linux-x64',
    label: 'Erlang',
    group: 'scripting',
    content: `-module(valdevra_sup).
-export([status/1]).

status(Target) ->
    {ok, Target}.
`,
  },
  {
    id: 'lua-main',
    fileName: 'scripts/hook.lua',
    languageId: 'lua',
    defaultTarget: 'linux-x64',
    label: 'Lua',
    group: 'scripting',
    content: `local function format_target(name)
  return "lua-vm:" .. name
end

print(format_target("linux-x64"))
`,
  },
  {
    id: 'perl-main',
    fileName: 'scripts/verify.pl',
    languageId: 'perl',
    defaultTarget: 'linux-x64',
    label: 'Perl',
    group: 'scripting',
    content: `use strict;
use warnings;

sub check_target {
    my ($target) = @_;
    return "perl-verified:$target\n";
}

print check_target("linux-x64");
`,
  },
  {
    id: 'r-main',
    fileName: 'analytics/bench.R',
    languageId: 'r',
    defaultTarget: 'linux-x64',
    label: 'R',
    group: 'scripting',
    content: `summarize_builds <- function(durations_ms) {
  list(
    count = length(durations_ms),
    mean_ms = mean(durations_ms)
  )
}

print(summarize_builds(c(12.4, 9.8, 11.2)))
`,
  },
];

export function getSampleById(id: string): SampleFile | undefined {
  return SAMPLE_FILES.find((s) => s.id === id);
}
