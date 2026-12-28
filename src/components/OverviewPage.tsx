import { useMemo, useState } from 'react';
import {
  ArrowRight,
  Check,
  Copy,
  Terminal,
} from 'lucide-react';
import type { WebBundleResult } from '../core/bundler';
import { compileSource } from '../core/pipeline';
import { PROGRAMMING_LANGUAGES, TARGETS, WEB_FRONTENDS } from '../core/registry';
import { SAMPLE_FILES } from '../core/samples';
import type { ToolchainStatus } from '../core/types';
import { StatusText } from './StatusText';

interface OverviewPageProps {
  toolchains: ToolchainStatus[];
  webBundle: WebBundleResult;
  onOpenWorkbench: (languageId?: string) => void;
  onOpenExport?: (languageId: string, targetId: string) => void;
  onNavigate: (route: 'languages' | 'export' | 'toolchains' | 'cli') => void;
}

type ShowcaseKey = 'ts-web' | 'c-linux' | 'php-api' | 'rust-wasm';

const SHOWCASE_TABS: Array<{
  key: ShowcaseKey;
  label: string;
  sampleId: string;
  targetId: string;
  cliCommand: string;
}> = [
  {
    key: 'ts-web',
    label: 'TypeScript → Web',
    sampleId: 'ts-app',
    targetId: 'web',
    cliCommand: 'cpc compile --language typescript --target web --optimize',
  },
  {
    key: 'c-linux',
    label: 'C → Linux x64',
    sampleId: 'c-main',
    targetId: 'linux-x64',
    cliCommand: 'cpc compile --language c --target linux-x64 --optimize',
  },
  {
    key: 'php-api',
    label: 'PHP → PHP-FPM',
    sampleId: 'php-api',
    targetId: 'linux-x64',
    cliCommand: 'cpc compile --language php --target linux-x64',
  },
  {
    key: 'rust-wasm',
    label: 'Rust → WASM',
    sampleId: 'rust-lib',
    targetId: 'wasm32-wasi',
    cliCommand: 'cpc compile --language rust --target wasm32-wasi',
  },
];

const PLATFORM_CARDS = [
  {
    name: 'Web',
    tag: 'First Production Milestone',
    formats: '.js, .mjs, .css, .html, .js.map',
    note: 'Zero external runtime dependencies. Bundler, tree shaking, content hashing, and live preview built into Valdevra Core.',
    presetLang: 'typescript',
    presetTarget: 'web',
  },
  {
    name: 'Linux',
    tag: 'x64 · ARM64',
    formats: 'ELF64, .so, .a, .deb, AppImage',
    note: 'Internal zero-libc ELF64 compiler and static linker across all 20 languages (cpc link / link-obj); optional host toolchains discovered by cpc doctor remain available.',
    presetLang: 'c',
    presetTarget: 'linux-x64',
  },
  {
    name: 'Windows',
    tag: 'x64 · ARM64',
    formats: '.exe, .dll, .lib, Desktop bundles',
    note: 'Planned PE64 native export workflow requiring Windows SDK and MSVC or MinGW-w64 cross-toolchains.',
    presetLang: 'csharp',
    presetTarget: 'windows-x64',
  },
  {
    name: 'macOS',
    tag: 'Apple Silicon · Intel',
    formats: 'Mach-O, .app, .dylib, .framework',
    note: 'Planned Darwin export integrating Apple SDKs, entitlements, code signing, and notarization workflows.',
    presetLang: 'swift',
    presetTarget: 'macos-arm64',
  },
  {
    name: 'Android',
    tag: 'arm64-v8a',
    formats: '.apk, .aab, JNI .so',
    note: 'Planned mobile packaging via Android SDK, Android NDK, JDK 17+, Kotlin, Java, and Gradle orchestration.',
    presetLang: 'kotlin',
    presetTarget: 'android-arm64',
  },
  {
    name: 'iOS',
    tag: 'ARM64 Device & Simulator',
    formats: '.ipa, .app, .framework',
    note: 'Planned Apple ecosystem export requiring macOS, Xcode, iOS SDK, provisioning profiles, and signing.',
    presetLang: 'swift',
    presetTarget: 'ios-arm64',
  },
];

export function OverviewPage({
  toolchains,
  webBundle,
  onOpenWorkbench,
  onOpenExport,
  onNavigate,
}: OverviewPageProps) {
  const [activeShowcase, setActiveShowcase] = useState<ShowcaseKey>('ts-web');
  const [copiedCmd, setCopiedCmd] = useState(false);

  const tabMeta = SHOWCASE_TABS.find((t) => t.key === activeShowcase) ?? SHOWCASE_TABS[0];

  const showcaseResult = useMemo(() => {
    const sample = SAMPLE_FILES.find((s) => s.id === tabMeta.sampleId) ?? SAMPLE_FILES[0];
    return compileSource({
      source: sample.content,
      fileName: sample.fileName,
      languageId: sample.languageId,
      targetId: tabMeta.targetId,
      optimize: true,
    });
  }, [tabMeta]);

  const detectedCount = toolchains.filter((t) => t.available).length;
  const linuxLiveNote = useMemo(() => {
    const linuxTools = toolchains.filter(
      (t) => t.available && ['gcc', 'gpp', 'python3', 'perl', 'node'].includes(t.id)
    );
    if (linuxTools.length === 0) {
      return 'Internal zero-libc ELF64 compiler and static linker across all 20 languages (cpc link / link-obj).';
    }
    return `Internal zero-libc ELF64 backend built in; optional host tools detected: ${linuxTools.map((t) => t.binary).join(', ')}.`;
  }, [toolchains]);

  const handleCopyInstall = async () => {
    try {
      await navigator.clipboard.writeText('npm run cpc -- doctor');
      setCopiedCmd(true);
      window.setTimeout(() => setCopiedCmd(false), 1800);
    } catch {
      setCopiedCmd(false);
    }
  };

  return (
    <div className="bg-[#FFFFFF] text-[#0F172A]">
      {/* Hero Section */}
      <section className="border-b border-[#E2E8F0] bg-[#F8FAFC]">
        <div className="max-w-[1280px] mx-auto px-6 py-16 lg:py-24 grid grid-cols-1 lg:grid-cols-12 gap-12 items-center">
          <div className="lg:col-span-6 space-y-6">
            <p className="text-xs font-medium text-[#475569]">
              Valdevra Studio · Cross-Platform Compiler Ecosystem
            </p>
            <h1
              className="font-display font-bold tracking-tight text-[#0F172A] leading-[1.08]"
              style={{ fontSize: 'clamp(2.35rem, 4.2vw, 3.65rem)', textWrap: 'balance' }}
            >
              One compiler. Twenty languages. Native output.
            </h1>
            <p className="text-base text-[#475569] leading-relaxed max-w-[54ch]">
              A modular, independent compiler platform coordinating language-native compilation, versioned VUIR inspection, and capability-validated export across five major operating systems and the Web.
            </p>

            <div className="flex flex-wrap items-center gap-4 pt-1">
              <button
                type="button"
                onClick={() => onOpenWorkbench('typescript')}
                className="h-11 px-6 inline-flex items-center gap-2 text-sm font-medium rounded-md bg-[#1D4ED8] text-white hover:bg-[#1E40AF] transition-colors whitespace-nowrap"
              >
                Open Workbench
                <ArrowRight className="w-4 h-4" aria-hidden="true" />
              </button>
              <button
                type="button"
                onClick={() => onNavigate('languages')}
                className="h-11 px-5 inline-flex items-center text-sm font-medium rounded-md border border-[#CBD5E1] bg-white text-[#0F172A] hover:bg-[#F1F5F9] transition-colors whitespace-nowrap"
              >
                Explore 20 Languages
              </button>
            </div>

            <div className="pt-2">
              <div className="inline-flex items-center gap-3 px-4 py-2.5 rounded-md bg-white border border-[#E2E8F0] font-mono text-xs text-[#0F172A] max-w-full overflow-x-auto">
                <Terminal className="w-3.5 h-3.5 text-[#64748B] shrink-0" aria-hidden="true" />
                <span>npm run cpc -- doctor</span>
                <button
                  type="button"
                  onClick={handleCopyInstall}
                  aria-label="Copy CLI command"
                  className="ml-2 pl-2 border-l border-[#E2E8F0] text-[#475569] hover:text-[#0F172A] inline-flex items-center gap-1 whitespace-nowrap"
                >
                  {copiedCmd ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-[#15803D]" aria-hidden="true" />
                      <span className="text-[#15803D]">Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                      Copy
                    </>
                  )}
                </button>
              </div>
            </div>
          </div>

          {/* Interactive Live Compiler Showcase */}
          <div className="lg:col-span-6">
            <div className="rounded-lg border border-[#1E293B] bg-[#0F172A] text-[#E2E8F0] overflow-hidden shadow-lg shadow-slate-900/10">
              <div className="px-3 pt-2.5 bg-[#0B1220] border-b border-[#1E293B] flex items-center gap-1 overflow-x-auto" role="tablist" aria-label="Live compiler preview languages">
                {SHOWCASE_TABS.map((tab) => (
                  <button
                    key={tab.key}
                    type="button"
                    role="tab"
                    aria-selected={activeShowcase === tab.key}
                    onClick={() => setActiveShowcase(tab.key)}
                    className={`px-3 py-2 text-xs font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                      activeShowcase === tab.key
                        ? 'border-[#60A5FA] text-white'
                        : 'border-transparent text-[#94A3B8] hover:text-[#E2E8F0]'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              <div className="p-4 border-b border-[#1E293B] bg-[#0F172A] font-mono text-[11px] text-[#93C5FD]">
                $ {tabMeta.cliCommand}
              </div>

              <div className="p-4 font-mono text-xs leading-6 text-[#E2E8F0] overflow-x-auto max-h-[260px]">
                <pre className="whitespace-pre">
                  {showcaseResult.outputCode.split('\n').slice(0, 12).join('\n')}
                </pre>
              </div>

              <div className="px-4 py-3 bg-[#0B1220] border-t border-[#1E293B] flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="flex flex-wrap items-center gap-2 font-mono text-[#94A3B8] tabular-nums">
                  <span
                    className={
                      showcaseResult.compatibility.status === 'Production Ready' ||
                      showcaseResult.compatibility.status === 'Supported'
                        ? 'text-[#86EFAC]'
                        : showcaseResult.compatibility.status === 'Experimental'
                        ? 'text-[#FCD34D]'
                        : showcaseResult.compatibility.status === 'Unsupported'
                        ? 'text-[#FCA5A5]'
                        : 'text-[#CBD5E1]'
                    }
                  >
                    {showcaseResult.compatibility.status}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>{showcaseResult.outputFile}</span>
                  <span aria-hidden="true">·</span>
                  <span title="FNV-1a-256 (offline core digest)">
                    {showcaseResult.manifest.digestAlgorithm === 'sha256' ? 'sha256' : 'fnv1a'}:{showcaseResult.manifest.sha256.slice(0, 10)}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => onOpenWorkbench(showcaseResult.language.id)}
                  className="text-xs font-medium text-[#93C5FD] hover:text-white inline-flex items-center gap-1 whitespace-nowrap"
                >
                  Edit live
                  <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Proof Metrics Strip */}
      <section aria-label="Platform scope summary" className="border-b border-[#E2E8F0] bg-white">
        <div className="max-w-[1280px] mx-auto px-6 py-8 grid grid-cols-2 lg:grid-cols-4 gap-8 tabular-nums">
          <button
            type="button"
            onClick={() => onNavigate('languages')}
            className="text-left group focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] rounded-md"
          >
            <div className="text-3xl font-display font-bold text-[#0F172A] group-hover:text-[#1D4ED8] transition-colors">
              {PROGRAMMING_LANGUAGES.length}
            </div>
            <div className="text-xs text-[#475569] mt-1 group-hover:text-[#0F172A] transition-colors">
              Programming languages + {WEB_FRONTENDS.length} Web frontends
            </div>
          </button>
          <div className="lg:border-l lg:border-[#E2E8F0] lg:pl-8">
            <div className="text-3xl font-display font-bold text-[#0F172A]">5 + 2</div>
            <div className="text-xs text-[#475569] mt-1">
              Operating systems plus Web and WebAssembly
            </div>
          </div>
          <div className="lg:border-l lg:border-[#E2E8F0] lg:pl-8">
            <div className="text-3xl font-display font-bold text-[#0F172A]">0</div>
            <div className="text-xs text-[#475569] mt-1">
              Mandatory third-party runtime dependencies in core
            </div>
          </div>
          <div className="lg:border-l lg:border-[#E2E8F0] lg:pl-8">
            <button
              type="button"
              onClick={() => onNavigate('toolchains')}
              className="text-left group focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] rounded-sm"
            >
              <div className="text-3xl font-display font-bold text-[#15803D] group-hover:text-[#166534] transition-colors">
                {toolchains.length > 0 ? `${detectedCount} / ${toolchains.length}` : 'Probing'}
              </div>
              <div className="text-xs text-[#475569] mt-1 group-hover:text-[#0F172A] transition-colors">
                Host compilers and runtimes detected live
              </div>
            </button>
          </div>
        </div>
      </section>

      {/* Core Architecture — Asymmetric Bento Grid */}
      <section className="max-w-[1280px] mx-auto px-6 py-20 space-y-12">
        <div className="max-w-2xl space-y-3">
          <h2 className="text-3xl font-display font-semibold tracking-tight text-[#0F172A]">
            Built as an independent compiler platform
          </h2>
          <p className="text-base text-[#475569] leading-relaxed">
            Valdevra never flattens twenty languages into one lowest-common-denominator backend. It coordinates genuine managed frontends and isolated official toolchain adapters behind one consistent CLI, IR, and export engine.
          </p>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <article className="lg:col-span-2 bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg p-7 flex flex-col justify-between gap-6">
            <div className="space-y-2.5 max-w-xl">
              <p className="text-xs font-mono text-[#64748B]">01. Intermediate Representation</p>
              <h3 className="text-xl font-display font-semibold text-[#0F172A]">
                Versioned VUIR, VLIR &amp; VMIR pipeline
              </h3>
              <p className="text-sm text-[#475569] leading-relaxed">
                Every parsed file lowers through serializable, schema-validated VUIR v1.0.0 into typed VLIR v1.0.0 and target-specific VMIR v1.0.0 (SysV AMD64 and AAPCS64) — preserving original language semantics and source locations.
              </p>
            </div>
            <div className="rounded-md border border-[#E2E8F0] bg-white p-4 font-mono text-xs text-[#334155] flex flex-wrap items-center gap-x-6 gap-y-2">
              <span>VUIR → VLIR → VMIR v1.0.0</span>
              <span>arch: "x86-64" | "arm64"</span>
              <span>preserveSemantics: true</span>
            </div>
          </article>

          <article className="bg-white border border-[#E2E8F0] rounded-lg p-7 space-y-3">
            <p className="text-xs font-mono text-[#64748B]">02. Ownership Modes</p>
            <h3 className="text-xl font-display font-semibold text-[#0F172A]">
              Mode A native &amp; Mode B adapters
            </h3>
            <p className="text-sm text-[#475569] leading-relaxed">
              Valdevra owns its internal VUIR/VLIR/VMIR, WASM, and ELF64 engines (Mode A), while full language grammars, platform SDKs, and signing workflows stay explicitly isolated as optional external toolchains (Mode B).
            </p>
            <button
              type="button"
              onClick={() => onNavigate('toolchains')}
              className="pt-2 inline-flex items-center gap-1.5 text-xs font-medium text-[#1D4ED8] hover:text-[#1E40AF]"
            >
              Inspect toolchains &amp; live audit
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </article>

          <article className="bg-white border border-[#E2E8F0] rounded-lg p-7 space-y-3">
            <p className="text-xs font-mono text-[#64748B]">03. Explicit Boundaries</p>
            <h3 className="text-xl font-display font-semibold text-[#0F172A]">
              Honest compatibility validation
            </h3>
            <p className="text-sm text-[#475569] leading-relaxed">
              Every build validates Language × Backend × OS × ABI × SDK before execution. Incompatible targets such as PHP on iOS are rejected with clear explanations and valid alternatives.
            </p>
            <button
              type="button"
              onClick={() => onNavigate('export')}
              className="pt-2 inline-flex items-center gap-1.5 text-xs font-medium text-[#1D4ED8] hover:text-[#1E40AF]"
            >
              Open Export Planner
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </article>

          <article className="lg:col-span-2 bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg p-7 flex flex-col justify-between gap-6">
            <div className="space-y-2.5 max-w-xl">
              <p className="text-xs font-mono text-[#64748B]">04. First Production Milestone</p>
              <h3 className="text-xl font-display font-semibold text-[#0F172A]">
                Zero-dependency multi-file Web bundler
              </h3>
              <p className="text-sm text-[#475569] leading-relaxed">
                Resolve relative ESM imports, strip TypeScript annotations, compile CSS and HTML5 with accessibility and SEO diagnostics, inspect dependency cycles visually, and run the compiled bundle inside a sandboxed preview.
              </p>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs font-mono">
              <div className="bg-white border border-[#E2E8F0] rounded-md px-3.5 py-2.5">
                <div className="text-[#64748B] text-[11px]">Hashed JS</div>
                <div className="text-[#0F172A] mt-0.5 truncate">{webBundle.hashedJsFile.replace('dist/assets/', '')}</div>
              </div>
              <div className="bg-white border border-[#E2E8F0] rounded-md px-3.5 py-2.5">
                <div className="text-[#64748B] text-[11px]">Hashed CSS</div>
                <div className="text-[#0F172A] mt-0.5 truncate">{webBundle.hashedCssFile.replace('dist/assets/', '')}</div>
              </div>
              <div className="bg-white border border-[#E2E8F0] rounded-md px-3.5 py-2.5">
                <div className="text-[#64748B] text-[11px]">Bundle Size</div>
                <div className="text-[#0F172A] mt-0.5 tabular-nums">{webBundle.stats.bundleBytes} B · {webBundle.assets.length} assets</div>
              </div>
            </div>
          </article>
        </div>
      </section>

      {/* Twenty Languages Showcase */}
      <section className="border-y border-[#E2E8F0] bg-[#F8FAFC] py-20">
        <div className="max-w-[1280px] mx-auto px-6 space-y-10">
          <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
            <div className="space-y-2 max-w-xl">
              <h2 className="text-3xl font-display font-semibold tracking-tight text-[#0F172A]">
                Twenty programming languages
              </h2>
              <p className="text-sm text-[#475569] leading-relaxed">
                Select any language to open its starter file, VUIR representation, compatibility contract, and toolchain verification inside the Workbench. HTML, CSS, and JSON ship separately as Web document frontends.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('languages')}
              className="inline-flex items-center gap-1.5 text-sm font-medium text-[#1D4ED8] hover:text-[#1E40AF] self-start md:self-auto whitespace-nowrap"
            >
              View full compatibility matrix
              <ArrowRight className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-5 gap-3">
            {PROGRAMMING_LANGUAGES.map((lang) => (
              <button
                key={lang.id}
                type="button"
                onClick={() => onOpenWorkbench(lang.id)}
                className="group text-left bg-white border border-[#E2E8F0] hover:border-[#1D4ED8] rounded-lg p-4 transition-colors flex flex-col justify-between gap-3"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-sm text-[#0F172A] group-hover:text-[#1D4ED8] transition-colors">
                    {lang.name}
                  </span>
                  <span className="text-[11px] font-mono text-[#64748B] tabular-nums">
                    {String(lang.index).padStart(2, '0')}
                  </span>
                </div>
                <div className="space-y-1.5">
                  <div className="text-[11px] text-[#64748B] truncate" title={lang.executionModel}>{lang.executionModel}</div>
                  <StatusText status={lang.primaryStatus} compact />
                </div>
              </button>
            ))}
          </div>
        </div>
      </section>

      {/* Target Operating Systems */}
      <section className="max-w-[1280px] mx-auto px-6 py-20 space-y-10">
        <div className="space-y-2 max-w-2xl">
          <h2 className="text-3xl font-display font-semibold tracking-tight text-[#0F172A]">
            Five major operating systems and the Web
          </h2>
          <p className="text-sm text-[#475569] leading-relaxed">
            Target definitions track {TARGETS.length} architecture and ABI profiles so every build plan records exact SDK, runtime, and signing requirements before export.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
          {PLATFORM_CARDS.map((p) => (
            <button
              key={p.name}
              type="button"
              onClick={() => (onOpenExport ? onOpenExport(p.presetLang, p.presetTarget) : onNavigate('export'))}
              className="group text-left border-t border-[#CBD5E1] hover:border-[#1D4ED8] pt-5 space-y-2 transition-colors"
            >
              <div className="flex items-baseline justify-between gap-2">
                <h3 className="text-lg font-display font-semibold text-[#0F172A] group-hover:text-[#1D4ED8] transition-colors">
                  {p.name}
                </h3>
                <span className="text-xs text-[#64748B]">{p.tag}</span>
              </div>
              <p className="text-xs font-mono text-[#334155]">{p.formats}</p>
              <p className="text-sm text-[#475569] leading-relaxed pt-1">
                {p.name === 'Linux' ? linuxLiveNote : p.note}
              </p>
            </button>
          ))}
        </div>
      </section>

      {/* Closing CTA */}
      <section className="border-t border-[#E2E8F0] bg-[#F8FAFC] py-16">
        <div className="max-w-[1280px] mx-auto px-6 flex flex-col md:flex-row md:items-center justify-between gap-6">
          <div className="space-y-2 max-w-xl">
            <h2 className="text-2xl font-display font-semibold tracking-tight text-[#0F172A]">
              Compile, inspect VUIR, and verify artifacts in one workspace.
            </h2>
            <p className="text-sm text-[#475569]">
              Independent from Valdevra.js. Zero mandatory third-party runtime dependencies in the core.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => onOpenWorkbench('typescript')}
              className="h-10 px-5 inline-flex items-center gap-2 text-sm font-medium rounded-md bg-[#1D4ED8] text-white hover:bg-[#1E40AF] transition-colors whitespace-nowrap"
            >
              Open Workbench
              <ArrowRight className="w-4 h-4" aria-hidden="true" />
            </button>
            <button
              type="button"
              onClick={() => onNavigate('cli')}
              className="h-10 px-5 inline-flex items-center text-sm font-medium rounded-md border border-[#CBD5E1] bg-white text-[#0F172A] hover:bg-[#F1F5F9] transition-colors whitespace-nowrap"
            >
              Open cpc CLI
            </button>
          </div>
        </div>
      </section>

      {/* Quiet Studio Footer */}
      <footer className="border-t border-[#E2E8F0] bg-white py-10">
        <div className="max-w-[1280px] mx-auto px-6 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 text-xs text-[#64748B]">
          <div>
            <span className="font-display font-semibold text-[#0F172A]">Valdevra Cross-Platform Compiler</span>
            <span className="mx-2" aria-hidden="true">·</span>
            <span>Built by Valdevra Studio</span>
          </div>
          <div className="flex flex-wrap items-center gap-5">
            <button type="button" onClick={() => onOpenWorkbench('typescript')} className="hover:text-[#0F172A]">Workbench</button>
            <button type="button" onClick={() => onNavigate('languages')} className="hover:text-[#0F172A]">Languages</button>
            <button type="button" onClick={() => onNavigate('export')} className="hover:text-[#0F172A]">Export</button>
            <button type="button" onClick={() => onNavigate('toolchains')} className="hover:text-[#0F172A]">Toolchains</button>
            <button type="button" onClick={() => onNavigate('cli')} className="hover:text-[#0F172A]">CLI</button>
          </div>
        </div>
      </footer>
    </div>
  );
}
