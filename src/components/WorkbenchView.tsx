import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Download,
  FileCode2,
  FolderGit2,
  Info,
  PanelLeftClose,
  PanelLeftOpen,
  Play,
  Plus,
  RotateCcw,
  Search,
  SlidersHorizontal,
  Terminal,
  Trash2,
  WrapText,
  XCircle,
} from 'lucide-react';
import type { WebBundleResult } from '../core/bundler';
import { LANGUAGES, TARGETS } from '../core/registry';
import type { SampleFile } from '../core/samples';
import type { CompilationResult, ToolchainStatus } from '../core/types';
import { serializeVuir } from '../core/vuir';
import { parseLanguageToVlir } from '../core/frontend_parsers';
import { lowerVuirToVlir, optimizeVlir, serializeVlir } from '../core/vlir';
import { lowerVlirToVmir, serializeVmir, type VmirArch } from '../core/vmir';
import { computeLineDiff, formatUnifiedPatch } from '../core/diff';
import {
  groupForLanguage,
  inferLanguageFromFileName,
  normalizeWorkspacePath,
  validateWorkspaceFileName,
  type WorkspaceFile,
} from '../core/workspace';
import { ModuleGraphSvg } from './ModuleGraphSvg';
import { StatusText } from './StatusText';

type OutputTab = 'output' | 'preview' | 'vuir' | 'diagnostics' | 'graph' | 'manifest';

interface NativeVerifyState {
  loading: boolean;
  verified?: boolean;
  tool?: string | null;
  artifactType?: string;
  artifactFileName?: string;
  artifactBase64?: string;
  outputBytes?: number;
  sha256?: string;
  durationMs?: number;
  stderr?: string;
  message?: string;
  error?: string;
  note?: string;
}

interface WorkbenchViewProps {
  files: WorkspaceFile[];
  modifiedFileIds: Set<string>;
  activeSampleId: string;
  source: string;
  fileName: string;
  languageId: string;
  targetId: string;
  optimize: boolean;
  result: CompilationResult;
  webBundle: WebBundleResult;
  toolchains: ToolchainStatus[];
  onSelectSample: (sample: SampleFile) => void;
  onCreateFile: (fileName: string, languageId: string) => void;
  onDeleteFile: (id: string) => void;
  onSourceChange: (value: string) => void;
  onLanguageChange: (id: string) => void;
  onTargetChange: (id: string) => void;
  onOptimizeChange: (value: boolean) => void;
  onResetFile?: () => void;
  onHostVerified?: (payload: {
    verified: boolean;
    tool?: string | null;
    outputBytes?: number;
    sha256?: string;
    durationMs?: number;
  }) => void;
  onCompile: () => void;
}

function downloadText(filename: string, content: string, mime = 'text/plain') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function downloadBase64(filename: string, base64: string) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  const blob = new Blob([bytes], { type: 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function splitFilePath(fullPath: string): { dir: string; base: string } {
  const idx = fullPath.lastIndexOf('/');
  if (idx === -1) return { dir: '', base: fullPath };
  return { dir: fullPath.slice(0, idx + 1), base: fullPath.slice(idx + 1) };
}

export function WorkbenchView({
  files,
  modifiedFileIds,
  activeSampleId,
  source,
  fileName,
  languageId,
  targetId,
  optimize,
  result,
  webBundle,
  toolchains,
  onSelectSample,
  onCreateFile,
  onDeleteFile,
  onSourceChange,
  onLanguageChange,
  onTargetChange,
  onOptimizeChange,
  onResetFile,
  onHostVerified,
  onCompile,
}: WorkbenchViewProps) {
  const [activeTab, setActiveTab] = useState<OutputTab>('output');
  const [irLayer, setIrLayer] = useState<'vuir' | 'vlir' | 'vmir'>('vuir');
  const [vmirArch, setVmirArch] = useState<VmirArch>('x86-64');
  const [outputSubView, setOutputSubView] = useState<'code' | 'diff' | 'sourcemap'>('code');
  const [copied, setCopied] = useState(false);
  const [wordWrap, setWordWrap] = useState(false);
  const [explorerOpen, setExplorerOpen] = useState(true);
  const [explorerQuery, setExplorerQuery] = useState('');
  const [sampleFilter, setSampleFilter] = useState<'web-project' | 'native-and-vm' | 'scripting'>('web-project');
  const [nativeState, setNativeState] = useState<NativeVerifyState>({ loading: false });
  const [newFileOpen, setNewFileOpen] = useState(false);
  const [newFilePath, setNewFilePath] = useState('');
  const [newFileLangOverride, setNewFileLangOverride] = useState<string>('');
  const [newFileError, setNewFileError] = useState<string | null>(null);
  const [previewLogs, setPreviewLogs] = useState<Array<{ level: 'log' | 'warn' | 'error'; text: string }>>([]);
  const iframeRef = useRef<HTMLIFrameElement>(null);
  const editorRef = useRef<HTMLTextAreaElement>(null);
  const editorScrollRef = useRef<HTMLDivElement>(null);
  const verifyAbortRef = useRef<AbortController | null>(null);
  const verifySeqRef = useRef(0);

  const jumpToLocation = (line: number, column = 1) => {
    const el = editorRef.current;
    if (!el) return;
    const lines = source.split('\n');
    const targetIdx = Math.max(0, Math.min(lines.length - 1, line - 1));
    let offset = 0;
    for (let i = 0; i < targetIdx; i++) {
      offset += lines[i].length + 1;
    }
    const lineLen = lines[targetIdx]?.length ?? 0;
    const startPos = offset + Math.max(0, Math.min(lineLen, column - 1));
    const endPos = offset + lineLen;
    el.focus({ preventScroll: true });
    el.setSelectionRange(startPos, endPos);
    if (editorScrollRef.current) {
      editorScrollRef.current.scrollTop = Math.max(0, targetIdx * 24 - 120);
    }
  };

  useEffect(() => {
    verifySeqRef.current += 1;
    verifyAbortRef.current?.abort();
    verifyAbortRef.current = null;
    setNativeState({ loading: false });
  }, [activeSampleId, languageId, source, optimize]);

  useEffect(() => {
    return () => {
      verifyAbortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    const onMessage = (event: MessageEvent) => {
      if (!iframeRef.current || event.source !== iframeRef.current.contentWindow) return;
      const data = event.data as { source?: string; level?: string; text?: string } | null;
      if (!data || data.source !== 'valdevra-preview') return;
      if (data.level === 'clear') {
        setPreviewLogs([]);
        return;
      }
      if (data.level === 'log' || data.level === 'warn' || data.level === 'error') {
        setPreviewLogs((prev) => [...prev.slice(-49), { level: data.level as 'log' | 'warn' | 'error', text: String(data.text ?? '') }]);
      }
    };
    window.addEventListener('message', onMessage);
    return () => window.removeEventListener('message', onMessage);
  }, []);

  const filteredSamples = useMemo(() => {
    const q = explorerQuery.trim().toLowerCase();
    return files.filter((s) => {
      if (!q && s.group !== sampleFilter) return false;
      if (!q) return true;
      return (
        s.fileName.toLowerCase().includes(q) ||
        s.label.toLowerCase().includes(q) ||
        s.languageId.toLowerCase().includes(q)
      );
    });
  }, [files, sampleFilter, explorerQuery]);

  const lineCount = useMemo(() => Math.max(1, source.split('\n').length), [source]);

  const effectiveOutputSubView: 'code' | 'diff' | 'sourcemap' =
    outputSubView === 'sourcemap' && !result.sourceMap ? 'code' : outputSubView;

  const lineDiff = useMemo(() => {
    if (activeTab !== 'output' || effectiveOutputSubView !== 'diff') return null;
    return computeLineDiff(source, result.outputCode);
  }, [activeTab, effectiveOutputSubView, source, result.outputCode]);

  const irArtifact = useMemo(() => {
    if (activeTab !== 'vuir') return null;
    if (irLayer === 'vuir') {
      return {
        text: serializeVuir(result.vuir),
        ext: 'vuir.json',
        meta: `VUIR v${result.vuir.vuirVersion} · ${result.vuir.metadata.nodeCount} nodes`,
      };
    }
    const parsed = parseLanguageToVlir({ languageId, fileName, source });
    const baseVlir = parsed.ok ? parsed.vlir : lowerVuirToVlir(result.vuir, source);
    const vlirMod = optimize ? optimizeVlir(baseVlir).module : baseVlir;
    const vlirSource = parsed.ok ? `Native ${languageId} frontend` : 'VUIR lowering';
    if (irLayer === 'vlir') {
      return {
        text: serializeVlir(vlirMod),
        ext: 'vlir.json',
        meta: `VLIR v${vlirMod.vlirVersion} · ${vlirMod.functions.length} fn(s) · ${vlirSource}`,
      };
    }
    const vmirMod = lowerVlirToVmir(vlirMod, vmirArch);
    return {
      text: serializeVmir(vmirMod),
      ext: `vmir-${vmirArch}.json`,
      meta: `VMIR v${vmirMod.vmirVersion} · ${vmirArch} (${vmirMod.abi}) · ${vmirMod.functions.length} fn(s)`,
    };
  }, [activeTab, irLayer, vmirArch, result.vuir, languageId, fileName, source, optimize]);

  const matchingHostTool = useMemo(() => {
    const lang = LANGUAGES.find((l) => l.id === languageId);
    const targetBinary = lang?.toolchainBinary ?? (languageId === 'css' ? 'esbuild' : undefined);
    if (!targetBinary) return null;
    return toolchains.find((t) => t.binary === targetBinary) ?? null;
  }, [languageId, toolchains]);

  const canRunHostVerify = ['typescript', 'javascript', 'css', 'c', 'cpp', 'python', 'perl'].includes(languageId);

  const errorCount = result.diagnostics.filter((d) => d.severity === 'error').length;
  const warningCount = result.diagnostics.filter((d) => d.severity === 'warning').length;
  const sizeDelta = result.optimizationReport.outputBytes - result.optimizationReport.inputBytes;
  const sizePercent =
    result.optimizationReport.inputBytes > 0
      ? Math.round((sizeDelta / result.optimizationReport.inputBytes) * 100)
      : 0;
  const activePathParts = splitFilePath(fileName);

  const handleHostVerify = async () => {
    verifyAbortRef.current?.abort();
    const controller = new AbortController();
    verifyAbortRef.current = controller;
    const seq = ++verifySeqRef.current;
    setNativeState({ loading: true });
    try {
      const res = await fetch('/api/compile-native', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ languageId, source, optimize }),
        signal: controller.signal,
      });
      const data = await res.json();
      if (seq !== verifySeqRef.current) return;
      setNativeState({ loading: false, ...data });
      if (onHostVerified && data.tool) {
        onHostVerified({
          verified: Boolean(data.verified),
          tool: data.tool,
          outputBytes: data.outputBytes,
          sha256: data.sha256,
          durationMs: data.durationMs,
        });
      }
    } catch (err) {
      if (seq !== verifySeqRef.current) return;
      if (err instanceof DOMException && err.name === 'AbortError') return;
      setNativeState({
        loading: false,
        verified: false,
        error: err instanceof Error ? err.message : 'Host verification request failed.',
      });
    } finally {
      if (verifyAbortRef.current === controller) {
        verifyAbortRef.current = null;
      }
    }
  };

  const handleCreateSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = normalizeWorkspacePath(newFilePath);
    const err = validateWorkspaceFileName(
      cleaned,
      files.map((f) => f.fileName)
    );
    if (err) {
      setNewFileError(err);
      return;
    }
    const inferred = inferLanguageFromFileName(cleaned);
    const chosenLang = newFileLangOverride || inferred.languageId;
    const chosenGroup = groupForLanguage(chosenLang);
    onCreateFile(cleaned, chosenLang);
    setSampleFilter(chosenGroup);
    setExplorerQuery('');
    setNewFilePath('');
    setNewFileLangOverride('');
    setNewFileError(null);
    setNewFileOpen(false);
    setNativeState({ loading: false });
  };

  const handleCopyArtifact = () => {
    const text =
      activeTab === 'preview'
        ? webBundle.bundleHtml
        : activeTab === 'vuir'
        ? irArtifact?.text ?? serializeVuir(result.vuir)
        : activeTab === 'manifest'
        ? JSON.stringify(result.manifest, null, 2)
        : activeTab === 'output' && effectiveOutputSubView === 'diff' && lineDiff
        ? formatUnifiedPatch(fileName, result.outputFile, lineDiff)
        : activeTab === 'output' && effectiveOutputSubView === 'sourcemap' && result.sourceMap
        ? JSON.stringify(result.sourceMap, null, 2)
        : result.outputCode;
    navigator.clipboard?.writeText(text).catch(() => undefined);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1500);
  };

  const handleExportArtifact = () => {
    if (activeTab === 'preview') {
      downloadText('bundle.html', webBundle.bundleHtml, 'text/html');
    } else if (activeTab === 'vuir') {
      downloadText(
        `${fileName.replace(/^.*\//, '')}.${irArtifact?.ext ?? 'vuir.json'}`,
        irArtifact?.text ?? serializeVuir(result.vuir),
        'application/json'
      );
    } else if (activeTab === 'manifest') {
      downloadText(`${result.manifest.buildId}.manifest.json`, JSON.stringify(result.manifest, null, 2), 'application/json');
    } else if (activeTab === 'output' && effectiveOutputSubView === 'diff' && lineDiff) {
      downloadText(`${result.outputFile.replace(/^dist\//, '')}.patch`, formatUnifiedPatch(fileName, result.outputFile, lineDiff), 'text/x-diff');
    } else if (activeTab === 'output' && effectiveOutputSubView === 'sourcemap' && result.sourceMap) {
      downloadText(`${result.outputFile.replace(/^dist\//, '')}.map.json`, JSON.stringify(result.sourceMap, null, 2), 'application/json');
    } else {
      downloadText(result.outputFile.replace(/^dist\//, ''), result.outputCode, 'text/plain');
    }
  };

  return (
    <div className="flex-1 flex flex-col min-h-0 bg-[#F8FAFC]">
      <div className="max-w-[1600px] w-full mx-auto flex-1 flex flex-col min-h-0 px-4 sm:px-5 lg:px-6 py-4 gap-4">
        {/* Studio Header & Controls Bar */}
        <section
          aria-label="Workspace controls"
          className="bg-white border border-[#E2E8F0] rounded-xl px-4 lg:px-5 py-3.5 flex flex-col xl:flex-row xl:items-center justify-between gap-3.5"
        >
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setExplorerOpen((v) => !v)}
              aria-label={explorerOpen ? 'Hide explorer' : 'Show explorer'}
              aria-expanded={explorerOpen}
              className="hidden lg:inline-flex h-8 w-8 items-center justify-center rounded-lg border border-[#E2E8F0] text-[#475569] hover:text-[#0F172A] hover:bg-[#F8FAFC] transition-colors shrink-0"
            >
              {explorerOpen ? (
                <PanelLeftClose className="w-4 h-4" aria-hidden="true" />
              ) : (
                <PanelLeftOpen className="w-4 h-4" aria-hidden="true" />
              )}
            </button>
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 text-sm font-display font-semibold text-[#0F172A] min-w-0">
                <span className="text-[#64748B] font-medium shrink-0">Workspace</span>
                <span className="text-[#CBD5E1] shrink-0" aria-hidden="true">/</span>
                <span className="font-mono text-[13px] truncate">
                  <span className="text-[#64748B] font-normal">{activePathParts.dir}</span>
                  <span>{activePathParts.base}</span>
                </span>
              </div>
              <p className="text-xs text-[#64748B] truncate mt-0.5">
                {result.language.backend} · {result.compatibility.abi} · {result.language.strategy} frontend
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <label className="flex items-center gap-2 text-xs text-[#475569] whitespace-nowrap">
              <span className="sr-only sm:not-sr-only font-medium">Language</span>
              <select
                aria-label="Source language"
                value={languageId}
                onChange={(e) => {
                  setNativeState({ loading: false });
                  onLanguageChange(e.target.value);
                }}
                className="h-9 px-3 text-xs font-medium text-[#0F172A] bg-[#F8FAFC] border border-[#CBD5E1] rounded-lg hover:border-[#94A3B8] transition-colors"
              >
                <optgroup label="20 Programming Languages">
                  {LANGUAGES.filter((l) => !l.isWebFrontendOnly).map((l) => (
                    <option key={l.id} value={l.id}>
                      {String(l.index).padStart(2, '0')}. {l.name}
                    </option>
                  ))}
                </optgroup>
                <optgroup label="Web Frontends">
                  {LANGUAGES.filter((l) => l.isWebFrontendOnly).map((l) => (
                    <option key={l.id} value={l.id}>
                      {l.name}
                    </option>
                  ))}
                </optgroup>
              </select>
            </label>

            <label className="flex items-center gap-2 text-xs text-[#475569] whitespace-nowrap">
              <span className="sr-only sm:not-sr-only font-medium">Target</span>
              <select
                aria-label="Target platform"
                value={targetId}
                onChange={(e) => onTargetChange(e.target.value)}
                className="h-9 px-3 text-xs font-medium text-[#0F172A] bg-[#F8FAFC] border border-[#CBD5E1] rounded-lg hover:border-[#94A3B8] transition-colors"
              >
                {TARGETS.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.label}
                  </option>
                ))}
              </select>
            </label>

            <button
              type="button"
              onClick={() => onOptimizeChange(!optimize)}
              aria-pressed={optimize}
              className={`h-9 px-3 inline-flex items-center gap-1.5 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap shrink-0 ${
                optimize
                  ? 'bg-[#EFF6FF] border-[#BFDBFE] text-[#1D4ED8]'
                  : 'bg-white border-[#CBD5E1] text-[#334155] hover:bg-[#F8FAFC]'
              }`}
            >
              <SlidersHorizontal className="w-3.5 h-3.5" aria-hidden="true" />
              Optimize {optimize ? 'On' : 'Off'}
            </button>

            {canRunHostVerify && (
              <button
                type="button"
                onClick={handleHostVerify}
                disabled={nativeState.loading}
                className="h-9 px-3 inline-flex items-center gap-1.5 text-xs font-medium rounded-lg border border-[#CBD5E1] bg-white text-[#0F172A] hover:bg-[#F1F5F9] disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
              >
                <Cpu className="w-3.5 h-3.5" aria-hidden="true" />
                {nativeState.loading ? 'Verifying…' : 'Verify on Host'}
              </button>
            )}

            <button
              type="button"
              onClick={onCompile}
              aria-keyshortcuts="Control+Enter Meta+Enter"
              className="h-9 px-4 inline-flex items-center gap-1.5 text-xs font-medium rounded-lg bg-[#1D4ED8] text-white hover:bg-[#1E40AF] transition-colors whitespace-nowrap shrink-0"
            >
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              Compile
            </button>
          </div>
        </section>

        {/* Clean Tabular Compilation Verdict Strip */}
        <section
          aria-label="Build verdict summary"
          className="bg-white border border-[#E2E8F0] rounded-xl grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-[#E2E8F0] tabular-nums"
        >
          <div className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1">
            <span className="text-xs text-[#64748B] whitespace-nowrap">Compatibility</span>
            <StatusText status={result.compatibility.status} compact />
          </div>
          <div className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1 border-l border-[#E2E8F0] lg:border-l-0">
            <span className="text-xs text-[#64748B] whitespace-nowrap">Diagnostics</span>
            <span className="text-xs font-mono text-[#0F172A] whitespace-nowrap">
              <span className={errorCount > 0 ? 'text-[#B91C1C] font-semibold' : ''}>{errorCount} err</span>
              <span className="text-[#CBD5E1] mx-1.5">/</span>
              <span className={warningCount > 0 ? 'text-[#B45309] font-semibold' : ''}>{warningCount} warn</span>
            </span>
          </div>
          <div className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1">
            <span className="text-xs text-[#64748B] whitespace-nowrap">Artifact Size</span>
            <span className="text-xs font-mono text-[#0F172A] whitespace-nowrap">
              {result.optimizationReport.inputBytes} B → {result.optimizationReport.outputBytes} B
              {sizeDelta < 0 && (
                <span className="hidden sm:inline text-[#15803D] ml-1.5">({sizePercent}%)</span>
              )}
            </span>
          </div>
          <div className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1 border-l border-[#E2E8F0] lg:border-l-0">
            <span className="text-xs text-[#64748B] whitespace-nowrap">Compile Time</span>
            <span className="text-xs font-mono text-[#0F172A] whitespace-nowrap truncate">
              {result.durationMs} ms · {result.manifest.buildId.slice(0, 10)}
            </span>
          </div>
        </section>

        {/* Framed 3-Pane Studio Canvas */}
        <div
          className={`flex-1 min-h-[540px] grid grid-cols-1 gap-4 items-stretch ${
            explorerOpen ? 'lg:grid-cols-[260px_1fr]' : 'lg:grid-cols-1'
          }`}
        >
          {/* Left Project Explorer Card */}
          {explorerOpen && (
            <aside
              aria-label="Project files and language samples"
              className="bg-white border border-[#E2E8F0] rounded-xl overflow-hidden flex flex-col max-h-[680px] lg:max-h-[660px]"
            >
              <div className="p-4 border-b border-[#E2E8F0] space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <h2 className="text-xs font-semibold text-[#0F172A] tracking-wide whitespace-nowrap shrink-0">
                    Explorer
                  </h2>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="text-[11px] font-mono text-[#64748B] tabular-nums whitespace-nowrap">
                      {files.length} files
                    </span>
                    <button
                      type="button"
                      aria-label="New file"
                      onClick={() => {
                        setNewFileOpen((v) => !v);
                        setNewFileError(null);
                      }}
                      className="h-6 px-2 inline-flex items-center gap-1 text-[11px] font-medium text-[#1D4ED8] hover:bg-[#EFF6FF] rounded-md transition-colors whitespace-nowrap shrink-0"
                    >
                      <Plus className="w-3 h-3" aria-hidden="true" />
                      New
                    </button>
                  </div>
                </div>

                {newFileOpen && (
                  <form
                    onSubmit={handleCreateSubmit}
                    className="p-3 bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg space-y-2.5"
                  >
                    <div>
                      <label htmlFor="new-workspace-file" className="block text-[11px] font-medium text-[#334155] mb-1">
                        File path
                      </label>
                      <input
                        id="new-workspace-file"
                        type="text"
                        placeholder="src/helper.ts"
                        value={newFilePath}
                        onChange={(e) => {
                          setNewFilePath(e.target.value);
                          setNewFileError(null);
                        }}
                        className="w-full h-8 px-2.5 text-xs font-mono bg-white border border-[#CBD5E1] rounded-md text-[#0F172A]"
                      />
                    </div>
                    <div>
                      <label htmlFor="new-workspace-lang" className="block text-[11px] font-medium text-[#334155] mb-1">
                        Language
                      </label>
                      <select
                        id="new-workspace-lang"
                        value={newFileLangOverride}
                        onChange={(e) => setNewFileLangOverride(e.target.value)}
                        className="w-full h-8 px-2 text-xs bg-white border border-[#CBD5E1] rounded-md text-[#0F172A]"
                      >
                        <option value="">
                          Auto ({inferLanguageFromFileName(newFilePath || 'file.ts').label})
                        </option>
                        {LANGUAGES.map((l) => (
                          <option key={l.id} value={l.id}>
                            {l.name}
                          </option>
                        ))}
                      </select>
                    </div>
                    {newFileError && (
                      <p role="alert" className="text-[11px] text-[#B91C1C] leading-snug">
                        {newFileError}
                      </p>
                    )}
                    <div className="flex items-center justify-end gap-1.5">
                      <button
                        type="button"
                        onClick={() => {
                          setNewFileOpen(false);
                          setNewFileError(null);
                        }}
                        className="h-7 px-2.5 text-[11px] font-medium text-[#475569] hover:text-[#0F172A] rounded-md"
                      >
                        Cancel
                      </button>
                      <button
                        type="submit"
                        className="h-7 px-3 text-[11px] font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md"
                      >
                        Create
                      </button>
                    </div>
                  </form>
                )}

                <label className="relative block">
                  <Search className="w-3.5 h-3.5 text-[#94A3B8] absolute left-2.5 top-1/2 -translate-y-1/2" aria-hidden="true" />
                  <input
                    type="search"
                    value={explorerQuery}
                    onChange={(e) => setExplorerQuery(e.target.value)}
                    placeholder="Filter files…"
                    aria-label="Filter workspace files"
                    className="w-full h-8 pl-8 pr-2.5 text-xs bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg text-[#0F172A] placeholder-[#94A3B8] focus:bg-white focus:border-[#94A3B8] transition-colors"
                  />
                </label>

                <div
                  className="flex items-center gap-1 p-0.5 bg-[#F1F5F9] rounded-lg"
                  role="tablist"
                  aria-label="Sample categories"
                >
                  {(
                    [
                      ['web-project', 'Web'],
                      ['native-and-vm', 'Native'],
                      ['scripting', 'Script'],
                    ] as const
                  ).map(([key, label]) => (
                    <button
                      key={key}
                      type="button"
                      role="tab"
                      aria-selected={sampleFilter === key}
                      onClick={() => {
                        setSampleFilter(key);
                        setExplorerQuery('');
                      }}
                      className={`flex-1 px-2 py-1.5 text-[11px] font-medium rounded-md transition-colors whitespace-nowrap ${
                        sampleFilter === key && !explorerQuery
                          ? 'bg-white text-[#0F172A] shadow-xs'
                          : 'text-[#475569] hover:text-[#0F172A]'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              <nav
                className="flex-1 flex lg:flex-col overflow-x-auto lg:overflow-y-auto p-2 gap-1"
                aria-label="Source files"
              >
                {filteredSamples.map((sample) => {
                  const active = sample.id === activeSampleId;
                  const isModified = modifiedFileIds.has(sample.id);
                  const parts = splitFilePath(sample.fileName);
                  return (
                    <div
                      key={sample.id}
                      className={`flex items-center justify-between gap-1 rounded-lg transition-colors shrink-0 lg:w-full ${
                        active
                          ? 'bg-[#EFF6FF] text-[#1D4ED8]'
                          : 'text-[#334155] hover:bg-[#F8FAFC]'
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() => {
                          setNativeState({ loading: false });
                          onSelectSample(sample);
                        }}
                        className="flex-1 min-w-0 flex items-center justify-between gap-2 px-3 py-2 text-left whitespace-nowrap"
                      >
                        <span className="flex items-center gap-2 min-w-0">
                          <FileCode2
                            className={`w-3.5 h-3.5 shrink-0 ${active ? 'text-[#1D4ED8]' : 'text-[#94A3B8]'}`}
                            aria-hidden="true"
                          />
                          <span className="text-xs truncate">
                            {explorerQuery && (
                              <span className="text-[#94A3B8] font-normal">{parts.dir}</span>
                            )}
                            <span className={active ? 'font-semibold' : 'font-medium'}>{parts.base}</span>
                          </span>
                        </span>
                        <span
                          className={`text-[10px] font-mono shrink-0 ${
                            isModified ? 'text-[#B45309]' : active ? 'text-[#1D4ED8]/80' : 'text-[#64748B]'
                          }`}
                        >
                          {isModified ? 'edited' : sample.isCustom ? 'custom' : sample.label}
                        </span>
                      </button>
                      {sample.isCustom && (
                        <button
                          type="button"
                          aria-label={`Delete ${sample.fileName}`}
                          onClick={() => onDeleteFile(sample.id)}
                          className="mr-1.5 h-6 w-6 inline-flex items-center justify-center rounded-md text-[#64748B] hover:text-[#B91C1C] hover:bg-white transition-colors shrink-0"
                        >
                          <Trash2 className="w-3 h-3" aria-hidden="true" />
                        </button>
                      )}
                    </div>
                  );
                })}
                {filteredSamples.length === 0 && (
                  <div className="px-3 py-6 text-center text-xs text-[#64748B] space-y-2">
                    <p>No files match "{explorerQuery}".</p>
                    <button
                      type="button"
                      onClick={() => setExplorerQuery('')}
                      className="text-xs font-medium text-[#1D4ED8] hover:text-[#1E40AF]"
                    >
                      Clear filter
                    </button>
                  </div>
                )}
              </nav>

              <div className="hidden lg:block px-4 py-3.5 border-t border-[#E2E8F0] bg-[#F8FAFC] space-y-1.5">
                <p className="text-[11px] font-semibold text-[#0F172A]">Active Strategy</p>
                <p className="text-[11px] text-[#475569] leading-relaxed">
                  {result.language.strategy === 'managed'
                    ? 'Managed frontend — zero external runtime dependencies.'
                    : result.language.strategy === 'hybrid'
                    ? 'Hybrid frontend: Valdevra VUIR + PHP runtime.'
                    : `Adapter mode: delegates codegen to ${result.language.toolchain}.`}
                </p>
                <div className="pt-1 text-[11px] font-mono text-[#475569] tabular-nums space-y-0.5">
                  <p>
                    Bundle: {webBundle.stats.bundleBytes} B · {webBundle.assets.length} assets
                  </p>
                  {matchingHostTool && (
                    <p>
                      Host {matchingHostTool.binary}:{' '}
                      <span className={matchingHostTool.available ? 'text-[#15803D]' : 'text-[#B45309]'}>
                        {matchingHostTool.available ? 'detected' : 'not installed'}
                      </span>
                    </p>
                  )}
                </div>
              </div>
            </aside>
          )}

          {/* Editor & Inspector Split */}
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4 min-w-0 items-stretch">
            {/* Dark Graphite Source Editor Card */}
            <section
              aria-label="Source code editor"
              className="flex flex-col rounded-xl border border-[#1E293B] bg-[#0F172A] text-[#E2E8F0] overflow-hidden min-h-[480px] lg:max-h-[660px]"
            >
              <div className="px-4 py-2.5 bg-[#0B1220] border-b border-[#1E293B] flex items-center justify-between gap-3 text-xs">
                <div className="flex items-center gap-2 min-w-0">
                  <span className="font-mono text-[#F8FAFC] truncate">{fileName}</span>
                  <span className="text-[#475569] shrink-0" aria-hidden="true">·</span>
                  <span className="text-[#94A3B8] whitespace-nowrap shrink-0">
                    {result.language.name} {result.language.versions[0]}
                  </span>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <span className="hidden sm:inline text-[11px] font-mono text-[#64748B] tabular-nums">
                    {lineCount} ln
                  </span>
                  <button
                    type="button"
                    onClick={() => setWordWrap((v) => !v)}
                    aria-pressed={wordWrap}
                    aria-label="Toggle word wrap"
                    className={`h-6 px-1.5 inline-flex items-center gap-1 rounded text-[11px] transition-colors whitespace-nowrap ${
                      wordWrap
                        ? 'bg-[#1E293B] text-[#93C5FD]'
                        : 'text-[#94A3B8] hover:text-white hover:bg-[#1E293B]'
                    }`}
                  >
                    <WrapText className="w-3 h-3" aria-hidden="true" />
                    Wrap
                  </button>
                  {onResetFile && (
                    <button
                      type="button"
                      onClick={onResetFile}
                      className="h-6 px-1.5 inline-flex items-center gap-1 rounded text-[11px] text-[#94A3B8] hover:text-white hover:bg-[#1E293B] transition-colors whitespace-nowrap"
                    >
                      <RotateCcw className="w-3 h-3" aria-hidden="true" />
                      Reset
                    </button>
                  )}
                </div>
              </div>

              <div ref={editorScrollRef} className="flex-1 flex items-start min-h-0 overflow-auto">
                <div
                  aria-hidden="true"
                  className="py-4 pl-3 pr-2.5 text-right font-mono text-xs leading-6 text-[#475569] select-none border-r border-[#1E293B] bg-[#0B1220] shrink-0 min-h-full"
                >
                  {Array.from({ length: lineCount }, (_, idx) => (
                    <div key={idx}>{idx + 1}</div>
                  ))}
                </div>
                <textarea
                  ref={editorRef}
                  rows={Math.max(20, lineCount)}
                  aria-label={`Source code for ${fileName}`}
                  spellCheck={false}
                  value={source}
                  onChange={(e) => onSourceChange(e.target.value)}
                  onKeyDown={(e) => {
                    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                      e.preventDefault();
                      onCompile();
                    }
                  }}
                  className={`code-input flex-1 w-full p-4 bg-[#0F172A] text-[#F1F5F9] text-xs leading-6 resize-none overflow-y-hidden focus:outline-none selection:bg-[#1D4ED8]/45 ${
                    wordWrap ? 'whitespace-pre-wrap break-words' : 'whitespace-pre overflow-x-auto'
                  }`}
                />
              </div>
            </section>

            {/* Right Compiler Output & Inspection Card */}
            <section
              aria-label="Compiler output and inspection"
              className="flex flex-col rounded-xl border border-[#E2E8F0] bg-white overflow-hidden min-h-[480px] lg:max-h-[660px] min-w-0"
            >
              <div className="px-3 pt-2 border-b border-[#E2E8F0] bg-[#FFFFFF] flex items-center justify-between gap-2 min-w-0">
                <div
                  className="flex items-center gap-0.5 overflow-x-auto min-w-0"
                  role="tablist"
                  aria-label="Inspection tabs"
                >
                  {(
                    [
                      ['output', 'Output'],
                      ['preview', 'Preview'],
                      ['vuir', `IR (${result.vuir.metadata.nodeCount})`],
                      ['diagnostics', `Diag (${result.diagnostics.length})`],
                      ['graph', 'Graph'],
                      ['manifest', 'Manifest'],
                    ] as Array<[OutputTab, string]>
                  ).map(([tabId, label]) => (
                    <button
                      key={tabId}
                      type="button"
                      role="tab"
                      aria-selected={activeTab === tabId}
                      onClick={() => setActiveTab(tabId)}
                      className={`px-2 py-2.5 text-xs font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                        activeTab === tabId
                          ? 'border-[#1D4ED8] text-[#1D4ED8]'
                          : 'border-transparent text-[#475569] hover:text-[#0F172A]'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                <div className="flex items-center gap-1 shrink-0 mb-1.5">
                  <button
                    type="button"
                    onClick={handleCopyArtifact}
                    aria-label="Copy current artifact"
                    className="h-7 px-2 inline-flex items-center gap-1 text-xs font-medium text-[#334155] hover:text-[#0F172A] hover:bg-[#F1F5F9] rounded-md transition-colors whitespace-nowrap shrink-0"
                  >
                    {copied ? (
                      <Check className="w-3.5 h-3.5 text-[#15803D]" aria-hidden="true" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                    )}
                    {copied ? 'Copied' : 'Copy'}
                  </button>
                  <button
                    type="button"
                    onClick={handleExportArtifact}
                    aria-label="Download current artifact"
                    className="h-7 px-2 inline-flex items-center gap-1 text-xs font-medium text-[#334155] hover:text-[#0F172A] hover:bg-[#F1F5F9] rounded-md transition-colors whitespace-nowrap shrink-0"
                  >
                    <Download className="w-3.5 h-3.5" aria-hidden="true" />
                    Export
                  </button>
                </div>
              </div>

              {/* Host Verification Result Banner */}
              {(nativeState.verified !== undefined || nativeState.error) && (
                <div
                  className={`px-4 py-2.5 border-b border-[#E2E8F0] text-xs flex flex-wrap items-center justify-between gap-2 ${
                    nativeState.verified
                      ? 'bg-[#F0FDF4] text-[#166534]'
                      : 'bg-[#FEF2F2] text-[#991B1B]'
                  }`}
                >
                  <div className="flex flex-col gap-0.5 min-w-0 flex-1">
                    <span className="flex items-center gap-2 font-medium">
                      {nativeState.verified ? (
                        <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
                      ) : (
                        <XCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
                      )}
                      {nativeState.verified
                        ? `Host verified via ${nativeState.tool}: ${nativeState.artifactType} (${nativeState.outputBytes} B in ${nativeState.durationMs} ms)`
                        : nativeState.error || nativeState.message}
                    </span>
                    {nativeState.note && (
                      <span className="text-[11px] opacity-85 pl-6">{nativeState.note}</span>
                    )}
                    {nativeState.stderr && (
                      <pre className="mt-1.5 ml-6 p-2 rounded bg-white/70 border border-current/15 font-mono text-[11px] leading-4 whitespace-pre-wrap overflow-x-auto max-h-24">
                        {nativeState.stderr}
                      </pre>
                    )}
                  </div>

                  <div className="flex items-center gap-3 shrink-0">
                    {nativeState.sha256 && (
                      <span className="font-mono text-[11px] opacity-80">
                        sha256:{nativeState.sha256.slice(0, 10)}
                      </span>
                    )}
                    {nativeState.artifactBase64 && nativeState.artifactFileName && (
                      <button
                        type="button"
                        onClick={() =>
                          downloadBase64(nativeState.artifactFileName!, nativeState.artifactBase64!)
                        }
                        className="px-2.5 py-1 inline-flex items-center gap-1 rounded-md bg-white border border-[#86EFAC] text-[#166534] font-medium hover:bg-[#DCFCE7] transition-colors whitespace-nowrap"
                      >
                        <Download className="w-3 h-3" aria-hidden="true" />
                        Download {nativeState.artifactFileName}
                      </button>
                    )}
                  </div>
                </div>
              )}

              <div className="flex-1 min-h-0 overflow-auto">
                {activeTab === 'output' && (
                  <div className="h-full flex flex-col">
                    <div className="px-4 py-2 bg-[#F8FAFC] border-b border-[#E2E8F0] flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#475569] font-mono">
                      <div className="flex items-center gap-3">
                        <span className="text-[#0F172A]">{result.outputFile}</span>
                        <div
                          role="tablist"
                          aria-label="Output view mode"
                          className="inline-flex items-center p-0.5 bg-[#E2E8F0]/70 rounded-md font-sans"
                        >
                          <button
                            type="button"
                            role="tab"
                            aria-selected={effectiveOutputSubView === 'code'}
                            onClick={() => setOutputSubView('code')}
                            className={`px-2 py-0.5 rounded text-[11px] font-medium transition-colors ${
                              effectiveOutputSubView === 'code'
                                ? 'bg-white text-[#0F172A] shadow-xs'
                                : 'text-[#64748B] hover:text-[#0F172A]'
                            }`}
                          >
                            Code
                          </button>
                          <button
                            type="button"
                            role="tab"
                            aria-selected={effectiveOutputSubView === 'diff'}
                            onClick={() => setOutputSubView('diff')}
                            className={`px-2 py-0.5 rounded text-[11px] font-medium transition-colors ${
                              effectiveOutputSubView === 'diff'
                                ? 'bg-white text-[#0F172A] shadow-xs'
                                : 'text-[#64748B] hover:text-[#0F172A]'
                            }`}
                          >
                            Diff
                          </button>
                          {result.sourceMap && (
                            <button
                              type="button"
                              role="tab"
                              aria-selected={effectiveOutputSubView === 'sourcemap'}
                              onClick={() => setOutputSubView('sourcemap')}
                              className={`px-2 py-0.5 rounded text-[11px] font-medium transition-colors ${
                                effectiveOutputSubView === 'sourcemap'
                                  ? 'bg-white text-[#0F172A] shadow-xs'
                                  : 'text-[#64748B] hover:text-[#0F172A]'
                              }`}
                            >
                              Source Map
                            </button>
                          )}
                        </div>
                      </div>
                      <span className="tabular-nums">
                        {effectiveOutputSubView === 'diff' && lineDiff ? (
                          <>
                            <span className="text-[#15803D]">+{lineDiff.added}</span>
                            <span className="mx-1.5 text-[#CBD5E1]">/</span>
                            <span className="text-[#B91C1C]">-{lineDiff.removed}</span>
                          </>
                        ) : effectiveOutputSubView === 'sourcemap' && result.sourceMap ? (
                          `v${result.sourceMap.version} · ${result.sourceMap.mappingsCount} line mappings`
                        ) : result.optimizationReport.passes.length > 0 ? (
                          `Passes: ${result.optimizationReport.passes.join(', ')}`
                        ) : (
                          'Unoptimized emit'
                        )}
                      </span>
                    </div>

                    {effectiveOutputSubView === 'diff' && lineDiff ? (
                      <div className="flex-1 font-mono text-xs leading-6 overflow-x-auto" aria-label="Source to output diff">
                        {lineDiff.lines.map((line, idx) => (
                          <div
                            key={idx}
                            className={`flex px-3 whitespace-pre ${
                              line.kind === 'added'
                                ? 'bg-[#F0FDF4] text-[#14532D]'
                                : line.kind === 'removed'
                                ? 'bg-[#FEF2F2] text-[#7F1D1D]'
                                : 'text-[#334155]'
                            }`}
                          >
                            <span className="w-7 text-right pr-2 select-none text-[#94A3B8] shrink-0 tabular-nums">
                              {line.sourceLine ?? ''}
                            </span>
                            <span className="w-7 text-right pr-2 select-none text-[#94A3B8] shrink-0 tabular-nums">
                              {line.outputLine ?? ''}
                            </span>
                            <span
                              className={`w-4 select-none shrink-0 font-semibold ${
                                line.kind === 'added'
                                  ? 'text-[#15803D]'
                                  : line.kind === 'removed'
                                  ? 'text-[#B91C1C]'
                                  : 'text-[#CBD5E1]'
                              }`}
                            >
                              {line.kind === 'added' ? '+' : line.kind === 'removed' ? '−' : ' '}
                            </span>
                            <span>{line.text || ' '}</span>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <pre
                        className={`flex-1 p-4 text-xs leading-6 font-mono text-[#0F172A] ${
                          wordWrap ? 'whitespace-pre-wrap break-words' : 'whitespace-pre overflow-x-auto'
                        }`}
                      >
                        {effectiveOutputSubView === 'sourcemap' && result.sourceMap
                          ? JSON.stringify(result.sourceMap, null, 2)
                          : result.outputCode}
                      </pre>
                    )}
                  </div>
                )}

                {activeTab === 'preview' && (
                  <div className="flex flex-col h-full min-h-[440px]">
                    <div className="px-4 py-2 bg-[#F8FAFC] border-b border-[#E2E8F0] flex items-center justify-between gap-3 text-[11px] font-mono text-[#475569]">
                      <span className="truncate min-w-0">
                        {webBundle.hashedJsFile.replace('dist/assets/', '')} ·{' '}
                        {webBundle.hashedCssFile.replace('dist/assets/', '')}
                      </span>
                      <span className="tabular-nums shrink-0 whitespace-nowrap">
                        {webBundle.treeShaking.usedExports.length}/{webBundle.treeShaking.totalExports} exports ·{' '}
                        {webBundle.stats.bundleBytes} B
                      </span>
                    </div>
                    <iframe
                      ref={iframeRef}
                      title="Compiled Web Bundle Live Preview"
                      sandbox="allow-scripts"
                      srcDoc={webBundle.bundleHtml}
                      className="flex-1 w-full min-h-[300px] bg-white border-0"
                    />
                    <div className="border-t border-[#1E293B] bg-[#0F172A] text-[#E2E8F0] shrink-0">
                      <div className="px-3.5 py-1.5 bg-[#0B1220] border-b border-[#1E293B] flex items-center justify-between gap-2 text-[11px]">
                        <span className="inline-flex items-center gap-1.5 font-mono text-[#94A3B8]">
                          <Terminal className="w-3 h-3" aria-hidden="true" />
                          Runtime Console · {previewLogs.length} {previewLogs.length === 1 ? 'entry' : 'entries'}
                        </span>
                        <button
                          type="button"
                          onClick={() => setPreviewLogs([])}
                          disabled={previewLogs.length === 0}
                          className="text-[11px] text-[#94A3B8] hover:text-white transition-colors disabled:opacity-40 disabled:cursor-not-allowed disabled:hover:text-[#94A3B8]"
                        >
                          Clear
                        </button>
                      </div>
                      <div
                        aria-label="Preview runtime console"
                        className="px-3.5 py-2 font-mono text-[11px] leading-5 max-h-28 overflow-y-auto space-y-1"
                      >
                        {previewLogs.length === 0 ? (
                          <p className="text-[#64748B]">Waiting for preview output…</p>
                        ) : (
                          previewLogs.map((entry, idx) => (
                            <div key={idx} className="flex items-start gap-2">
                              <span
                                className={`shrink-0 uppercase text-[10px] font-semibold w-10 ${
                                  entry.level === 'error'
                                    ? 'text-[#FCA5A5]'
                                    : entry.level === 'warn'
                                    ? 'text-[#FCD34D]'
                                    : 'text-[#86EFAC]'
                                }`}
                              >
                                {entry.level === 'log' ? 'info' : entry.level}
                              </span>
                              <span className="text-[#E2E8F0] break-words min-w-0">{entry.text}</span>
                            </div>
                          ))
                        )}
                      </div>
                    </div>
                  </div>
                )}

                {activeTab === 'vuir' && (
                  <div className="h-full flex flex-col">
                    <div className="px-4 py-2 bg-[#F8FAFC] border-b border-[#E2E8F0] flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#475569]">
                      <div className="flex items-center gap-2">
                        <div
                          role="tablist"
                          aria-label="IR layer"
                          className="inline-flex items-center p-0.5 bg-[#E2E8F0]/70 rounded-md"
                        >
                          {(['vuir', 'vlir', 'vmir'] as const).map((layer) => (
                            <button
                              key={layer}
                              type="button"
                              role="tab"
                              aria-selected={irLayer === layer}
                              onClick={() => setIrLayer(layer)}
                              className={`px-2 py-0.5 rounded text-[11px] font-medium uppercase transition-colors ${
                                irLayer === layer
                                  ? 'bg-white text-[#0F172A] shadow-xs'
                                  : 'text-[#64748B] hover:text-[#0F172A]'
                              }`}
                            >
                              {layer}
                            </button>
                          ))}
                        </div>
                        {irLayer === 'vmir' && (
                          <select
                            aria-label="VMIR target architecture"
                            value={vmirArch}
                            onChange={(e) => setVmirArch(e.target.value as VmirArch)}
                            className="h-6 px-1.5 text-[11px] font-mono bg-white border border-[#CBD5E1] rounded text-[#0F172A]"
                          >
                            <option value="x86-64">x86-64 (SysV)</option>
                            <option value="arm64">ARM64 (AAPCS64)</option>
                          </select>
                        )}
                      </div>
                      <span className="font-mono text-[#64748B] tabular-nums">
                        {irArtifact?.meta ?? `VUIR v${result.vuir.vuirVersion}`}
                      </span>
                    </div>
                    <pre className="flex-1 p-5 text-xs leading-6 font-mono text-[#0F172A] overflow-x-auto whitespace-pre">
                      {irArtifact?.text ?? serializeVuir(result.vuir)}
                    </pre>
                  </div>
                )}

                {activeTab === 'diagnostics' && (
                  <div className="divide-y divide-[#E2E8F0]">
                    {result.diagnostics.length === 0 ? (
                      <div className="p-10 text-center">
                        <CheckCircle2 className="w-6 h-6 text-[#15803D] mx-auto mb-2.5" aria-hidden="true" />
                        <p className="text-sm font-semibold text-[#0F172A]">No diagnostics reported</p>
                        <p className="text-xs text-[#64748B] mt-1 max-w-xs mx-auto">
                          Syntax, VUIR schema, and target compatibility checks all passed cleanly.
                        </p>
                      </div>
                    ) : (
                      result.diagnostics.map((d, idx) => (
                        <div key={`${d.code}-${idx}`} className="p-4">
                          <div className="flex items-start gap-2.5">
                            {d.severity === 'error' ? (
                              <XCircle className="w-4 h-4 text-[#B91C1C] shrink-0 mt-0.5" aria-hidden="true" />
                            ) : d.severity === 'warning' ? (
                              <AlertTriangle className="w-4 h-4 text-[#B45309] shrink-0 mt-0.5" aria-hidden="true" />
                            ) : (
                              <Info className="w-4 h-4 text-[#1D4ED8] shrink-0 mt-0.5" aria-hidden="true" />
                            )}
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center gap-2 text-xs">
                                <span className="font-mono font-semibold text-[#0F172A]">{d.code}</span>
                                <span className="text-[#CBD5E1]">·</span>
                                <span className="capitalize text-[#475569]">{d.severity}</span>
                                <span className="text-[#CBD5E1]">·</span>
                                <span className="capitalize text-[#64748B]">{d.category}</span>
                                {d.location && (
                                  <>
                                    <span className="text-[#CBD5E1]">·</span>
                                    <button
                                      type="button"
                                      onClick={() => jumpToLocation(d.location!.line, d.location!.column)}
                                      className="font-mono text-[#1D4ED8] hover:underline"
                                    >
                                      {d.location.file}:{d.location.line}:{d.location.column}
                                    </button>
                                  </>
                                )}
                              </div>
                              <p className="text-sm text-[#0F172A] mt-1">{d.message}</p>
                              {d.explanation && (
                                <p className="text-xs text-[#475569] mt-1 leading-relaxed">{d.explanation}</p>
                              )}
                              {d.suggestion && (
                                <p className="text-xs text-[#1D4ED8] mt-1.5">Suggestion: {d.suggestion}</p>
                              )}
                            </div>
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                )}

                {activeTab === 'graph' && (
                  <div className="p-5 space-y-5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <FolderGit2 className="w-4 h-4 text-[#475569]" aria-hidden="true" />
                        <h3 className="text-sm font-semibold text-[#0F172A]">Web Starter Module Graph</h3>
                      </div>
                      <span className="text-xs font-mono text-[#64748B] tabular-nums">
                        {webBundle.graph.files.length} files · {webBundle.graph.edges.length} edges
                        {webBundle.dynamicChunks.length > 0 ? ` · ${webBundle.dynamicChunks.length} dynamic` : ''} ·{' '}
                        {webBundle.graph.cycles.length} cycles
                      </span>
                    </div>

                    {webBundle.graph.cycles.length > 0 && (
                      <div
                        role="alert"
                        className="px-3.5 py-2.5 rounded-lg bg-[#FEF2F2] border border-[#FECACA] text-xs text-[#991B1B] flex items-start gap-2"
                      >
                        <XCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                        <span>
                          Circular dependency detected: {webBundle.graph.cycles.map((c) => c.join(' → ')).join(' | ')}
                        </span>
                      </div>
                    )}

                    <ModuleGraphSvg
                      graph={webBundle.graph}
                      activeFile={fileName}
                      onSelectFile={(targetFileName) => {
                        const match = files.find((f) => f.fileName === targetFileName);
                        if (match) {
                          setNativeState({ loading: false });
                          onSelectSample(match);
                        }
                      }}
                    />

                    <div className="space-y-1">
                      <p className="text-xs font-semibold text-[#0F172A] pb-1">Content-Hashed Bundle Assets</p>
                      {webBundle.assets.map((asset) => {
                        const baseName = asset.emittedPath.replace(/^.*\//, '');
                        const downloadInfo =
                          asset.emittedPath === webBundle.hashedJsFile
                            ? {
                                name: baseName,
                                content: `${webBundle.bundledJs}\n//# sourceMappingURL=${webBundle.hashedSourceMapFile.replace(/^.*\//, '')}\n`,
                                mime: 'application/javascript',
                              }
                            : asset.emittedPath === webBundle.hashedSourceMapFile
                            ? { name: baseName, content: webBundle.sourceMapJson, mime: 'application/json' }
                            : asset.emittedPath === webBundle.hashedCssFile
                            ? { name: baseName, content: webBundle.bundledCss, mime: 'text/css' }
                            : asset.emittedPath === 'dist/bundle.html'
                            ? { name: baseName, content: webBundle.bundleHtml, mime: 'text/html' }
                            : null;
                        return (
                          <div
                            key={asset.emittedPath}
                            className="flex items-center justify-between gap-3 py-2 border-b border-[#F1F5F9] text-xs font-mono"
                          >
                            <span className="text-[#0F172A] truncate">{asset.emittedPath}</span>
                            <div className="flex items-center gap-2.5 shrink-0">
                              <span className="text-[#64748B] tabular-nums" title="FNV-1a-256 (offline core digest)">
                                {asset.bytes} B · fnv1a:{asset.sha256.slice(0, 8)}
                              </span>
                              {downloadInfo && (
                                <button
                                  type="button"
                                  onClick={() => downloadText(downloadInfo.name, downloadInfo.content, downloadInfo.mime)}
                                  className="p-1 rounded text-[#64748B] hover:text-[#0F172A] hover:bg-[#F1F5F9] transition-colors"
                                  title={`Download ${downloadInfo.name}`}
                                  aria-label={`Download ${downloadInfo.name}`}
                                >
                                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                                </button>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>

                    <div className="space-y-1">
                      <p className="text-xs font-semibold text-[#0F172A] pb-1">Resolved Import Edges</p>
                      {webBundle.graph.edges.map((edge, idx) => (
                        <div
                          key={idx}
                          className="flex items-center justify-between gap-3 py-2 border-b border-[#F1F5F9] text-xs font-mono"
                        >
                          <span className="text-[#0F172A] truncate">
                            {edge.from} <span className="text-[#94A3B8]">→</span> {edge.to}
                          </span>
                          <span
                            className={
                              edge.resolved
                                ? edge.isDynamic
                                  ? 'text-[#1D4ED8] shrink-0'
                                  : 'text-[#15803D] shrink-0'
                                : edge.specifier.startsWith('.')
                                ? 'text-[#B91C1C] shrink-0'
                                : 'text-[#B45309] shrink-0'
                            }
                          >
                            {edge.resolved
                              ? edge.isDynamic
                                ? 'dynamic · resolved'
                                : 'resolved'
                              : edge.specifier.startsWith('.')
                              ? edge.isDynamic
                                ? 'dynamic · unresolved'
                                : 'unresolved'
                              : edge.isDynamic
                              ? 'dynamic · external'
                              : 'external'}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {activeTab === 'manifest' && (
                  <pre className="p-5 text-xs leading-6 font-mono text-[#0F172A] overflow-x-auto whitespace-pre">
                    {JSON.stringify(result.manifest, null, 2)}
                  </pre>
                )}
              </div>
            </section>
          </div>
        </div>
      </div>
    </div>
  );
}
