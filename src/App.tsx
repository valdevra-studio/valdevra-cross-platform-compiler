/**
 * Valdevra Cross-Platform Compiler Studio
 * One compiler. Twenty languages. Native compilation. Five major operating systems.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Menu, X } from 'lucide-react';
import { bundleWebProject } from './core/bundler';
import { isEcosystemManifestFile } from './core/packages';
import { compileSource, createCompilationCache } from './core/pipeline';
import { SAMPLE_FILES, type SampleFile } from './core/samples';
import type { CompilationResult, ToolchainStatus } from './core/types';
import { WorkbenchView } from './components/WorkbenchView';
import { LanguagesView } from './components/LanguagesView';
import { ExportView } from './components/ExportView';
import { ToolchainsView } from './components/ToolchainsView';
import { CliView } from './components/CliView';
import { OverviewPage } from './components/OverviewPage';
import type { BuildHistoryEntry } from './core/sbom';
import {
  createStarterContent,
  defaultTargetForLanguage,
  groupForLanguage,
  type ParsedSnapshotResult,
  type WorkspaceFile,
} from './core/workspace';
import { getLanguageById } from './core/registry';

const STORAGE_BUFFERS_KEY = 'valdevra-cpc-buffers-v1';
const STORAGE_HISTORY_KEY = 'valdevra-cpc-history-v1';
const STORAGE_CUSTOM_FILES_KEY = 'valdevra-cpc-custom-files-v1';

type AppRoute = 'overview' | 'workbench' | 'languages' | 'export' | 'toolchains' | 'cli';

const NAV_ITEMS: Array<{ id: AppRoute; label: string }> = [
  { id: 'workbench', label: 'Workbench' },
  { id: 'languages', label: 'Languages' },
  { id: 'export', label: 'Export' },
  { id: 'toolchains', label: 'Toolchains' },
  { id: 'cli', label: 'CLI' },
];

function loadInitialBuffers(): Record<string, string> {
  const defaults = Object.fromEntries(SAMPLE_FILES.map((s) => [s.id, s.content]));
  if (typeof window === 'undefined') return defaults;
  try {
    const raw = window.localStorage.getItem(STORAGE_BUFFERS_KEY);
    if (!raw) return defaults;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return defaults;
    const sanitized: Record<string, string> = { ...defaults };
    for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof value === 'string') sanitized[key] = value;
    }
    return sanitized;
  } catch {
    return defaults;
  }
}

function loadInitialHistory(): BuildHistoryEntry[] {
  if (typeof window === 'undefined') return [];
  try {
    const raw = window.localStorage.getItem(STORAGE_HISTORY_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed)
      ? (parsed as BuildHistoryEntry[]).filter(
          (entry) => entry && typeof entry === 'object' && typeof entry.id === 'string' && typeof entry.fileName === 'string'
        )
      : [];
  } catch {
    return [];
  }
}

function loadInitialCustomFiles(): WorkspaceFile[] {
  if (typeof window === 'undefined') return [];
  try {
    const raw = window.localStorage.getItem(STORAGE_CUSTOM_FILES_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed)
      ? (parsed as WorkspaceFile[])
          .filter(
            (f) => f && typeof f === 'object' && typeof f.id === 'string' && typeof f.fileName === 'string' && typeof f.content === 'string'
          )
          .map((f) => ({ ...f, isCustom: true }))
      : [];
  } catch {
    return [];
  }
}

export default function App() {
  const initialSample = SAMPLE_FILES[0];
  const [route, setRoute] = useState<AppRoute>(() => {
    if (typeof window !== 'undefined' && new URLSearchParams(window.location.search).get('autostart') === '1') {
      return 'workbench';
    }
    return 'overview';
  });
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // Editable multi-file workspace buffer map & custom files persisted in localStorage
  const [fileBuffers, setFileBuffers] = useState<Record<string, string>>(loadInitialBuffers);
  const [customFiles, setCustomFiles] = useState<WorkspaceFile[]>(loadInitialCustomFiles);
  const [buildHistory, setBuildHistory] = useState<BuildHistoryEntry[]>(loadInitialHistory);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_BUFFERS_KEY, JSON.stringify(fileBuffers));
    } catch {
      // Ignore storage quota errors
    }
  }, [fileBuffers]);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_CUSTOM_FILES_KEY, JSON.stringify(customFiles));
    } catch {
      // Ignore storage quota errors
    }
  }, [customFiles]);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_HISTORY_KEY, JSON.stringify(buildHistory));
    } catch {
      // Ignore storage quota errors
    }
  }, [buildHistory]);

  const workspaceFiles = useMemo<WorkspaceFile[]>(
    () => [...SAMPLE_FILES, ...customFiles],
    [customFiles]
  );

  const modifiedFileIds = useMemo(() => {
    const ids = new Set<string>();
    for (const sample of SAMPLE_FILES) {
      if (fileBuffers[sample.id] !== undefined && fileBuffers[sample.id] !== sample.content) {
        ids.add(sample.id);
      }
    }
    return ids;
  }, [fileBuffers]);

  const [activeSampleId, setActiveSampleId] = useState(initialSample.id);
  const [fileName, setFileName] = useState(initialSample.fileName);
  const [languageId, setLanguageId] = useState(initialSample.languageId);
  const [targetId, setTargetId] = useState(initialSample.defaultTarget);
  const [optimize, setOptimize] = useState(true);
  const [exportPreset, setExportPreset] = useState<{ languageId: string; targetId: string; key: number } | null>(null);

  const source = fileBuffers[activeSampleId] ?? initialSample.content;

  const [result, setResult] = useState<CompilationResult>(() =>
    compileSource({
      source: fileBuffers[initialSample.id] ?? initialSample.content,
      fileName: initialSample.fileName,
      languageId: initialSample.languageId,
      targetId: initialSample.defaultTarget,
      optimize: true,
    })
  );

  const [toolchains, setToolchains] = useState<ToolchainStatus[]>([]);
  const [hostInfo, setHostInfo] = useState<{ platform: string; arch: string; nodeVersion: string } | null>(null);
  const [toolchainsLoading, setToolchainsLoading] = useState(false);

  const fetchToolchains = useCallback(async (forceRefresh = false) => {
    setToolchainsLoading(true);
    try {
      const res = await fetch(forceRefresh ? '/api/toolchains?refresh=1' : '/api/toolchains');
      if (res.ok) {
        const data = await res.json();
        setToolchains(data.toolchains ?? []);
        setHostInfo(data.host ?? null);
      }
    } catch {
      // Offline core stays fully operational without host probe API
    } finally {
      setToolchainsLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchToolchains();
  }, [fetchToolchains]);

  useEffect(() => {
    if (!mobileMenuOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMobileMenuOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileMenuOpen]);

  const webProjectFiles = useMemo(
    () =>
      workspaceFiles
        .filter((s) => s.group === 'web-project')
        .map((s) => ({
          id: s.id,
          fileName: s.fileName,
          languageId: s.languageId,
          content: fileBuffers[s.id] ?? s.content,
        })),
    [workspaceFiles, fileBuffers]
  );

  const ecosystemFiles = useMemo(
    () =>
      workspaceFiles
        .filter((f) => isEcosystemManifestFile(f.fileName))
        .map((f) => ({ fileName: f.fileName, content: fileBuffers[f.id] ?? f.content })),
    [workspaceFiles, fileBuffers]
  );

  const bundleCacheRef = useRef<ReturnType<typeof createCompilationCache> | null>(null);
  if (!bundleCacheRef.current) {
    bundleCacheRef.current = createCompilationCache(128);
  }

  const webBundle = useMemo(
    () => bundleWebProject(webProjectFiles, { entryFile: 'src/app.ts', optimize, cache: bundleCacheRef.current ?? undefined }),
    [webProjectFiles, optimize]
  );

  const recordBuild = useCallback((compiled: CompilationResult, toolLabel?: string) => {
    const entry: BuildHistoryEntry = {
      id: `${Date.now()}-${compiled.manifest.buildId}`,
      timestamp: new Date().toISOString(),
      fileName: compiled.vuir.sourceFile,
      languageId: compiled.language.id,
      targetId: compiled.target.id,
      ok: compiled.ok,
      durationMs: compiled.durationMs,
      inputBytes: compiled.optimizationReport.inputBytes,
      outputBytes: compiled.optimizationReport.outputBytes,
      digest: compiled.manifest.sha256.slice(0, 12),
      digestAlgorithm: compiled.manifest.digestAlgorithm ?? 'fnv1a-256',
      tool: toolLabel ?? compiled.language.backend,
    };
    setBuildHistory((prev) => [entry, ...prev].slice(0, 25));
  }, []);

  const handleHostVerified = useCallback(
    (payload: {
      verified: boolean;
      tool?: string | null;
      outputBytes?: number;
      sha256?: string;
      durationMs?: number;
    }) => {
      if (!payload.tool) return;
      const inputBytes = new TextEncoder().encode(source).byteLength;
      const entry: BuildHistoryEntry = {
        id: `${Date.now()}-host-${payload.tool.replace(/\W+/g, '-')}`,
        timestamp: new Date().toISOString(),
        fileName,
        languageId,
        targetId,
        ok: payload.verified,
        durationMs: payload.durationMs ?? 0,
        inputBytes,
        outputBytes: payload.outputBytes ?? inputBytes,
        digest: (payload.sha256 ?? result.manifest.sha256).slice(0, 12),
        digestAlgorithm: payload.sha256 ? 'sha256' : (result.manifest.digestAlgorithm ?? 'fnv1a-256'),
        tool: payload.tool,
      };
      setBuildHistory((prev) => [entry, ...prev].slice(0, 25));
    },
    [source, fileName, languageId, targetId, result.manifest.sha256, result.manifest.digestAlgorithm]
  );

  const runCompile = useCallback(
    (
      overrides?: { source?: string; fileName?: string; languageId?: string; targetId?: string; optimize?: boolean },
      shouldRecord = false
    ) => {
      const next = compileSource({
        source: overrides?.source ?? source,
        fileName: overrides?.fileName ?? fileName,
        languageId: overrides?.languageId ?? languageId,
        targetId: overrides?.targetId ?? targetId,
        optimize: overrides?.optimize ?? optimize,
      });
      setResult(next);
      if (shouldRecord) recordBuild(next);
    },
    [source, fileName, languageId, targetId, optimize, recordBuild]
  );

  const handleSourceChange = (nextContent: string) => {
    setFileBuffers((prev) => ({ ...prev, [activeSampleId]: nextContent }));
  };

  const handleResetActiveFile = () => {
    const starter = workspaceFiles.find((s) => s.id === activeSampleId);
    if (!starter) return;
    setFileBuffers((prev) => ({ ...prev, [activeSampleId]: starter.content }));
    runCompile({ source: starter.content, fileName: starter.fileName, languageId: starter.languageId });
  };

  const handleCreateFile = (newFileName: string, newLanguageId: string) => {
    const langMeta = getLanguageById(newLanguageId);
    const id = `custom-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const content = createStarterContent(newLanguageId, newFileName);
    const created: WorkspaceFile = {
      id,
      fileName: newFileName,
      languageId: newLanguageId,
      defaultTarget: defaultTargetForLanguage(newLanguageId),
      label: langMeta?.name ?? newLanguageId,
      group: groupForLanguage(newLanguageId),
      content,
      isCustom: true,
    };
    setCustomFiles((prev) => [...prev, created]);
    setFileBuffers((prev) => ({ ...prev, [id]: content }));
    setActiveSampleId(id);
    setFileName(created.fileName);
    setLanguageId(created.languageId);
    setTargetId(created.defaultTarget);
    runCompile({
      source: content,
      fileName: created.fileName,
      languageId: created.languageId,
      targetId: created.defaultTarget,
    });
  };

  const handleDeleteFile = (idToDelete: string) => {
    const target = customFiles.find((f) => f.id === idToDelete);
    if (!target) return;
    setCustomFiles((prev) => prev.filter((f) => f.id !== idToDelete));
    setFileBuffers((prev) => {
      const next = { ...prev };
      delete next[idToDelete];
      return next;
    });
    if (activeSampleId === idToDelete) {
      const fallback = SAMPLE_FILES[0];
      const fallbackContent = fileBuffers[fallback.id] ?? fallback.content;
      setActiveSampleId(fallback.id);
      setFileName(fallback.fileName);
      setLanguageId(fallback.languageId);
      setTargetId(fallback.defaultTarget);
      runCompile({
        source: fallbackContent,
        fileName: fallback.fileName,
        languageId: fallback.languageId,
        targetId: fallback.defaultTarget,
      });
    }
  };

  const handleImportSnapshot = (filesToImport: NonNullable<ParsedSnapshotResult['files']>) => {
    const nextBuffers: Record<string, string> = { ...fileBuffers };
    const nextCustom: WorkspaceFile[] = [...customFiles];
    const builtinByName = new Map(SAMPLE_FILES.map((s) => [s.fileName.toLowerCase(), s]));
    const customByName = new Map(nextCustom.map((c) => [c.fileName.toLowerCase(), c]));

    for (const entry of filesToImport) {
      const key = entry.fileName.toLowerCase();
      const builtin = builtinByName.get(key);
      if (builtin) {
        nextBuffers[builtin.id] = entry.content;
        continue;
      }
      const existingCustom = customByName.get(key);
      if (existingCustom) {
        nextBuffers[existingCustom.id] = entry.content;
        continue;
      }
      const id = `custom-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      const langMeta = getLanguageById(entry.languageId);
      const created: WorkspaceFile = {
        id,
        fileName: entry.fileName,
        languageId: entry.languageId,
        defaultTarget: entry.defaultTarget,
        label: langMeta?.name ?? entry.languageId,
        group: entry.group,
        content: entry.content,
        isCustom: true,
      };
      nextCustom.push(created);
      nextBuffers[id] = entry.content;
      customByName.set(key, created);
    }

    setCustomFiles(nextCustom);
    setFileBuffers(nextBuffers);
    if (nextBuffers[activeSampleId] !== undefined) {
      runCompile({ source: nextBuffers[activeSampleId] });
    }
  };

  const handleSelectSample = (sample: SampleFile) => {
    const content = fileBuffers[sample.id] ?? sample.content;
    setActiveSampleId(sample.id);
    setFileName(sample.fileName);
    setLanguageId(sample.languageId);
    setTargetId(sample.defaultTarget);
    runCompile({
      source: content,
      fileName: sample.fileName,
      languageId: sample.languageId,
      targetId: sample.defaultTarget,
    });
  };

  const handleLanguageChange = (nextLangId: string) => {
    setLanguageId(nextLangId);
    const matchingSample = workspaceFiles.find((s) => s.languageId === nextLangId);
    if (matchingSample) {
      const content = fileBuffers[matchingSample.id] ?? matchingSample.content;
      setActiveSampleId(matchingSample.id);
      setFileName(matchingSample.fileName);
      setTargetId(matchingSample.defaultTarget);
      runCompile({
        source: content,
        fileName: matchingSample.fileName,
        languageId: nextLangId,
        targetId: matchingSample.defaultTarget,
      });
    } else {
      runCompile({ languageId: nextLangId });
    }
  };

  const handleTargetChange = (nextTargetId: string) => {
    setTargetId(nextTargetId);
    runCompile({ targetId: nextTargetId });
  };

  const handleOptimizeChange = (nextOpt: boolean) => {
    setOptimize(nextOpt);
    runCompile({ optimize: nextOpt });
  };

  const handleOpenInWorkbench = (langId: string) => {
    handleLanguageChange(langId);
    setRoute('workbench');
  };

  const handleOpenExportPlan = (langId: string, nextTargetId: string) => {
    setExportPreset({ languageId: langId, targetId: nextTargetId, key: Date.now() });
    setRoute('export');
  };

  return (
    <div className="min-h-screen flex flex-col bg-[#F8FAFC] text-[#0F172A]">
      {/* Strict 3-Zone Top Bar Contract */}
      <header className="sticky top-0 z-30 h-14 px-5 lg:px-6 bg-white/95 backdrop-blur-sm border-b border-[#E2E8F0] flex items-center justify-between gap-8">
        <button
          type="button"
          onClick={() => setRoute('overview')}
          className="font-display text-base font-bold tracking-tight text-[#0F172A] whitespace-nowrap shrink-0"
        >
          Valdevra Compiler
        </button>

        <nav className="hidden md:flex items-center gap-6" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setRoute(item.id)}
              aria-current={route === item.id ? 'page' : undefined}
              className={`text-sm font-medium transition-colors whitespace-nowrap shrink-0 py-1 border-b-2 ${
                route === item.id
                  ? 'border-[#1D4ED8] text-[#0F172A]'
                  : 'border-transparent text-[#475569] hover:text-[#0F172A]'
              }`}
            >
              {item.label}
            </button>
          ))}
        </nav>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => {
              if (route === 'workbench') {
                setRoute('export');
              } else {
                runCompile();
                setRoute('workbench');
              }
            }}
            className="hidden sm:inline-flex items-center justify-center h-8 px-4 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            {route === 'workbench' ? 'Export Plan' : 'Open Workbench'}
          </button>
          <button
            type="button"
            aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={mobileMenuOpen}
            onClick={() => setMobileMenuOpen((v) => !v)}
            className="md:hidden h-9 w-9 inline-flex items-center justify-center rounded-md border border-[#E2E8F0] text-[#0F172A]"
          >
            {mobileMenuOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
          </button>
        </div>
      </header>

      {mobileMenuOpen && (
        <nav
          aria-label="Mobile navigation"
          className="md:hidden bg-white border-b border-[#E2E8F0] px-4 py-3 flex flex-col gap-1"
        >
          <button
            type="button"
            aria-current={route === 'overview' ? 'page' : undefined}
            onClick={() => {
              setRoute('overview');
              setMobileMenuOpen(false);
            }}
            className={`px-3 py-2 text-left text-sm font-medium rounded-md ${
              route === 'overview' ? 'bg-[#EFF6FF] text-[#1D4ED8]' : 'text-[#334155]'
            }`}
          >
            Overview
          </button>
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              aria-current={route === item.id ? 'page' : undefined}
              onClick={() => {
                setRoute(item.id);
                setMobileMenuOpen(false);
              }}
              className={`px-3 py-2 text-left text-sm font-medium rounded-md ${
                route === item.id ? 'bg-[#EFF6FF] text-[#1D4ED8]' : 'text-[#334155]'
              }`}
            >
              {item.label}
            </button>
          ))}
        </nav>
      )}

      <main className="flex-1 flex flex-col min-h-0">
        {route === 'overview' && (
          <OverviewPage
            toolchains={toolchains}
            webBundle={webBundle}
            onOpenWorkbench={(langId) => {
              if (langId) {
                handleOpenInWorkbench(langId);
              } else {
                setRoute('workbench');
              }
            }}
            onOpenExport={handleOpenExportPlan}
            onNavigate={(nextRoute) => setRoute(nextRoute)}
          />
        )}

        {route === 'workbench' && (
          <WorkbenchView
            files={workspaceFiles}
            modifiedFileIds={modifiedFileIds}
            activeSampleId={activeSampleId}
            source={source}
            fileName={fileName}
            languageId={languageId}
            targetId={targetId}
            optimize={optimize}
            result={result}
            webBundle={webBundle}
            toolchains={toolchains}
            onSelectSample={handleSelectSample}
            onCreateFile={handleCreateFile}
            onDeleteFile={handleDeleteFile}
            onSourceChange={handleSourceChange}
            onLanguageChange={handleLanguageChange}
            onTargetChange={handleTargetChange}
            onOptimizeChange={handleOptimizeChange}
            onResetFile={handleResetActiveFile}
            onHostVerified={handleHostVerified}
            onCompile={() => runCompile(undefined, true)}
          />
        )}

        {route === 'languages' && (
          <LanguagesView
            toolchains={toolchains}
            onOpenInWorkbench={handleOpenInWorkbench}
            onOpenExportPlan={handleOpenExportPlan}
          />
        )}

        {route === 'export' && (
          <ExportView
            toolchains={toolchains}
            buildHistory={buildHistory}
            workspaceFiles={workspaceFiles}
            fileBuffers={fileBuffers}
            optimize={optimize}
            webBundle={webBundle}
            preset={exportPreset}
            onImportSnapshot={handleImportSnapshot}
            onClearHistory={() => setBuildHistory([])}
          />
        )}

        {route === 'toolchains' && (
          <ToolchainsView
            toolchains={toolchains}
            hostInfo={hostInfo}
            loading={toolchainsLoading}
            onRefresh={() => fetchToolchains(true)}
          />
        )}

        {route === 'cli' && (
          <CliView
            toolchains={toolchains}
            activeFileName={fileName}
            activeSource={source}
            webBundle={webBundle}
            ecosystemFiles={ecosystemFiles}
          />
        )}
      </main>
    </div>
  );
}
