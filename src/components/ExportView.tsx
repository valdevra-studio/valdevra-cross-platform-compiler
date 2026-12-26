import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Download,
  ShieldCheck,
  Trash2,
  Upload,
  XCircle,
} from 'lucide-react';
import { LANGUAGES, TARGETS, getCompatibility, getLanguageById } from '../core/registry';
import { createExportPlan } from '../core/pipeline';
import {
  evaluateReleaseGates,
  generateSbom,
  type BuildHistoryEntry,
} from '../core/sbom';
import type { WebBundleResult } from '../core/bundler';
import {
  buildProjectConfigJson,
  exportWorkspaceSnapshot,
  parseWorkspaceSnapshot,
  type ParsedSnapshotResult,
  type WorkspaceFile,
} from '../core/workspace';
import type { AppProfile, ToolchainStatus } from '../core/types';
import { StatusText } from './StatusText';

interface ExportViewProps {
  toolchains: ToolchainStatus[];
  buildHistory?: BuildHistoryEntry[];
  workspaceFiles?: WorkspaceFile[];
  fileBuffers?: Record<string, string>;
  optimize?: boolean;
  webBundle?: WebBundleResult;
  preset?: { languageId: string; targetId: string; key: number } | null;
  onImportSnapshot?: (files: NonNullable<ParsedSnapshotResult['files']>) => void;
  onClearHistory?: () => void;
}

const PROFILES: Array<{ id: AppProfile; label: string }> = [
  { id: 'web-app', label: 'Web Application' },
  { id: 'backend-service', label: 'Backend Service' },
  { id: 'desktop-app', label: 'Desktop Application' },
  { id: 'mobile-app', label: 'Mobile Application' },
  { id: 'native-cli', label: 'Native CLI Tool' },
  { id: 'shared-library', label: 'Shared Library' },
  { id: 'wasm-module', label: 'WebAssembly Module' },
  { id: 'container-app', label: 'Container Application' },
];

function downloadJson(fileName: string, data: unknown) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function ExportView({
  toolchains,
  buildHistory = [],
  workspaceFiles = [],
  fileBuffers = {},
  optimize = true,
  webBundle,
  preset = null,
  onImportSnapshot,
  onClearHistory,
}: ExportViewProps) {
  const [projectName, setProjectName] = useState('valdevra-app');
  const [languageId, setLanguageId] = useState(preset?.languageId ?? 'c');
  const [targetId, setTargetId] = useState(preset?.targetId ?? 'linux-x64');
  const [profile, setProfile] = useState<AppProfile>('native-cli');
  const [importNotice, setImportNotice] = useState<{ ok: boolean; message: string } | null>(null);
  const [commandsCopied, setCommandsCopied] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const handleCopyCommands = async () => {
    const script = plan.steps
      .filter((s) => s.status !== 'blocked')
      .map((s) => s.command)
      .join('\n');
    if (!script) return;
    try {
      await navigator.clipboard.writeText(script);
      setCommandsCopied(true);
      window.setTimeout(() => setCommandsCopied(false), 1800);
    } catch {
      // Clipboard API may be unavailable in restricted contexts
    }
  };

  const handleFileImport = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = parseWorkspaceSnapshot(text);
      if (!parsed.ok || !parsed.files) {
        setImportNotice({ ok: false, message: parsed.error ?? 'Failed to import snapshot.' });
        return;
      }
      if (parsed.projectName) setProjectName(parsed.projectName);
      onImportSnapshot?.(parsed.files);
      setImportNotice({
        ok: true,
        message: `Imported ${parsed.files.length} files from ${file.name}.`,
      });
    } catch {
      setImportNotice({ ok: false, message: 'Could not read the selected file.' });
    }
  };

  useEffect(() => {
    if (!preset) return;
    setLanguageId(preset.languageId);
    setTargetId(preset.targetId);
    setProfile(
      preset.targetId === 'web'
        ? 'web-app'
        : preset.targetId === 'wasm32-wasi'
        ? 'wasm-module'
        : preset.targetId.startsWith('android') || preset.targetId.startsWith('ios')
        ? 'mobile-app'
        : 'native-cli'
    );
  }, [preset]);

  const plan = useMemo(
    () =>
      createExportPlan({
        projectName: projectName.trim() || 'valdevra-app',
        languageId,
        targetId,
        profile,
        availableToolchains: toolchains,
      }),
    [projectName, languageId, targetId, profile, toolchains]
  );

  const releaseGates = useMemo(
    () => evaluateReleaseGates(plan, toolchains),
    [plan, toolchains]
  );

  const sbomDependencies = useMemo(() => {
    if (plan.manifest.dependencies.length > 0) return plan.manifest.dependencies;
    if (plan.valid && targetId === 'web' && (languageId === 'typescript' || languageId === 'javascript') && webBundle) {
      return Array.from(new Set(webBundle.graph.edges.map((e) => e.specifier))).sort();
    }
    return [];
  }, [plan.manifest.dependencies, plan.valid, targetId, languageId, webBundle]);

  const sbom = useMemo(
    () =>
      generateSbom({
        projectName: plan.projectName,
        languageId,
        targetId,
        dependencies: sbomDependencies,
        toolchains,
      }),
    [plan.projectName, languageId, targetId, sbomDependencies, toolchains]
  );

  const safeFileSlug =
    plan.projectName.replace(/[^a-zA-Z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || 'valdevra-app';

  return (
    <div className="max-w-[1320px] w-full mx-auto px-4 sm:px-6 py-8 space-y-8">
      <div className="pb-6 border-b border-[#E2E8F0]">
        <h1 className="text-2xl font-display font-semibold tracking-tight text-[#0F172A]">
          Unified Native Export Planner
        </h1>
        <p className="text-sm text-[#475569] mt-1.5 max-w-2xl leading-relaxed">
          Generates a deterministic build plan, CycloneDX 1.5 SBOM, release gate audit, and artifact manifest before export. Incompatible targets are explicitly rejected rather than silently substituted.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        {/* Configuration Panel */}
        <section aria-label="Export configuration" className="lg:col-span-4 bg-white border border-[#E2E8F0] rounded-lg p-6 space-y-5">
          <div>
            <label htmlFor="export-project" className="block text-xs font-medium text-[#334155] mb-1.5">
              Project Name
            </label>
            <input
              id="export-project"
              type="text"
              value={projectName}
              onChange={(e) => setProjectName(e.target.value)}
              className="w-full h-9 px-3 text-sm bg-[#F8FAFC] border border-[#CBD5E1] rounded-md text-[#0F172A]"
            />
          </div>

          <div>
            <label htmlFor="export-lang" className="block text-xs font-medium text-[#334155] mb-1.5">
              Source Language
            </label>
            <select
              id="export-lang"
              value={languageId}
              onChange={(e) => setLanguageId(e.target.value)}
              className="w-full h-9 px-3 text-sm bg-[#F8FAFC] border border-[#CBD5E1] rounded-md text-[#0F172A]"
            >
              {LANGUAGES.filter((l) => !l.isWebFrontendOnly).map((l) => (
                <option key={l.id} value={l.id}>
                  {String(l.index).padStart(2, '0')}. {l.name} ({l.executionModel})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="export-target" className="block text-xs font-medium text-[#334155] mb-1.5">
              Target OS & Architecture
            </label>
            <select
              id="export-target"
              value={targetId}
              onChange={(e) => setTargetId(e.target.value)}
              className="w-full h-9 px-3 text-sm bg-[#F8FAFC] border border-[#CBD5E1] rounded-md text-[#0F172A]"
            >
              {TARGETS.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="export-profile" className="block text-xs font-medium text-[#334155] mb-1.5">
              Application Profile
            </label>
            <select
              id="export-profile"
              value={profile}
              onChange={(e) => setProfile(e.target.value as AppProfile)}
              className="w-full h-9 px-3 text-sm bg-[#F8FAFC] border border-[#CBD5E1] rounded-md text-[#0F172A]"
            >
              {PROFILES.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label}
                </option>
              ))}
            </select>
          </div>

          <div className="space-y-2 pt-1">
            <button
              type="button"
              onClick={() =>
                downloadJson(`${safeFileSlug}-${plan.target.id}.manifest.json`, plan.manifest)
              }
              disabled={!plan.valid}
              className="w-full h-9 px-4 inline-flex items-center justify-center gap-2 text-xs font-medium rounded-md bg-[#1D4ED8] text-white hover:bg-[#1E40AF] disabled:bg-[#CBD5E1] disabled:cursor-not-allowed transition-colors"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              Download Artifact Manifest
            </button>

            <button
              type="button"
              onClick={() =>
                downloadJson(`${safeFileSlug}-${plan.target.id}.sbom.json`, sbom)
              }
              className="w-full h-9 px-4 inline-flex items-center justify-center gap-2 text-xs font-medium rounded-md border border-[#CBD5E1] bg-white text-[#0F172A] hover:bg-[#F8FAFC] transition-colors"
            >
              <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
              Download CycloneDX SBOM
            </button>

            {targetId === 'web' && plan.valid && webBundle && (
              <button
                type="button"
                onClick={() => {
                  const blob = new Blob([webBundle.bundleHtml], { type: 'text/html' });
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement('a');
                  a.href = url;
                  a.download = `${safeFileSlug}.bundle.html`;
                  a.click();
                  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
                }}
                className="w-full h-9 px-4 inline-flex items-center justify-center gap-2 text-xs font-medium rounded-md border border-[#BFDBFE] bg-[#EFF6FF] text-[#1D4ED8] hover:bg-[#DBEAFE] transition-colors"
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                Download Web Bundle ({webBundle.stats.bundleBytes} B)
              </button>
            )}

            {workspaceFiles.length > 0 && (
              <>
                <button
                  type="button"
                  onClick={() =>
                    downloadJson(
                      'cpc.config.json',
                      buildProjectConfigJson(plan.projectName, workspaceFiles, optimize)
                    )
                  }
                  className="w-full h-9 px-4 inline-flex items-center justify-center gap-2 text-xs font-medium rounded-md border border-[#CBD5E1] bg-white text-[#0F172A] hover:bg-[#F8FAFC] transition-colors"
                >
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                  Download cpc.config.json
                </button>
                <button
                  type="button"
                  onClick={() => {
                    const snapshot = exportWorkspaceSnapshot(
                      plan.projectName,
                      workspaceFiles,
                      fileBuffers,
                      optimize
                    );
                    downloadJson(`${safeFileSlug}.workspace.json`, snapshot);
                  }}
                  className="w-full h-9 px-4 inline-flex items-center justify-center gap-2 text-xs font-medium rounded-md border border-[#CBD5E1] bg-white text-[#0F172A] hover:bg-[#F8FAFC] transition-colors"
                >
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                  Download Workspace ({workspaceFiles.length} files)
                </button>
              </>
            )}

            {onImportSnapshot && (
              <>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".json,application/json"
                  aria-label="Import workspace snapshot file"
                  onChange={handleFileImport}
                  className="hidden"
                />
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="w-full h-9 px-4 inline-flex items-center justify-center gap-2 text-xs font-medium rounded-md border border-[#CBD5E1] bg-white text-[#0F172A] hover:bg-[#F8FAFC] transition-colors"
                >
                  <Upload className="w-3.5 h-3.5" aria-hidden="true" />
                  Import Workspace
                </button>
                {importNotice && (
                  <p
                    role={importNotice.ok ? 'status' : 'alert'}
                    className={`text-xs leading-snug pt-1 ${
                      importNotice.ok ? 'text-[#15803D]' : 'text-[#B91C1C]'
                    }`}
                  >
                    {importNotice.message}
                  </p>
                )}
              </>
            )}
          </div>
        </section>

        {/* Build Plan Output */}
        <section aria-label="Generated build plan" className="lg:col-span-8 space-y-6">
          <div className="bg-white border border-[#E2E8F0] rounded-lg p-6">
            <div className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-[#E2E8F0]">
              <div className="min-w-0">
                <p className="text-xs text-[#64748B]">Build Plan Verdict</p>
                <h2 className="text-lg font-display font-semibold text-[#0F172A] mt-0.5 break-words">
                  {plan.projectName} → {plan.target.label}
                </h2>
                <p className="text-sm text-[#475569] mt-1">{plan.summary}</p>
              </div>
              <div className="flex items-center gap-3 shrink-0">
                {plan.valid && plan.steps.some((s) => s.status !== 'blocked') && (
                  <button
                    type="button"
                    onClick={handleCopyCommands}
                    className="h-8 px-2.5 inline-flex items-center gap-1.5 text-xs font-medium rounded-md border border-[#CBD5E1] bg-white text-[#334155] hover:bg-[#F8FAFC] transition-colors whitespace-nowrap"
                  >
                    {commandsCopied ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-[#15803D]" aria-hidden="true" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                        Copy Commands
                      </>
                    )}
                  </button>
                )}
                <StatusText status={plan.compatibility.status} />
              </div>
            </div>

            {plan.warnings.length > 0 && (
              <div className="py-4 border-b border-[#E2E8F0] space-y-2.5">
                {plan.warnings.map((w, idx) => (
                  <div key={idx} className="flex items-start gap-2.5 text-xs">
                    {w.severity === 'error' ? (
                      <XCircle className="w-4 h-4 text-[#B91C1C] shrink-0 mt-0.5" aria-hidden="true" />
                    ) : (
                      <AlertTriangle className="w-4 h-4 text-[#B45309] shrink-0 mt-0.5" aria-hidden="true" />
                    )}
                    <div>
                      <p className="font-medium text-[#0F172A]">
                        <span className="font-mono">{w.code}</span> · {w.message}
                      </p>
                      {w.explanation && <p className="text-[#475569] mt-0.5">{w.explanation}</p>}
                      {w.suggestion && <p className="text-[#1D4ED8] mt-0.5">Alternative: {w.suggestion}</p>}
                    </div>
                  </div>
                ))}
              </div>
            )}

            <ol className="divide-y divide-[#F1F5F9] mt-2">
              {plan.steps.map((step) => (
                <li key={step.order} className="py-4 flex items-start justify-between gap-4">
                  <div className="flex items-start gap-3 min-w-0">
                    <span className="font-mono text-xs text-[#64748B] mt-0.5 tabular-nums">
                      {String(step.order).padStart(2, '0')}
                    </span>
                    <div className="min-w-0">
                      <p className="text-sm font-medium text-[#0F172A]">{step.phase}</p>
                      <p className="text-xs text-[#475569] mt-0.5">{step.description}</p>
                      <code className="block text-[11px] font-mono text-[#334155] bg-[#F8FAFC] border border-[#E2E8F0] rounded px-2 py-1 mt-2 overflow-x-auto">
                        {step.command}
                      </code>
                    </div>
                  </div>
                  <div className="shrink-0 mt-0.5">
                    {step.status === 'ready' ? (
                      <span className="inline-flex items-center gap-1 text-xs font-medium text-[#15803D] whitespace-nowrap">
                        <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                        Ready
                      </span>
                    ) : step.status === 'blocked' ? (
                      <span className="inline-flex items-center gap-1 text-xs font-medium text-[#B91C1C] whitespace-nowrap">
                        <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
                        Blocked
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-xs font-medium text-[#B45309] whitespace-nowrap">
                        <Clock className="w-3.5 h-3.5" aria-hidden="true" />
                        SDK Required
                      </span>
                    )}
                  </div>
                </li>
              ))}
            </ol>
          </div>

          {/* Release Gate Audit */}
          <div className="bg-white border border-[#E2E8F0] rounded-lg p-6 space-y-3">
            <div className="flex items-center justify-between gap-2 pb-3 border-b border-[#E2E8F0]">
              <h3 className="text-sm font-semibold text-[#0F172A]">Release Gate Audit</h3>
              <span className="text-xs font-mono text-[#64748B] tabular-nums">
                {releaseGates.filter((g) => g.status === 'pass').length}/{releaseGates.length} passed
              </span>
            </div>
            <ul className="divide-y divide-[#F1F5F9]">
              {releaseGates.map((gate) => (
                <li key={gate.id} className="py-2.5 flex items-start justify-between gap-4 text-xs">
                  <div>
                    <p className="font-medium text-[#0F172A]">{gate.name}</p>
                    <p className="text-[#475569] mt-0.5">{gate.detail}</p>
                  </div>
                  <span
                    className={`font-medium whitespace-nowrap shrink-0 ${
                      gate.status === 'pass'
                        ? 'text-[#15803D]'
                        : gate.status === 'warn'
                        ? 'text-[#B45309]'
                        : 'text-[#B91C1C]'
                    }`}
                  >
                    {gate.status === 'pass' ? 'Pass' : gate.status === 'warn' ? 'Warning' : 'Fail'}
                  </span>
                </li>
              ))}
            </ul>
          </div>

          {/* Artifact Manifest Preview */}
          <div className="bg-white border border-[#E2E8F0] rounded-lg p-5">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[#E2E8F0]">
              <h3 className="text-sm font-semibold text-[#0F172A]">Artifact Manifest & SBOM Preview</h3>
              <span className="text-xs font-mono text-[#64748B] break-all">
                {plan.manifest.buildId} · CycloneDX {sbom.specVersion} ({sbom.components.length} components)
              </span>
            </div>
            <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 pt-4 text-xs">
              <div>
                <dt className="text-[#64748B]">Output Artifact</dt>
                <dd className="font-mono text-[#0F172A] mt-0.5">{plan.manifest.outputFile}</dd>
              </div>
              <div>
                <dt className="text-[#64748B]">ABI</dt>
                <dd className="font-mono text-[#0F172A] mt-0.5">{plan.manifest.abi}</dd>
              </div>
              <div>
                <dt className="text-[#64748B]">Signing</dt>
                <dd className="text-[#0F172A] mt-0.5">{plan.manifest.signingStatus}</dd>
              </div>
              <div>
                <dt className="text-[#64748B]">Runtime Requirement</dt>
                <dd className="text-[#0F172A] mt-0.5">{plan.manifest.runtimeRequirement}</dd>
              </div>
              <div>
                <dt className="text-[#64748B]">Required SDK</dt>
                <dd className="text-[#0F172A] mt-0.5">{plan.manifest.sdkRequirement}</dd>
              </div>
              <div>
                <dt className="text-[#64748B]">
                  Reproducible Digest ({plan.manifest.digestAlgorithm === 'sha256' ? 'SHA-256' : 'FNV-1a-256'})
                </dt>
                <dd className="font-mono text-[#0F172A] mt-0.5 truncate" title={plan.manifest.sha256}>
                  {plan.manifest.sha256.slice(0, 16)}…
                </dd>
              </div>
            </dl>
          </div>

          {/* All Targets Readiness Grid */}
          <div className="bg-white border border-[#E2E8F0] rounded-lg overflow-hidden">
            <div className="px-5 py-3.5 bg-[#F8FAFC] border-b border-[#E2E8F0] flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-[#0F172A]">
                All Targets Readiness · {getLanguageById(languageId)?.name ?? languageId}
              </h3>
              <span className="text-xs font-mono text-[#64748B] tabular-nums whitespace-nowrap">
                {TARGETS.filter((t) => getCompatibility(languageId, t.os).status !== 'Unsupported').length}/{TARGETS.length} compatible
              </span>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2">
              {TARGETS.map((t, idx) => {
                const compat = getCompatibility(languageId, t.os);
                const selected = t.id === targetId;
                const isLastMobile = idx === TARGETS.length - 1;
                const isLastDesktopRow = idx >= TARGETS.length - (TARGETS.length % 2 === 0 ? 2 : 1);
                return (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setTargetId(t.id)}
                    aria-pressed={selected}
                    className={`px-4 py-3 text-left flex items-center justify-between gap-3 sm:odd:border-r border-[#F1F5F9] transition-colors ${
                      isLastMobile ? '' : 'border-b'
                    } ${isLastDesktopRow ? 'sm:border-b-0' : 'sm:border-b'} ${
                      selected ? 'bg-[#EFF6FF]' : 'hover:bg-[#F8FAFC]'
                    }`}
                  >
                    <div className="min-w-0">
                      <p className={`text-xs truncate ${selected ? 'font-semibold text-[#1D4ED8]' : 'font-medium text-[#0F172A]'}`}>
                        {t.label}
                      </p>
                      <p className="text-[11px] font-mono text-[#64748B] truncate mt-0.5">{t.abi}</p>
                    </div>
                    <StatusText status={compat.status} compact />
                  </button>
                );
              })}
            </div>
          </div>
        </section>
      </div>

      {/* Persistent Build History */}
      <section aria-label="Build history" className="bg-white border border-[#E2E8F0] rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 bg-[#F8FAFC] border-b border-[#E2E8F0] flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <h2 className="text-sm font-semibold text-[#0F172A]">Recent Compile History</h2>
            <span className="text-xs font-mono text-[#64748B] tabular-nums">
              {buildHistory.length} recorded
            </span>
          </div>
          {buildHistory.length > 0 && (
            <div className="flex items-center gap-4">
              <button
                type="button"
                onClick={() => downloadJson('valdevra-build-history.json', buildHistory)}
                className="inline-flex items-center gap-1.5 text-xs text-[#475569] hover:text-[#0F172A]"
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                Export JSON
              </button>
              {onClearHistory && (
                <button
                  type="button"
                  onClick={onClearHistory}
                  className="inline-flex items-center gap-1.5 text-xs text-[#475569] hover:text-[#B91C1C]"
                >
                  <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                  Clear
                </button>
              )}
            </div>
          )}
        </div>
        {buildHistory.length === 0 ? (
          <div className="p-8 text-center text-xs text-[#64748B]">
            Run <strong>Compile</strong> in the Workbench to record reproducible build history entries here.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#E2E8F0] text-[#475569]">
                  <th className="py-2.5 pl-5 pr-3 font-medium">File</th>
                  <th className="py-2.5 px-3 font-medium">Language</th>
                  <th className="py-2.5 px-3 font-medium">Target</th>
                  <th className="py-2.5 px-3 font-medium">Tool</th>
                  <th className="py-2.5 px-3 font-medium">Result</th>
                  <th className="py-2.5 px-3 font-medium text-right">Size</th>
                  <th className="py-2.5 px-3 font-medium text-right">Duration</th>
                  <th className="py-2.5 pl-3 pr-5 font-medium">Digest</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F1F5F9] font-mono tabular-nums">
                {buildHistory.map((h) => (
                  <tr key={h.id} className="hover:bg-[#F8FAFC]">
                    <td className="py-2.5 pl-5 pr-3 text-[#0F172A]">{h.fileName}</td>
                    <td className="py-2.5 px-3 font-sans text-[#334155]">
                      {getLanguageById(h.languageId)?.name ?? h.languageId}
                    </td>
                    <td className="py-2.5 px-3 text-[#475569]">{h.targetId}</td>
                    <td className="py-2.5 px-3 font-sans text-[#475569]">{h.tool}</td>
                    <td className={`py-2.5 px-3 font-sans font-medium ${h.ok ? 'text-[#15803D]' : 'text-[#B91C1C]'}`}>
                      {h.ok ? 'OK' : 'Failed'}
                    </td>
                    <td className="py-2.5 px-3 text-right text-[#475569]">
                      {h.inputBytes} B → {h.outputBytes} B
                    </td>
                    <td className="py-2.5 px-3 text-right text-[#475569]">{h.durationMs} ms</td>
                    <td
                      className="py-2.5 pl-3 pr-5 text-[#64748B]"
                      title={h.digestAlgorithm === 'sha256' ? 'SHA-256 (host-verified)' : 'FNV-1a-256 (offline core)'}
                    >
                      {h.digest}
                      <span className="ml-1.5 text-[10px] text-[#94A3B8]">
                        {h.digestAlgorithm === 'sha256' ? 'sha256' : 'fnv1a'}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
