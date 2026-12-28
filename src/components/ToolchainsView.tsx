import { useCallback, useEffect, useMemo, useState } from 'react';
import { CheckCircle2, FileCheck2, MinusCircle, RefreshCw, Search, ShieldCheck } from 'lucide-react';
import { runProjectAudit, type CoreSourceScanResult } from '../core/auditor';
import { PLUGINS, getLanguageById } from '../core/registry';
import type { ToolchainStatus } from '../core/types';

interface ToolchainsViewProps {
  toolchains: ToolchainStatus[];
  hostInfo: { platform: string; arch: string; nodeVersion: string } | null;
  loading: boolean;
  onRefresh: () => void;
}

export function ToolchainsView({ toolchains, hostInfo, loading, onRefresh }: ToolchainsViewProps) {
  const [filter, setFilter] = useState<'all' | 'available' | 'missing'>('all');
  const [query, setQuery] = useState('');
  const [sourceScan, setSourceScan] = useState<CoreSourceScanResult | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);

  const fetchAudit = useCallback(async () => {
    setAuditLoading(true);
    try {
      const res = await fetch('/api/audit');
      if (res.ok) {
        const data = (await res.json()) as { sourceScan?: CoreSourceScanResult };
        if (data.sourceScan) setSourceScan(data.sourceScan);
      }
    } catch {
      // Offline mode still shows registry/provenance evidence report
    } finally {
      setAuditLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchAudit();
  }, [fetchAudit]);

  const auditReport = useMemo(() => runProjectAudit({ sourceScan }), [sourceScan]);
  const detectedCount = useMemo(() => toolchains.filter((t) => t.available).length, [toolchains]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return toolchains.filter((t) => {
      if (filter === 'available' && !t.available) return false;
      if (filter === 'missing' && t.available) return false;
      if (!q) return true;
      return (
        t.name.toLowerCase().includes(q) ||
        t.binary.toLowerCase().includes(q) ||
        t.languages.some((id) => (getLanguageById(id)?.name ?? id).toLowerCase().includes(q))
      );
    });
  }, [toolchains, filter, query]);

  return (
    <div className="max-w-[1320px] w-full mx-auto px-4 sm:px-6 py-8 space-y-8">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-6 pb-6 border-b border-[#E2E8F0]">
        <div>
          <h1 className="text-2xl font-display font-semibold tracking-tight text-[#0F172A]">
            Toolchain Discovery & Plugin Registry
          </h1>
          <p className="text-sm text-[#475569] mt-1.5 max-w-2xl leading-relaxed">
            Live probe of compilers, runtimes, and SDKs on the host container. External toolchains are optional adapters — the essential Valdevra core has zero mandatory third-party runtime dependencies.
          </p>
        </div>

        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="h-9 px-4 inline-flex items-center gap-2 text-xs font-medium rounded-md border border-[#CBD5E1] bg-white text-[#0F172A] hover:bg-[#F8FAFC] disabled:opacity-50 self-start md:self-auto whitespace-nowrap shrink-0"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          Re-scan Host
        </button>
      </div>

      {/* Host Summary */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 tabular-nums">
        <div className="bg-white border border-[#E2E8F0] rounded-lg p-4">
          <div className="text-xs text-[#64748B]">Detected Toolchains</div>
          <div className="text-2xl font-display font-semibold text-[#15803D] mt-1">
            {detectedCount} / {toolchains.length}
          </div>
        </div>
        <div className="bg-white border border-[#E2E8F0] rounded-lg p-4">
          <div className="text-xs text-[#64748B]">Host Platform</div>
          <div className="text-lg font-mono font-semibold text-[#0F172A] mt-1.5">
            {hostInfo ? `${hostInfo.platform}-${hostInfo.arch}` : 'Probing…'}
          </div>
        </div>
        <div className="bg-white border border-[#E2E8F0] rounded-lg p-4">
          <div className="text-xs text-[#64748B]">Core Dependencies</div>
          <div className="text-lg font-display font-semibold text-[#0F172A] mt-1.5">Zero mandatory</div>
        </div>
        <div className="bg-white border border-[#E2E8F0] rounded-lg p-4">
          <div className="text-xs text-[#64748B]">Active Plugins</div>
          <div className="text-2xl font-display font-semibold text-[#0F172A] mt-1">
            {PLUGINS.filter((p) => p.status === 'active').length}
          </div>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="inline-flex items-center gap-1 p-1 bg-[#E2E8F0]/60 rounded-lg self-start max-w-full overflow-x-auto" role="tablist" aria-label="Filter toolchains">
          {(
            [
              ['all', `All (${toolchains.length})`],
              ['available', `Installed (${detectedCount})`],
              ['missing', `Missing (${toolchains.length - detectedCount})`],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={filter === key}
              onClick={() => setFilter(key)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                filter === key ? 'bg-white text-[#0F172A] shadow-xs' : 'text-[#475569] hover:text-[#0F172A]'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <label className="relative w-full sm:w-auto">
          <Search className="w-3.5 h-3.5 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search compilers or languages…"
            aria-label="Search toolchains"
            className="h-9 pl-8 pr-3 text-xs bg-white border border-[#CBD5E1] rounded-md w-full sm:w-64 text-[#0F172A]"
          />
        </label>
      </div>

      {/* Toolchain Table */}
      <div className="bg-white border border-[#E2E8F0] rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-[#F8FAFC] border-b border-[#E2E8F0] text-[#475569]">
                <th className="py-3 pl-4 pr-3 font-medium">Toolchain</th>
                <th className="py-3 px-3 font-medium">Binary</th>
                <th className="py-3 px-3 font-medium">Status</th>
                <th className="py-3 px-3 font-medium">Detected Version</th>
                <th className="py-3 px-3 font-medium">Languages</th>
                <th className="py-3 pl-3 pr-4 font-medium">Role</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#F1F5F9]">
              {filtered.map((t) => (
                <tr key={t.id} className="hover:bg-[#F8FAFC]">
                  <td className="py-3 pl-4 pr-3 font-medium text-[#0F172A]">{t.name}</td>
                  <td className="py-3 px-3 font-mono text-[#334155]">{t.binary}</td>
                  <td className="py-3 px-3">
                    {t.available ? (
                      <span className="inline-flex items-center gap-1.5 text-[#15803D] font-medium whitespace-nowrap">
                        <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                        Installed
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 text-[#64748B] whitespace-nowrap">
                        <MinusCircle className="w-3.5 h-3.5" aria-hidden="true" />
                        Not installed
                      </span>
                    )}
                  </td>
                  <td className="py-3 px-3 font-mono text-[#475569] max-w-[280px]">
                    <div className="truncate" title={t.version ?? undefined}>{t.version ?? '—'}</div>
                    {t.path && (
                      <div className="text-[10px] text-[#94A3B8] truncate mt-0.5" title={t.path}>
                        {t.path}
                      </div>
                    )}
                  </td>
                  <td className="py-3 px-3 text-[#475569]">
                    {t.languages.map((id) => getLanguageById(id)?.name ?? id).join(', ')}
                  </td>
                  <td className="py-3 pl-3 pr-4 text-[#64748B] max-w-[280px] truncate" title={t.note}>{t.note}</td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-[#64748B] space-y-2">
                    <div>{loading ? 'Probing host toolchains…' : 'No toolchains match the current filter.'}</div>
                    {!loading && (filter !== 'all' || query.trim() !== '') && (
                      <button
                        type="button"
                        onClick={() => {
                          setFilter('all');
                          setQuery('');
                        }}
                        className="text-xs font-medium text-[#1D4ED8] hover:text-[#1E40AF]"
                      >
                        Reset filters
                      </button>
                    )}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Plugin Registry */}
      <section aria-label="Plugin registry" className="space-y-4">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-[#475569]" aria-hidden="true" />
          <h2 className="text-base font-display font-semibold text-[#0F172A]">
            Sandboxed Plugin & Adapter Registry
          </h2>
        </div>
        <div className="bg-white border border-[#E2E8F0] rounded-lg divide-y divide-[#E2E8F0]">
          {PLUGINS.map((p) => (
            <div key={p.id} className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="font-semibold text-[#0F172A] text-sm">{p.name}</span>
                  <span className="text-[#64748B]">·</span>
                  <span className="font-mono text-[#64748B]">{p.id}</span>
                  <span className="text-[#64748B]">·</span>
                  <span className="font-mono text-[#475569]">v{p.version}</span>
                </div>
                <p className="text-xs text-[#475569] mt-1">{p.description}</p>
                <p className="text-[11px] font-mono text-[#64748B] mt-1.5">
                  Permissions: {p.permissions.join(' · ')}
                </p>
              </div>
              <div className="text-xs font-medium shrink-0 whitespace-nowrap">
                <span
                  className={
                    p.status === 'active'
                      ? 'text-[#15803D]'
                      : p.status === 'optional'
                      ? 'text-[#1D4ED8]'
                      : 'text-[#64748B]'
                  }
                >
                  {p.status === 'active'
                    ? 'Active (sandboxed)'
                    : p.status === 'optional'
                    ? 'Optional adapter'
                    : 'Not installed'}
                </span>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Automated Project Auditor (Spec Part XIX §39) */}
      <section aria-label="Automated project auditor" className="space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <FileCheck2 className="w-4 h-4 text-[#475569]" aria-hidden="true" />
            <h2 className="text-base font-display font-semibold text-[#0F172A]">
              Automated Project Auditor (Evidence-Based)
            </h2>
          </div>
          <button
            type="button"
            onClick={fetchAudit}
            disabled={auditLoading}
            className="h-8 px-3 inline-flex items-center gap-1.5 text-xs font-medium rounded-md border border-[#CBD5E1] bg-white text-[#0F172A] hover:bg-[#F8FAFC] disabled:opacity-50 self-start sm:self-auto whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${auditLoading ? 'animate-spin' : ''}`} aria-hidden="true" />
            Re-run Audit
          </button>
        </div>

        <div className="bg-white border border-[#E2E8F0] rounded-lg p-5 space-y-5">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 pb-5 border-b border-[#E2E8F0] tabular-nums">
            <div>
              <div className="text-xs text-[#64748B]">Overall Completion</div>
              <div className="text-2xl font-display font-semibold text-[#0F172A] mt-0.5">
                {auditReport.overallCompletionPercent}%
              </div>
              <div className="text-[11px] font-mono text-[#64748B] mt-0.5">{auditReport.releaseReadiness}</div>
            </div>
            <div>
              <div className="text-xs text-[#64748B]">Core 3P Runtime Deps</div>
              <div className={`text-2xl font-display font-semibold mt-0.5 ${auditReport.coreThirdPartyRuntimeDeps === 0 ? 'text-[#15803D]' : 'text-[#B91C1C]'}`}>
                {auditReport.coreThirdPartyRuntimeDeps}
              </div>
              <div className="text-[11px] text-[#64748B] mt-0.5">
                {auditReport.sourceScan ? `${auditReport.sourceScan.filesScanned} core modules scanned` : 'Registry policy check'}
              </div>
            </div>
            <div>
              <div className="text-xs text-[#64748B]">Circular Dependencies</div>
              <div className={`text-2xl font-display font-semibold mt-0.5 ${(auditReport.sourceScan?.circularDependencies.length ?? 0) === 0 ? 'text-[#15803D]' : 'text-[#B91C1C]'}`}>
                {auditReport.sourceScan ? auditReport.sourceScan.circularDependencies.length : '—'}
              </div>
              <div className="text-[11px] text-[#64748B] mt-0.5">
                {auditReport.sourceScan ? `${auditReport.sourceScan.hostWasmDelegations.length} WASM delegations` : 'Awaiting host scan'}
              </div>
            </div>
            <div>
              <div className="text-xs text-[#64748B]">Native Subset Parsers</div>
              <div className="text-2xl font-display font-semibold text-[#0F172A] mt-0.5">
                {auditReport.languageSummary.withNativeFrontendParser} / {auditReport.languageSummary.total}
              </div>
              <div className="text-[11px] text-[#64748B] mt-0.5">
                {auditReport.sourceScan ? `${auditReport.sourceScan.testFilesFound} unit test suites` : 'VLIR / ELF64 subset'}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4 text-xs">
            {(
              [
                ['Engines (14)', auditReport.engineSummary.completionPercent, `${auditReport.engineSummary.implemented} impl · ${auditReport.engineSummary.partial} partial`],
                ['Languages (20)', auditReport.languageSummary.completionPercent, `${auditReport.languageSummary.withNativeFrontendParser}/20 VLIR parsers`],
                ['Architectures', auditReport.architectureSummary.completionPercent, 'x86-64 · ARM64 · WASM · ES'],
                ['Platforms', auditReport.platformSummary.completionPercent, '5 OS + Web + WASM'],
                ['Interop', auditReport.interopSummary.completionPercent, `${auditReport.interopSummary.total} contracts`],
              ] as const
            ).map(([label, pct, sub]) => (
              <div key={label} className="space-y-1.5">
                <div className="flex items-baseline justify-between gap-2">
                  <span className="font-medium text-[#0F172A]">{label}</span>
                  <span className="font-mono text-[#334155] tabular-nums">{pct}%</span>
                </div>
                <div className="h-1.5 w-full rounded-full bg-[#E2E8F0] overflow-hidden">
                  <div className="h-full bg-[#1D4ED8] rounded-full" style={{ width: `${pct}%` }} />
                </div>
                <div className="text-[11px] text-[#64748B]">{sub}</div>
              </div>
            ))}
          </div>

          {auditReport.findings.length > 0 && (
            <div className="pt-4 border-t border-[#E2E8F0] space-y-2">
              <h3 className="text-xs font-semibold text-[#0F172A]">Audit Findings ({auditReport.findings.length})</h3>
              <ul className="divide-y divide-[#F1F5F9] text-xs">
                {auditReport.findings.slice(0, 6).map((f) => (
                  <li key={f.id} className="py-1.5 flex items-start justify-between gap-3">
                    <span className="text-[#334155]">
                      <span className="font-mono text-[#0F172A] mr-1.5">{f.id}</span>
                      {f.file ? <span className="font-mono text-[#64748B] mr-1.5">{f.file}{f.line ? `:${f.line}` : ''}</span> : null}
                      {f.message}
                    </span>
                    <span className={`font-medium uppercase text-[10px] shrink-0 ${f.severity === 'error' ? 'text-[#B91C1C]' : f.severity === 'warning' ? 'text-[#B45309]' : 'text-[#475569]'}`}>
                      {f.severity}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          <div className="pt-4 border-t border-[#E2E8F0] space-y-1.5">
            <h3 className="text-xs font-semibold text-[#0F172A]">Documented Engineering Gaps</h3>
            <ul className="list-disc pl-4 space-y-1 text-xs text-[#475569] leading-relaxed">
              {auditReport.honestGaps.map((gap, idx) => (
                <li key={idx}>{gap}</li>
              ))}
            </ul>
          </div>
        </div>
      </section>
    </div>
  );
}
