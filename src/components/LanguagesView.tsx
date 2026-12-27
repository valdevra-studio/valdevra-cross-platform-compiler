import { useMemo, useState } from 'react';
import { ArrowRight, Search } from 'lucide-react';
import {
  BACKENDS,
  INTEROP_CONTRACTS,
  PROGRAMMING_LANGUAGES,
  TARGET_OS_LIST,
  WEB_FRONTENDS,
  getCompatibility,
} from '../core/registry';
import type { TargetOS, ToolchainStatus } from '../core/types';
import { StatusText } from './StatusText';

type SubView = 'directory' | 'matrix' | 'backends' | 'interop';

interface LanguagesViewProps {
  toolchains?: ToolchainStatus[];
  onOpenInWorkbench: (languageId: string) => void;
  onOpenExportPlan?: (languageId: string, targetId: string) => void;
}

const OS_TO_DEFAULT_TARGET: Record<TargetOS, string> = {
  web: 'web',
  windows: 'windows-x64',
  linux: 'linux-x64',
  macos: 'macos-arm64',
  android: 'android-arm64',
  ios: 'ios-arm64',
  wasm: 'wasm32-wasi',
};

export function LanguagesView({ toolchains = [], onOpenInWorkbench, onOpenExportPlan }: LanguagesViewProps) {
  const [subView, setSubView] = useState<SubView>('directory');
  const [query, setQuery] = useState('');
  const [strategyFilter, setStrategyFilter] = useState<'all' | 'managed' | 'hybrid' | 'adapter'>('all');
  const [selectedCell, setSelectedCell] = useState<{ languageId: string; os: TargetOS }>({
    languageId: 'typescript',
    os: 'web',
  });

  const filteredLanguages = useMemo(() => {
    const q = query.trim().toLowerCase();
    return PROGRAMMING_LANGUAGES.filter((lang) => {
      if (strategyFilter !== 'all' && lang.strategy !== strategyFilter) return false;
      if (!q) return true;
      return (
        lang.name.toLowerCase().includes(q) ||
        lang.executionModel.toLowerCase().includes(q) ||
        lang.toolchain.toLowerCase().includes(q)
      );
    });
  }, [query, strategyFilter]);

  const activeCompatibility = useMemo(
    () => getCompatibility(selectedCell.languageId, selectedCell.os),
    [selectedCell]
  );

  const selectedLang = PROGRAMMING_LANGUAGES.find((l) => l.id === selectedCell.languageId);

  const getHostStatus = (binary?: string, strategy?: string): { label: string; tone: string } => {
    if (strategy === 'managed') return { label: 'Managed core', tone: 'text-[#15803D]' };
    if (!binary || toolchains.length === 0) return { label: 'Not probed', tone: 'text-[#64748B]' };
    const found = toolchains.find((t) => t.binary === binary);
    if (found?.available) return { label: `${binary} detected`, tone: 'text-[#15803D]' };
    return { label: `${binary} missing`, tone: 'text-[#64748B]' };
  };

  return (
    <div className="max-w-[1320px] w-full mx-auto px-4 sm:px-6 py-8 space-y-8">
      {/* Header & Metrics Row */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-6 pb-6 border-b border-[#E2E8F0]">
        <div>
          <h1 className="text-2xl font-display font-semibold tracking-tight text-[#0F172A]">
            Language Ecosystem & Compatibility Matrix
          </h1>
          <p className="text-sm text-[#475569] mt-1.5 max-w-2xl leading-relaxed">
            Every language declares its exact execution model, compiler strategy, runtime requirements, and verified OS compatibility — never disguised as another runtime.
          </p>
        </div>

        <div className="flex items-center gap-6 text-left shrink-0 tabular-nums">
          <div>
            <div className="text-xl font-display font-semibold text-[#0F172A]">{PROGRAMMING_LANGUAGES.length}</div>
            <div className="text-xs text-[#64748B]">Languages</div>
          </div>
          <div className="h-8 w-px bg-[#E2E8F0]" aria-hidden="true" />
          <div>
            <div className="text-xl font-display font-semibold text-[#0F172A]">{WEB_FRONTENDS.length}</div>
            <div className="text-xs text-[#64748B]">Web Assets</div>
          </div>
          <div className="h-8 w-px bg-[#E2E8F0]" aria-hidden="true" />
          <div>
            <div className="text-xl font-display font-semibold text-[#0F172A]">5 + 2</div>
            <div className="text-xs text-[#64748B]">OS + Web/WASM</div>
          </div>
        </div>
      </div>

      {/* Sub-navigation & Filters */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="inline-flex items-center gap-1 p-1 bg-[#E2E8F0]/60 rounded-lg self-start max-w-full overflow-x-auto" role="tablist" aria-label="Language views">
          {(
            [
              ['directory', 'Directory (20)', 'Directory (20)'],
              ['matrix', 'Compatibility Matrix', 'Matrix'],
              ['backends', `Backends (${BACKENDS.length})`, `Backends (${BACKENDS.length})`],
              ['interop', 'Cross-Language Interop', 'Interop'],
            ] as Array<[SubView, string, string]>
          ).map(([id, fullLabel, shortLabel]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={subView === id}
              onClick={() => setSubView(id)}
              className={`px-3 sm:px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                subView === id
                  ? 'bg-white text-[#0F172A] shadow-xs'
                  : 'text-[#475569] hover:text-[#0F172A]'
              }`}
            >
              <span className="sm:hidden">{shortLabel}</span>
              <span className="hidden sm:inline">{fullLabel}</span>
            </button>
          ))}
        </div>

        {subView === 'directory' && (
          <div className="flex flex-wrap items-center gap-3">
            <label className="relative">
              <Search className="w-3.5 h-3.5 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search languages or toolchains…"
                aria-label="Search languages"
                className="h-9 pl-8 pr-3 text-xs bg-white border border-[#CBD5E1] rounded-md w-60 text-[#0F172A]"
              />
            </label>
            <select
              aria-label="Filter by compiler strategy"
              value={strategyFilter}
              onChange={(e) => setStrategyFilter(e.target.value as typeof strategyFilter)}
              className="h-9 px-3 text-xs bg-white border border-[#CBD5E1] rounded-md text-[#0F172A]"
            >
              <option value="all">All strategies</option>
              <option value="managed">Managed (Strategy A)</option>
              <option value="hybrid">Hybrid (Core + Runtime)</option>
              <option value="adapter">Adapter (Strategy B)</option>
            </select>
          </div>
        )}
      </div>

      {/* Directory Table */}
      {subView === 'directory' && (
        <div className="bg-white border border-[#E2E8F0] rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="bg-[#F8FAFC] border-b border-[#E2E8F0] text-[#475569]">
                  <th className="py-3 pl-4 pr-3 font-medium w-10">#</th>
                  <th className="py-3 px-3 font-medium">Language</th>
                  <th className="py-3 px-3 font-medium">Execution Model</th>
                  <th className="py-3 px-3 font-medium">Strategy</th>
                  <th className="py-3 px-3 font-medium">Toolchain / Backend</th>
                  <th className="py-3 px-3 font-medium">Host Status</th>
                  <th className="py-3 px-3 font-medium">Primary Status</th>
                  <th className="py-3 pl-3 pr-4 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F1F5F9]">
                {filteredLanguages.map((lang) => {
                  const hostStatus = getHostStatus(lang.toolchainBinary, lang.strategy);
                  return (
                  <tr key={lang.id} className="hover:bg-[#F8FAFC] transition-colors">
                    <td className="py-3 pl-4 pr-3 font-mono text-[#64748B] tabular-nums">
                      {String(lang.index).padStart(2, '0')}
                    </td>
                    <td className="py-3 px-3">
                      <div className="font-semibold text-[#0F172A]">{lang.name}</div>
                      <div className="text-[11px] text-[#64748B] font-mono">{lang.extensions.join(', ')}</div>
                    </td>
                    <td className="py-3 px-3 text-[#334155]">{lang.executionModel}</td>
                    <td className="py-3 px-3 capitalize text-[#475569]">{lang.strategy}</td>
                    <td className="py-3 px-3 text-[#475569] max-w-[220px] truncate" title={lang.toolchain}>{lang.toolchain}</td>
                    <td className={`py-3 px-3 font-mono text-[11px] whitespace-nowrap ${hostStatus.tone}`}>
                      {hostStatus.label}
                    </td>
                    <td className="py-3 px-3">
                      <StatusText status={lang.primaryStatus} />
                    </td>
                    <td className="py-3 pl-3 pr-4 text-right">
                      <button
                        type="button"
                        onClick={() => onOpenInWorkbench(lang.id)}
                        className="inline-flex items-center gap-1 text-xs font-medium text-[#1D4ED8] hover:text-[#1E40AF] whitespace-nowrap"
                      >
                        Open
                        <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
                      </button>
                    </td>
                  </tr>
                  );
                })}
                {filteredLanguages.length === 0 && (
                  <tr>
                    <td colSpan={8} className="py-8 text-center text-[#64748B] space-y-2">
                      <div>
                        No programming languages match{query.trim() ? ` "${query}"` : ' the selected strategy'}.
                      </div>
                      <button
                        type="button"
                        onClick={() => {
                          setQuery('');
                          setStrategyFilter('all');
                        }}
                        className="text-xs font-medium text-[#1D4ED8] hover:text-[#1E40AF]"
                      >
                        Reset filters
                      </button>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          <div className="px-4 py-3 bg-[#F8FAFC] border-t border-[#E2E8F0] text-xs text-[#64748B]">
            Additional Web document and data frontends (excluded from the 20 count):{' '}
            <span className="text-[#0F172A] font-medium">
              {WEB_FRONTENDS.map((f) => f.name).join(' · ')}
            </span>
          </div>
        </div>
      )}

      {/* Compatibility Matrix + Inspector */}
      {subView === 'matrix' && (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-6 items-start">
          <div className="xl:col-span-2 bg-white border border-[#E2E8F0] rounded-lg overflow-hidden">
            <div className="px-4 py-2.5 bg-[#F8FAFC] border-b border-[#E2E8F0] text-[11px] text-[#64748B] flex flex-wrap gap-x-3 gap-y-1">
              <span><strong className="text-[#15803D] font-medium">Prod</strong> Production Ready</span>
              <span aria-hidden="true">·</span>
              <span><strong className="text-[#15803D] font-medium">Supp</strong> Supported</span>
              <span aria-hidden="true">·</span>
              <span><strong className="text-[#B45309] font-medium">Exp</strong> Experimental</span>
              <span aria-hidden="true">·</span>
              <span><strong className="text-[#475569] font-medium">Plan</strong> Planned</span>
              <span aria-hidden="true">·</span>
              <span><strong className="text-[#B91C1C] font-medium">No</strong> Unsupported</span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="bg-[#F8FAFC] border-b border-[#E2E8F0] text-[#475569]">
                    <th className="py-3 pl-4 pr-3 font-medium">Language</th>
                    {TARGET_OS_LIST.map((t) => (
                      <th key={t.os} className="py-3 px-2 font-medium text-center">
                        {t.label}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F1F5F9]">
                  {PROGRAMMING_LANGUAGES.map((lang) => (
                    <tr key={lang.id} className="hover:bg-[#F8FAFC]">
                      <td className="py-2.5 pl-4 pr-3 font-medium text-[#0F172A] whitespace-nowrap">
                        {lang.name}
                      </td>
                      {TARGET_OS_LIST.map((t) => {
                        const compat = getCompatibility(lang.id, t.os);
                        const isSelected =
                          selectedCell.languageId === lang.id && selectedCell.os === t.os;
                        return (
                          <td key={t.os} className="p-1 text-center">
                            <button
                              type="button"
                              aria-label={`Inspect ${lang.name} on ${t.label}: ${compat.status}`}
                              aria-pressed={isSelected}
                              onClick={() => setSelectedCell({ languageId: lang.id, os: t.os })}
                              className={`w-full px-2 py-1.5 rounded text-[11px] font-medium transition-colors whitespace-nowrap ${
                                isSelected
                                  ? 'ring-2 ring-[#1D4ED8] bg-[#EFF6FF] text-[#1D4ED8]'
                                  : compat.status === 'Production Ready' || compat.status === 'Supported'
                                  ? 'bg-[#F0FDF4] text-[#15803D] hover:bg-[#DCFCE7]'
                                  : compat.status === 'Experimental'
                                  ? 'bg-[#FFFBEB] text-[#B45309] hover:bg-[#FEF3C7]'
                                  : compat.status === 'Unsupported'
                                  ? 'bg-[#FEF2F2] text-[#B91C1C] hover:bg-[#FEE2E2]'
                                  : 'bg-[#F1F5F9] text-[#475569] hover:bg-[#E2E8F0]'
                              }`}
                            >
                              {compat.status === 'Production Ready'
                                ? 'Prod'
                                : compat.status === 'Supported'
                                ? 'Supp'
                                : compat.status === 'Experimental'
                                ? 'Exp'
                                : compat.status === 'Planned'
                                ? 'Plan'
                                : 'No'}
                            </button>
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <aside aria-label="Selected compatibility cell details" className="bg-white border border-[#E2E8F0] rounded-lg p-5 space-y-4">
            <div className="pb-3 border-b border-[#E2E8F0]">
              <p className="text-xs text-[#64748B]">Compatibility Contract</p>
              <h2 className="text-lg font-display font-semibold text-[#0F172A] mt-0.5">
                {selectedLang?.name} × {TARGET_OS_LIST.find((t) => t.os === selectedCell.os)?.label}
              </h2>
              <div className="mt-2">
                <StatusText status={activeCompatibility.status} />
              </div>
            </div>

            <dl className="space-y-3 text-xs">
              <div>
                <dt className="text-[#64748B]">ABI / Format</dt>
                <dd className="font-mono text-[#0F172A] mt-0.5">{activeCompatibility.abi} · {activeCompatibility.artifactFormat}</dd>
              </div>
              <div>
                <dt className="text-[#64748B]">Backend</dt>
                <dd className="text-[#0F172A] mt-0.5">{activeCompatibility.backend}</dd>
              </div>
              <div>
                <dt className="text-[#64748B]">Runtime</dt>
                <dd className="text-[#0F172A] mt-0.5">{activeCompatibility.runtime}</dd>
              </div>
              <div>
                <dt className="text-[#64748B]">Required SDK / Toolchain</dt>
                <dd className="text-[#0F172A] mt-0.5">{activeCompatibility.requiredSdk}</dd>
              </div>
              {selectedLang && (
                <div>
                  <dt className="text-[#64748B]">On This Host</dt>
                  <dd className={`font-mono mt-0.5 ${getHostStatus(selectedLang.toolchainBinary, selectedLang.strategy).tone}`}>
                    {getHostStatus(selectedLang.toolchainBinary, selectedLang.strategy).label}
                  </dd>
                </div>
              )}
              <div>
                <dt className="text-[#64748B]">Evidence & Rationale</dt>
                <dd className="text-[#334155] mt-0.5 leading-relaxed">{activeCompatibility.reason}</dd>
              </div>
              {activeCompatibility.alternative && (
                <div className="pt-2 border-t border-[#E2E8F0]">
                  <dt className="text-[#1D4ED8] font-medium">Valid Alternative</dt>
                  <dd className="text-[#334155] mt-0.5 leading-relaxed">{activeCompatibility.alternative}</dd>
                </div>
              )}
            </dl>

            <div className="pt-3 border-t border-[#E2E8F0] flex flex-wrap gap-2">
              {onOpenExportPlan && (
                <button
                  type="button"
                  onClick={() =>
                    onOpenExportPlan(
                      selectedCell.languageId,
                      OS_TO_DEFAULT_TARGET[selectedCell.os]
                    )
                  }
                  className="flex-1 h-8 px-3 inline-flex items-center justify-center text-xs font-medium rounded-md bg-[#1D4ED8] text-white hover:bg-[#1E40AF] transition-colors whitespace-nowrap"
                >
                  Plan Export
                </button>
              )}
              <button
                type="button"
                onClick={() => onOpenInWorkbench(selectedCell.languageId)}
                className="flex-1 h-8 px-3 inline-flex items-center justify-center text-xs font-medium rounded-md border border-[#CBD5E1] bg-white text-[#0F172A] hover:bg-[#F8FAFC] transition-colors whitespace-nowrap"
              >
                Open in Workbench
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Capability-Based Backend Registry */}
      {subView === 'backends' && (
        <div className="bg-white border border-[#E2E8F0] rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] text-[#475569]">
                  <th className="py-2.5 px-4 font-semibold">Backend ID</th>
                  <th className="py-2.5 px-4 font-semibold">Name</th>
                  <th className="py-2.5 px-4 font-semibold">Strategy</th>
                  <th className="py-2.5 px-4 font-semibold">Target OS</th>
                  <th className="py-2.5 px-4 font-semibold">Arch / ABI</th>
                  <th className="py-2.5 px-4 font-semibold">Optimizations</th>
                  <th className="py-2.5 px-4 font-semibold">Cross-Compile</th>
                </tr>
              </thead>
              <tbody>
                {BACKENDS.map((b) => (
                  <tr key={b.id} className="border-b border-[#F1F5F9] hover:bg-[#F8FAFC]/60 align-top">
                    <td className="py-3 px-4 font-mono text-[#0F172A] whitespace-nowrap">{b.id}</td>
                    <td className="py-3 px-4 text-[#0F172A]">
                      <div className="font-medium">{b.name}</div>
                      <div className="text-[#64748B] mt-0.5">{b.toolchain}</div>
                    </td>
                    <td className="py-3 px-4 font-mono text-[#475569] capitalize whitespace-nowrap">{b.strategy}</td>
                    <td className="py-3 px-4 font-mono text-[#334155]">
                      {b.targetOs.length > 0 ? b.targetOs.join(', ') : 'none'}
                    </td>
                    <td className="py-3 px-4 text-[#334155]">
                      <div className="font-mono">{b.architectures.length > 0 ? b.architectures.join(', ') : '—'}</div>
                      <div className="text-[#64748B] mt-0.5">{b.abis.join(' · ') || '—'}</div>
                    </td>
                    <td className="py-3 px-4 font-mono text-[#475569] max-w-[260px]">
                      {b.optimizationFeatures.join(', ')}
                    </td>
                    <td className="py-3 px-4 font-medium whitespace-nowrap">
                      <span className={b.crossCompilation ? 'text-[#15803D]' : 'text-[#64748B]'}>
                        {b.crossCompilation ? 'Yes' : 'Single target'}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Cross-Language Interop Contracts */}
      {subView === 'interop' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {INTEROP_CONTRACTS.map((c) => (
            <article key={c.id} className="bg-white border border-[#E2E8F0] rounded-lg p-5 space-y-3">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <h2 className="text-sm font-semibold text-[#0F172A]">
                    {c.from} ↔ {c.to}
                  </h2>
                  <p className="text-xs text-[#64748B] mt-0.5">{c.mechanism}</p>
                </div>
                <StatusText status={c.status} />
              </div>
              <dl className="space-y-2 text-xs pt-2 border-t border-[#F1F5F9]">
                <div>
                  <dt className="text-[#64748B]">Calling Convention</dt>
                  <dd className="font-mono text-[#0F172A]">{c.callingConvention}</dd>
                </div>
                <div>
                  <dt className="text-[#64748B]">Memory Ownership</dt>
                  <dd className="text-[#334155]">{c.memoryOwnership}</dd>
                </div>
                <div>
                  <dt className="text-[#64748B]">Error Propagation</dt>
                  <dd className="text-[#334155]">{c.errorPropagation}</dd>
                </div>
              </dl>
              <p className="text-xs text-[#64748B]">{c.notes}</p>
            </article>
          ))}
        </div>
      )}
    </div>
  );
}
