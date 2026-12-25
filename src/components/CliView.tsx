import { useEffect, useRef, useState } from 'react';
import { Check, Copy, Terminal, Trash2 } from 'lucide-react';
import { runCliCommand } from '../core/pipeline';
import type { CliCommandOutput, ToolchainStatus } from '../core/types';

import type { WebBundleResult } from '../core/bundler';

interface CliViewProps {
  toolchains: ToolchainStatus[];
  activeFileName: string;
  activeSource: string;
  webBundle?: WebBundleResult;
}

const PRESET_COMMANDS = [
  'cpc help',
  'cpc languages',
  'cpc targets',
  'cpc doctor',
  'cpc plugins',
  'cpc audit',
  'cpc sbom',
  'cpc build --optimize',
  'cpc analyze',
  'cpc diff',
  'cpc toolchains',
  'cpc compile --language typescript --target web --optimize',
  'cpc export --language c --target linux-x64',
  'cpc export --language php --target ios-arm64',
];

export function CliView({ toolchains, activeFileName, activeSource, webBundle }: CliViewProps) {
  const [input, setInput] = useState('cpc build --optimize');
  const [history, setHistory] = useState<CliCommandOutput[]>(() => [
    runCliCommand('cpc doctor', { toolchains, activeFileName, activeSource }),
  ]);
  const [cmdHistory, setCmdHistory] = useState<string[]>(['cpc doctor']);
  const [historyIdx, setHistoryIdx] = useState<number>(-1);
  const [copied, setCopied] = useState(false);
  const outputRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = outputRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [history]);

  const execute = (raw: string) => {
    const trimmed = raw.trim();
    if (!trimmed) return;
    if (trimmed === 'clear' || trimmed === 'cpc clear') {
      setHistory([]);
      setCmdHistory((prev) => [trimmed, ...prev]);
      setHistoryIdx(-1);
      setInput('');
      return;
    }
    let output: CliCommandOutput;
    const normalizedCmd = trimmed.replace(/^cpc\s+/, '');
    const isBuildCmd = /^build(\s|$)/.test(normalizedCmd);
    const wantsJson = /\s--json(\s|$)/.test(` ${normalizedCmd}`);
    if (isBuildCmd && webBundle) {
      output = {
        command: trimmed,
        exitCode: webBundle.ok ? 0 : 1,
        lines: wantsJson
          ? [
              JSON.stringify(
                {
                  ok: webBundle.ok,
                  entryFile: webBundle.entryFile,
                  files: webBundle.graph.files.length,
                  hashedJsFile: webBundle.hashedJsFile,
                  hashedCssFile: webBundle.hashedCssFile,
                  bundleBytes: webBundle.stats.bundleBytes,
                  jsBytes: webBundle.stats.jsBytes,
                  cssBytes: webBundle.stats.cssBytes,
                  durationMs: webBundle.stats.durationMs,
                  treeShaking: webBundle.treeShaking,
                  cycles: webBundle.graph.cycles,
                },
                null,
                2
              ),
            ]
          : [
              `${trimmed} (${webBundle.stats.durationMs} ms)`,
              `  Status:       ${webBundle.ok ? 'OK' : 'FAILED'}`,
              `  Entry:        ${webBundle.entryFile}`,
              `  Files:        ${webBundle.graph.files.length} modules bundled`,
              `  JS Asset:     ${webBundle.hashedJsFile} (${webBundle.stats.jsBytes} B)`,
              `  CSS Asset:    ${webBundle.hashedCssFile} (${webBundle.stats.cssBytes} B)`,
              `  HTML Bundle:  dist/bundle.html (${webBundle.stats.bundleBytes} B)`,
              `  Tree Shaking: ${webBundle.treeShaking.usedExports.length}/${webBundle.treeShaking.totalExports} exports used (unused: ${webBundle.treeShaking.unusedExports.join(', ') || 'none'})`,
              `  Cycles:       ${webBundle.graph.cycles.length}`,
            ],
      };
    } else {
      output = runCliCommand(trimmed, { toolchains, activeFileName, activeSource });
    }
    setHistory((prev) => [...prev, output]);
    setCmdHistory((prev) => [trimmed, ...prev]);
    setHistoryIdx(-1);
    setInput('');
  };

  return (
    <div className="max-w-[1160px] w-full mx-auto px-4 sm:px-6 py-8 space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-6 border-b border-[#E2E8F0]">
        <div>
          <h1 className="text-2xl font-display font-semibold tracking-tight text-[#0F172A]">
            Official <span className="font-mono">cpc</span> CLI
          </h1>
          <p className="text-sm text-[#475569] mt-1.5 max-w-2xl leading-relaxed">
            Runs the exact same zero-dependency command engine as <code className="font-mono text-xs bg-[#F1F5F9] px-1.5 py-0.5 rounded">npm run cpc -- &lt;command&gt;</code>, using live host probe results when available.
          </p>
        </div>

        <button
          type="button"
          disabled={history.length === 0}
          onClick={() => setHistory([])}
          className="h-8 px-3 inline-flex items-center gap-1.5 text-xs font-medium rounded-md border border-[#CBD5E1] bg-white text-[#334155] hover:bg-[#F8FAFC] disabled:opacity-40 disabled:cursor-not-allowed disabled:hover:bg-white whitespace-nowrap self-start sm:self-auto"
        >
          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
          Clear Output
        </button>
      </div>

      {/* Quick Commands */}
      <div className="flex flex-wrap items-center gap-2">
        {PRESET_COMMANDS.map((cmd) => (
          <button
            key={cmd}
            type="button"
            onClick={() => execute(cmd)}
            className="px-2.5 py-1.5 text-[11px] font-mono rounded-md bg-white border border-[#CBD5E1] text-[#334155] hover:border-[#1D4ED8] hover:text-[#1D4ED8] transition-colors max-w-full text-left leading-snug sm:whitespace-nowrap"
          >
            {cmd}
          </button>
        ))}
      </div>

      {/* Terminal Window */}
      <div className="rounded-xl border border-[#1E293B] bg-[#0F172A] text-[#E2E8F0] overflow-hidden flex flex-col">
        <div className="px-4 py-2.5 bg-[#0B1220] border-b border-[#1E293B] flex items-center justify-between gap-2 text-xs text-[#94A3B8]">
          <div className="flex items-center gap-2">
            <Terminal className="w-3.5 h-3.5" aria-hidden="true" />
            <span className="font-mono">valdevra-cpc-shell</span>
          </div>
          <button
            type="button"
            disabled={history.length === 0}
            onClick={() => {
              const transcript = history
                .map((entry) => `$ ${entry.command}\n${entry.lines.join('\n')}`)
                .join('\n\n');
              navigator.clipboard?.writeText(transcript).catch(() => undefined);
              setCopied(true);
              window.setTimeout(() => setCopied(false), 1500);
            }}
            className="inline-flex items-center gap-1.5 text-[11px] text-[#94A3B8] hover:text-white disabled:opacity-40 transition-colors whitespace-nowrap"
          >
            {copied ? (
              <>
                <Check className="w-3.5 h-3.5 text-[#86EFAC]" aria-hidden="true" />
                <span className="text-[#86EFAC]">Copied</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                Copy output
              </>
            )}
          </button>
        </div>

        <div ref={outputRef} className="p-4 font-mono text-xs leading-6 min-h-[360px] max-h-[520px] overflow-y-auto space-y-5">
          {history.length === 0 ? (
            <p className="text-[#64748B]">Output cleared. Type a command below or select a preset above.</p>
          ) : (
            history.map((entry, idx) => (
              <div key={idx}>
                <div className="text-[#93C5FD]">$ {entry.command}</div>
                <pre className={`whitespace-pre-wrap mt-1 ${entry.exitCode === 0 ? 'text-[#E2E8F0]' : 'text-[#FCA5A5]'}`}>
                  {entry.lines.join('\n')}
                </pre>
              </div>
            ))
          )}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            execute(input);
          }}
          className="px-4 py-3 border-t border-[#1E293B] bg-[#0B1220] flex items-center gap-2"
        >
          <span className="font-mono text-xs text-[#60A5FA] select-none">$</span>
          <input
            type="text"
            aria-label="cpc CLI command input"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'ArrowUp' && cmdHistory.length > 0) {
                e.preventDefault();
                const next = Math.min(historyIdx + 1, cmdHistory.length - 1);
                setHistoryIdx(next);
                setInput(cmdHistory[next]);
              } else if (e.key === 'ArrowDown') {
                e.preventDefault();
                const next = historyIdx - 1;
                setHistoryIdx(next);
                setInput(next >= 0 ? cmdHistory[next] : '');
              }
            }}
            placeholder="cpc compile --language rust --target linux-x64"
            className="flex-1 bg-transparent font-mono text-xs text-[#F8FAFC] placeholder-[#475569] focus:outline-none"
          />
          <button
            type="submit"
            className="px-3 py-1.5 text-xs font-medium rounded bg-[#1D4ED8] text-white hover:bg-[#1E40AF] transition-colors whitespace-nowrap"
          >
            Run
          </button>
        </form>
      </div>
    </div>
  );
}
