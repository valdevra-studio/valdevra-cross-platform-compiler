import type { ModuleGraph } from '../core/types';

interface ModuleGraphSvgProps {
  graph: ModuleGraph;
  activeFile: string;
  onSelectFile?: (fileName: string) => void;
}

/**
 * Clean architectural SVG visualization of the project's module dependency graph.
 */
export function ModuleGraphSvg({ graph, activeFile, onSelectFile }: ModuleGraphSvgProps) {
  const nodes = graph.files;
  const cols = 3;
  const colW = 192;
  const rowH = 84;
  const nodeW = 152;
  const nodeH = 42;
  const padX = 24;
  const padY = 42;

  const positions = new Map<string, { x: number; y: number; col: number; row: number }>();
  nodes.forEach((file, idx) => {
    const col = idx % cols;
    const row = Math.floor(idx / cols);
    positions.set(file, {
      x: padX + col * colW,
      y: padY + row * rowH,
      col,
      row,
    });
  });

  const rows = Math.max(1, Math.ceil(nodes.length / cols));
  const viewW = padX * 2 + Math.min(nodes.length, cols) * colW - (colW - nodeW);
  const viewH = padY + 24 + rows * rowH - (rowH - nodeH);

  const cycleSet = new Set(graph.cycles.flat());

  const clipToRectEdge = (cx: number, cy: number, tx: number, ty: number, inset = 0) => {
    const dx = tx - cx;
    const dy = ty - cy;
    const hw = nodeW / 2 + inset;
    const hh = nodeH / 2 + inset;
    const sx = dx !== 0 ? Math.abs(hw / dx) : Infinity;
    const sy = dy !== 0 ? Math.abs(hh / dy) : Infinity;
    const scale = Math.min(sx, sy);
    return { x: cx + dx * scale, y: cy + dy * scale };
  };

  return (
    <div className="bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg p-3 overflow-x-auto">
      <svg
        role="img"
        aria-label="Project module dependency graph"
        viewBox={`0 0 ${Math.max(viewW, 420)} ${Math.max(viewH, 136)}`}
        className="w-full h-auto min-w-[400px]"
      >
        <defs>
          <marker id="arrow-ok" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
            <polygon points="0 0, 8 3, 0 6" fill="#15803D" />
          </marker>
          <marker id="arrow-dynamic" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
            <polygon points="0 0, 8 3, 0 6" fill="#1D4ED8" />
          </marker>
          <marker id="arrow-cycle" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto">
            <polygon points="0 0, 8 3, 0 6" fill="#B91C1C" />
          </marker>
        </defs>

        {graph.edges
          .filter((e) => e.resolved && positions.has(e.from) && positions.has(e.to))
          .map((edge, idx) => {
            const from = positions.get(edge.from)!;
            const to = positions.get(edge.to)!;
            const isCycle = cycleSet.has(edge.from) && cycleSet.has(edge.to);
            const isDynamic = Boolean(edge.isDynamic) && !isCycle;
            const stroke = isCycle ? '#B91C1C' : isDynamic ? '#1D4ED8' : '#15803D';
            const markerEnd = isCycle
              ? 'url(#arrow-cycle)'
              : isDynamic
              ? 'url(#arrow-dynamic)'
              : 'url(#arrow-ok)';
            const dash = isDynamic ? '4 3' : undefined;
            const edgeTitle = `${edge.from} → ${edge.to} (${
              isCycle ? 'circular dependency' : isDynamic ? 'dynamic import()' : 'static import'
            })`;

            // Arch over intermediate nodes when edge spans 2+ columns on the same row
            if (from.row === to.row && Math.abs(from.col - to.col) >= 2) {
              const startX = from.x + nodeW / 2;
              const endX = to.x + nodeW / 2;
              const topY = from.y;
              const archY = Math.max(8, topY - 34);
              const midX = (startX + endX) / 2;
              const d = `M ${startX} ${topY} Q ${midX} ${archY} ${endX} ${topY - 2}`;
              return (
                <path
                  key={`${edge.from}-${edge.to}-${idx}`}
                  d={d}
                  fill="none"
                  stroke={stroke}
                  strokeWidth="1.5"
                  strokeDasharray={dash}
                  markerEnd={markerEnd}
                >
                  <title>{edgeTitle}</title>
                </path>
              );
            }

            const cx1 = from.x + nodeW / 2;
            const cy1 = from.y + nodeH / 2;
            const cx2 = to.x + nodeW / 2;
            const cy2 = to.y + nodeH / 2;
            const start = clipToRectEdge(cx1, cy1, cx2, cy2, 0);
            const end = clipToRectEdge(cx2, cy2, cx1, cy1, 3);

            return (
              <line
                key={`${edge.from}-${edge.to}-${idx}`}
                x1={start.x}
                y1={start.y}
                x2={end.x}
                y2={end.y}
                stroke={stroke}
                strokeWidth="1.5"
                strokeDasharray={dash}
                markerEnd={markerEnd}
              >
                <title>{edgeTitle}</title>
              </line>
            );
          })}

        {nodes.map((file) => {
          const pos = positions.get(file)!;
          const shortName = file.replace(/^.*\//, '');
          const displayName = shortName.length > 18 ? `${shortName.slice(0, 17)}…` : shortName;
          const isActive = file === activeFile;
          const isCycle = cycleSet.has(file);
          const interactive = Boolean(onSelectFile);
          return (
            <g
              key={file}
              transform={`translate(${pos.x}, ${pos.y})`}
              role={interactive ? 'button' : undefined}
              tabIndex={interactive ? 0 : undefined}
              aria-label={interactive ? `Open ${file} in editor` : undefined}
              onClick={interactive ? () => onSelectFile?.(file) : undefined}
              onKeyDown={
                interactive
                  ? (e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onSelectFile?.(file);
                      }
                    }
                  : undefined
              }
              className={
                interactive
                  ? 'cursor-pointer focus:outline-none focus-visible:[&_rect]:stroke-[#1D4ED8] focus-visible:[&_rect]:stroke-2'
                  : undefined
              }
            >
              <title>{file}</title>
              <rect
                width={nodeW}
                height={nodeH}
                rx="6"
                fill={isActive ? '#EFF6FF' : '#FFFFFF'}
                stroke={isCycle ? '#B91C1C' : isActive ? '#1D4ED8' : '#CBD5E1'}
                strokeWidth={isActive || isCycle ? '1.5' : '1'}
              />
              <text
                x={nodeW / 2}
                y={nodeH / 2 + 4}
                textAnchor="middle"
                fontFamily="JetBrains Mono, monospace"
                fontSize="11"
                fontWeight={isActive ? '600' : '500'}
                fill={isCycle ? '#B91C1C' : isActive ? '#1D4ED8' : '#0F172A'}
              >
                {displayName}
              </text>
            </g>
          );
        })}
      </svg>
      {(graph.edges.some((e) => e.isDynamic && e.resolved) || graph.cycles.length > 0) && (
        <div className="mt-2 pt-2 border-t border-[#E2E8F0] flex flex-wrap items-center gap-4 text-[11px] text-[#475569]">
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block w-4 h-0.5 bg-[#15803D]" aria-hidden="true" />
            Static import
          </span>
          {graph.edges.some((e) => e.isDynamic && e.resolved) && (
            <span className="inline-flex items-center gap-1.5">
              <span className="inline-block w-4 border-t-2 border-dashed border-[#1D4ED8]" aria-hidden="true" />
              Dynamic import()
            </span>
          )}
          {graph.cycles.length > 0 && (
            <span className="inline-flex items-center gap-1.5">
              <span className="inline-block w-4 h-0.5 bg-[#B91C1C]" aria-hidden="true" />
              Circular dependency
            </span>
          )}
        </div>
      )}
    </div>
  );
}
