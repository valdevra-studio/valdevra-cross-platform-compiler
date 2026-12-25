/**
 * Zero-dependency line-level diff engine for comparing compiler source vs.
 * emitted output inside the Valdevra Workbench.
 */

export type DiffLineKind = 'same' | 'added' | 'removed';

export interface DiffLine {
  kind: DiffLineKind;
  text: string;
  sourceLine: number | null;
  outputLine: number | null;
}

export interface DiffResult {
  lines: DiffLine[];
  added: number;
  removed: number;
  unchanged: number;
}

/**
 * Computes a deterministic LCS-based line diff between source and emitted text.
 * Falls back to a safe linear scan if total cells exceed budget (e.g. huge files).
 */
export function computeLineDiff(source: string, output: string): DiffResult {
  const a = source.replace(/\r\n/g, '\n').split('\n');
  const b = output.replace(/\r\n/g, '\n').split('\n');

  // Guard trailing empty line noise symmetrically
  if (a.length > 1 && a[a.length - 1] === '') a.pop();
  if (b.length > 1 && b[b.length - 1] === '') b.pop();

  const m = a.length;
  const n = b.length;

  if (m * n > 250_000 || m > 65535 || n > 65535) {
    const lines: DiffLine[] = [];
    const maxLen = Math.max(m, n);
    let added = 0;
    let removed = 0;
    let unchanged = 0;
    for (let i = 0; i < maxLen; i++) {
      if (i < m && i < n && a[i] === b[i]) {
        lines.push({ kind: 'same', text: a[i], sourceLine: i + 1, outputLine: i + 1 });
        unchanged++;
      } else {
        if (i < m) {
          lines.push({ kind: 'removed', text: a[i], sourceLine: i + 1, outputLine: null });
          removed++;
        }
        if (i < n) {
          lines.push({ kind: 'added', text: b[i], sourceLine: null, outputLine: i + 1 });
          added++;
        }
      }
    }
    return { lines, added, removed, unchanged };
  }

  // Standard DP table for LCS
  const dp: Uint16Array[] = Array.from({ length: m + 1 }, () => new Uint16Array(n + 1));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (a[i] === b[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
  }

  const lines: DiffLine[] = [];
  let i = 0;
  let j = 0;
  let added = 0;
  let removed = 0;
  let unchanged = 0;

  while (i < m && j < n) {
    if (a[i] === b[j]) {
      lines.push({ kind: 'same', text: a[i], sourceLine: i + 1, outputLine: j + 1 });
      unchanged++;
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      lines.push({ kind: 'removed', text: a[i], sourceLine: i + 1, outputLine: null });
      removed++;
      i++;
    } else {
      lines.push({ kind: 'added', text: b[j], sourceLine: null, outputLine: j + 1 });
      added++;
      j++;
    }
  }

  while (i < m) {
    lines.push({ kind: 'removed', text: a[i], sourceLine: i + 1, outputLine: null });
    removed++;
    i++;
  }
  while (j < n) {
    lines.push({ kind: 'added', text: b[j], sourceLine: null, outputLine: j + 1 });
    added++;
    j++;
  }

  return { lines, added, removed, unchanged };
}

/**
 * Formats a DiffResult as a standard unified diff patch string.
 */
export function formatUnifiedPatch(
  sourceName: string,
  outputName: string,
  diff: DiffResult
): string {
  const sourceCount = diff.lines.filter((l) => l.sourceLine !== null).length;
  const outputCount = diff.lines.filter((l) => l.outputLine !== null).length;
  const header = [
    `--- a/${sourceName}`,
    `+++ b/${outputName}`,
    `@@ -${sourceCount > 0 ? 1 : 0},${sourceCount} +${outputCount > 0 ? 1 : 0},${outputCount} @@`,
  ];
  const body = diff.lines.map((line) => {
    const prefix = line.kind === 'added' ? '+' : line.kind === 'removed' ? '-' : ' ';
    return `${prefix}${line.text}`;
  });
  return [...header, ...body].join('\n');
}

