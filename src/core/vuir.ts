/**
 * VUIR — Valdevra Universal Intermediate Representation (v1.0.0)
 * Versioned, serializable, inspectable IR with schema validation and optimization passes.
 * Preserves language semantics rather than forcing lossy universal lowering.
 */

import type { Diagnostic, VuirModule, VuirNode } from './types';

export function countVuirNodes(nodes: VuirNode[]): number {
  let count = 0;
  for (const node of nodes) {
    count += 1;
    if (node.children && node.children.length > 0) {
      count += countVuirNodes(node.children);
    }
  }
  return count;
}

export function validateVuir(module: VuirModule): Diagnostic[] {
  const diagnostics: Diagnostic[] = [];

  if (!module || typeof module !== 'object' || Array.isArray(module)) {
    return [
      {
        code: 'VUIR-002',
        severity: 'error',
        category: 'semantic',
        message: 'VUIR payload must be a JSON object.',
      },
    ];
  }

  if (module.vuirVersion !== '1.0.0') {
    diagnostics.push({
      code: 'VUIR-001',
      severity: 'error',
      category: 'semantic',
      message: `Unsupported VUIR version "${module.vuirVersion}". Expected "1.0.0".`,
    });
  }

  if (!module.sourceFile || !module.language) {
    diagnostics.push({
      code: 'VUIR-002',
      severity: 'error',
      category: 'semantic',
      message: 'VUIR module is missing required sourceFile or language metadata.',
    });
  }

  if (!Array.isArray(module.nodes)) {
    diagnostics.push({
      code: 'VUIR-002',
      severity: 'error',
      category: 'semantic',
      message: 'VUIR module is missing a valid "nodes" array.',
    });
    return diagnostics;
  }

  const seenIds = new Set<string>();
  const walk = (nodes: unknown[], pathPrefix: string) => {
    for (let i = 0; i < nodes.length; i++) {
      const entry = nodes[i];
      const nodePath = `${pathPrefix}[${i}]`;
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        diagnostics.push({
          code: 'VUIR-004',
          severity: 'error',
          category: 'semantic',
          message: `Invalid VUIR node at ${nodePath}: expected a JSON object.`,
        });
        continue;
      }
      const n = entry as Partial<VuirNode>;
      if (typeof n.id !== 'string' || !n.id || typeof n.kind !== 'string' || !n.kind || typeof n.name !== 'string') {
        diagnostics.push({
          code: 'VUIR-004',
          severity: 'error',
          category: 'semantic',
          message: `Invalid VUIR node at ${nodePath}: missing required id, kind, or name string fields.`,
          location: n.location,
        });
        continue;
      }
      if (seenIds.has(n.id)) {
        diagnostics.push({
          code: 'VUIR-003',
          severity: 'warning',
          category: 'semantic',
          message: `Duplicate VUIR node ID detected: ${n.id}.`,
          location: n.location,
        });
      }
      seenIds.add(n.id);
      if (n.children !== undefined) {
        if (!Array.isArray(n.children)) {
          diagnostics.push({
            code: 'VUIR-004',
            severity: 'error',
            category: 'semantic',
            message: `Invalid VUIR node "${n.id}": "children" must be an array when present.`,
            location: n.location,
          });
        } else {
          walk(n.children, `${nodePath}.children`);
        }
      }
    }
  };
  walk(module.nodes, 'nodes');

  return diagnostics;
}

export interface VuirOptimizeResult {
  vuir: VuirModule;
  passes: string[];
  nodesBefore: number;
  nodesAfter: number;
  deadCodeRemoved: number;
  constantsFolded: number;
}

/**
 * Safely optimize a VUIR module without erasing language-specific semantics.
 * Supports:
 *  - Constant arithmetic folding (e.g. "2 + 3" -> "5")
 *  - Dead-code elimination (nodes marked DeadCode or unreachable after Return)
 *  - Duplicate import deduplication
 */
export function optimizeVuir(module: VuirModule): VuirOptimizeResult {
  const nodesBefore = countVuirNodes(module.nodes);
  const passes: string[] = [];
  let deadCodeRemoved = 0;
  let constantsFolded = 0;

  const cloneNodes = (nodes: VuirNode[]): VuirNode[] => {
    const out: VuirNode[] = [];
    const seenImports = new Set<string>();
    let afterReturn = false;

    for (const node of nodes) {
      if (node.kind === 'DeadCode' || afterReturn) {
        deadCodeRemoved += 1;
        continue;
      }

      if (node.kind === 'Import') {
        if (seenImports.has(node.name)) {
          deadCodeRemoved += 1;
          continue;
        }
        seenImports.add(node.name);
      }

      let nextValue = node.value;
      if (typeof nextValue === 'string') {
        const arithMatch = nextValue.trim().match(/^(-?\d+)\s*([+\-*])\s*(-?\d+)$/);
        if (arithMatch) {
          const a = Number(arithMatch[1]);
          const op = arithMatch[2];
          const b = Number(arithMatch[3]);
          const folded = op === '+' ? a + b : op === '-' ? a - b : a * b;
          nextValue = String(folded);
          constantsFolded += 1;
        }
      }

      const nextChildren = node.children ? cloneNodes(node.children) : undefined;
      out.push({
        ...node,
        value: nextValue,
        children: nextChildren,
      });

      if (node.kind === 'Return') {
        afterReturn = true;
      }
    }
    return out;
  };

  const optimizedNodes = cloneNodes(module.nodes);
  if (deadCodeRemoved > 0) passes.push('dead-code-elimination');
  if (constantsFolded > 0) passes.push('constant-folding');
  passes.push('import-dedup');

  const nodesAfter = countVuirNodes(optimizedNodes);

  return {
    vuir: {
      ...module,
      nodes: optimizedNodes,
      metadata: {
        ...module.metadata,
        nodeCount: nodesAfter,
        optimizedPasses: passes,
      },
    },
    passes,
    nodesBefore,
    nodesAfter,
    deadCodeRemoved,
    constantsFolded,
  };
}

export function serializeVuir(module: VuirModule): string {
  return JSON.stringify(module, null, 2);
}

export function deserializeVuir(raw: string): { module?: VuirModule; diagnostics: Diagnostic[] } {
  try {
    const parsed = JSON.parse(raw) as unknown;
    const diagnostics = validateVuir(parsed as VuirModule);
    const hasFatal = diagnostics.some((d) => d.severity === 'error');
    return { module: hasFatal ? undefined : (parsed as VuirModule), diagnostics };
  } catch (err) {
    return {
      diagnostics: [
        {
          code: 'VUIR-PARSE',
          severity: 'error',
          category: 'syntax',
          message: `Failed to deserialize VUIR JSON: ${err instanceof Error ? err.message : String(err)}`,
        },
      ],
    };
  }
}
