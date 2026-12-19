import type {
  AstEdgeRecord,
  AstNodeRecord,
  FindingReachability,
  ReviewFinding,
  SensitiveDataClass
} from '../types/review.js';

const ENTRYPOINT_FILE_RE = /(?:^|\/)(?:routes?|controllers?|handlers?|api|pages\/api|app\/api|server|worker|cli|bin|index)\b/i;
const PUBLIC_SINK_CATEGORY_RE = /(?:security|auth|finance|migration-drift|env-config)/i;

const DATA_CLASS_RULES: Array<{ dataClass: SensitiveDataClass; label: string; regex: RegExp }> = [
  {
    dataClass: 'PCI',
    label: 'Payment Card / Checkout / Financial Transaction Data',
    regex: /\b(?:card[_-]?number|cvv|cvc|pan|iban|stripe|checkout|payment|billing|invoice|payout|wallet|ledger|amount|refund)\b/i
  },
  {
    dataClass: 'PHI',
    label: 'Protected Health / Medical Record Data',
    regex: /\b(?:patient|diagnosis|medical|prescription|hipaa|ehr|fhir|clinical|blood|health[_-]?record)\b/i
  },
  {
    dataClass: 'CREDENTIAL',
    label: 'Authentication Token / Password / Secret Material',
    regex: /\b(?:password|passwd|secret|api[_-]?key|jwt|bearer|token|session|oauth|private[_-]?key|credential|cookie)\b/i
  },
  {
    dataClass: 'PII',
    label: 'Personally Identifiable Information (PII)',
    regex: /\b(?:email|phone|mobile|ssn|passport|national[_-]?id|dob|birth|address|full[_-]?name|user[_-]?id|customer|profile)\b/i
  }
];

export function classifySensitiveDataForFinding(finding: ReviewFinding): {
  dataClass: SensitiveDataClass;
  reasons: string[];
} {
  const haystack = [
    finding.file,
    finding.symbol ?? '',
    finding.title,
    finding.body,
    finding.evidence ?? '',
    ...(finding.call_path ?? [])
  ].join(' ');

  const matchedReasons: string[] = [];
  let chosen: SensitiveDataClass | null = null;
  for (const rule of DATA_CLASS_RULES) {
    if (rule.regex.test(haystack)) {
      if (!chosen) chosen = rule.dataClass;
      matchedReasons.push(rule.label);
    }
  }
  return {
    dataClass: chosen ?? 'INTERNAL',
    reasons: matchedReasons.length > 0 ? matchedReasons : ['Internal application logic / non-regulated data flow']
  };
}

export function buildDataExposureMap(findings: ReviewFinding[]): {
  byClass: Record<SensitiveDataClass, number>;
  externalSensitiveCount: number;
  entries: Array<{ id: string; title: string; file: string; dataClass: SensitiveDataClass; reachability: string; reasons: string[] }>;
} {
  const byClass: Record<SensitiveDataClass, number> = {
    PII: 0,
    PCI: 0,
    PHI: 0,
    CREDENTIAL: 0,
    INTERNAL: 0
  };
  const entries: Array<{ id: string; title: string; file: string; dataClass: SensitiveDataClass; reachability: string; reasons: string[] }> = [];
  let externalSensitiveCount = 0;

  for (const f of findings) {
    const dc = f.data_class ?? classifySensitiveDataForFinding(f).dataClass;
    const reasons = f.data_classification_reasons ?? classifySensitiveDataForFinding(f).reasons;
    byClass[dc] += 1;
    if (dc !== 'INTERNAL' && f.reachability === 'external_reachable') {
      externalSensitiveCount += 1;
    }
    if (dc !== 'INTERNAL') {
      entries.push({
        id: f.id,
        title: f.title,
        file: f.file,
        dataClass: dc,
        reachability: f.reachability ?? 'isolated_unreachable',
        reasons
      });
    }
  }

  return { byClass, externalSensitiveCount, entries: entries.slice(0, 40) };
}

/**
 * Compute exploit reachability (`external_reachable` | `internal_callable` | `isolated_unreachable`)
 * and shortest AST call-chain path from public/route/CLI entrypoints to each finding.
 */
export function annotateFindingsReachability(
  findings: ReviewFinding[],
  nodes: AstNodeRecord[],
  edges: AstEdgeRecord[]
): ReviewFinding[] {
  const nodesById = new Map<string, AstNodeRecord>();
  const nodesByFile = new Map<string, AstNodeRecord[]>();
  const nodesByName = new Map<string, AstNodeRecord[]>();

  for (const n of nodes) {
    nodesById.set(n.id, n);
    const byF = nodesByFile.get(n.file) ?? [];
    byF.push(n);
    nodesByFile.set(n.file, byF);

    const byN = nodesByName.get(n.name) ?? [];
    byN.push(n);
    nodesByName.set(n.name, byN);
  }

  // Reverse adjacency: callee name / node id -> incoming edges
  const incomingByTargetName = new Map<string, AstEdgeRecord[]>();
  for (const e of edges) {
    const arr = incomingByTargetName.get(e.targetName) ?? [];
    arr.push(e);
    incomingByTargetName.set(e.targetName, arr);
  }

  const isEntryNode = (n: AstNodeRecord): boolean =>
    n.kind === 'route' ||
    ENTRYPOINT_FILE_RE.test(n.file) ||
    /^(?:main|handler|serve|run|cli|GET|POST|PUT|DELETE|PATCH)/i.test(n.name);

  return findings.map((finding) => {
    // 1. Direct route/API entrypoint file hit
    const fileNodes = nodesByFile.get(finding.file) ?? [];
    const containingNode =
      fileNodes.find((n) => finding.line_start >= n.lineStart && finding.line_start <= n.lineEnd) ??
      (finding.symbol ? fileNodes.find((n) => n.name === finding.symbol) : undefined) ??
      fileNodes[0];

    if (containingNode?.kind === 'route' || ENTRYPOINT_FILE_RE.test(finding.file)) {
      const entryLabel = containingNode
        ? `${containingNode.name} (${finding.file}:${finding.line_start})`
        : `${finding.file}:${finding.line_start}`;
      const enrichedBase: ReviewFinding = {
        ...finding,
        reachability: 'external_reachable',
        call_path: [entryLabel]
      };
      const { dataClass, reasons } = classifySensitiveDataForFinding(enrichedBase);
      return {
        ...enrichedBase,
        data_class: dataClass,
        data_classification_reasons: reasons
      };
    }

    // 2. BFS backwards up AST call edges (up to 4 hops) looking for an external entrypoint
    const startNames = new Set<string>();
    if (containingNode?.name) startNames.add(containingNode.name);
    if (finding.symbol) startNames.add(finding.symbol);
    for (const c of finding.blast_radius.direct_callers) {
      const openIdx = c.lastIndexOf('(');
      const closeIdx = c.lastIndexOf(')');
      if (openIdx >= 0 && closeIdx > openIdx + 1) {
        startNames.add(c.slice(openIdx + 1, closeIdx));
      }
    }

    let reachability: FindingReachability = 'isolated_unreachable';
    let callPath: string[] = [`${containingNode?.name ?? finding.symbol ?? 'symbol'} (${finding.file}:${finding.line_start})`];

    if (startNames.size > 0) {
      const visited = new Set<string>();
      const queue: Array<{ name: string; chain: string[] }> = Array.from(startNames).map((name) => ({
        name,
        chain: [
          containingNode
            ? `${containingNode.name} (${finding.file}:${finding.line_start})`
            : `${name} (${finding.file}:${finding.line_start})`
        ]
      }));

      while (queue.length > 0) {
        const cur = queue.shift()!;
        if (cur.chain.length > 4 || visited.has(cur.name)) continue;
        visited.add(cur.name);

        const callers = incomingByTargetName.get(cur.name) ?? [];
        if (callers.length > 0 && reachability === 'isolated_unreachable') {
          reachability = 'internal_callable';
        }

        for (const edge of callers.slice(0, 8)) {
          const srcNode = nodesById.get(edge.sourceNodeId);
          if (!srcNode) continue;
          const label = `${srcNode.name} (${srcNode.file}:${edge.line})`;
          const nextChain = [label, ...cur.chain];

          if (isEntryNode(srcNode)) {
            reachability = 'external_reachable';
            callPath = nextChain;
            queue.length = 0;
            break;
          }

          if (reachability === 'internal_callable' && nextChain.length > callPath.length) {
            callPath = nextChain;
          }

          queue.push({ name: srcNode.name, chain: nextChain });
        }
      }
    }

    // Check impacted dependents when AST edge calls weren't explicit (e.g. default exports/imports)
    if (reachability === 'isolated_unreachable' && finding.blast_radius.direct_callers.length > 0) {
      reachability = finding.blast_radius.direct_callers.some((c) => ENTRYPOINT_FILE_RE.test(c))
        ? 'external_reachable'
        : 'internal_callable';
      callPath = [finding.blast_radius.direct_callers[0]!, ...callPath];
    } else if (
      reachability === 'isolated_unreachable' &&
      finding.blast_radius.impacted_files.some((f) => ENTRYPOINT_FILE_RE.test(f))
    ) {
      reachability = 'external_reachable';
      const entryFile = finding.blast_radius.impacted_files.find((f) => ENTRYPOINT_FILE_RE.test(f))!;
      callPath = [`${entryFile}`, ...callPath];
    } else if (reachability === 'isolated_unreachable' && PUBLIC_SINK_CATEGORY_RE.test(finding.category) && /export\b/i.test(finding.evidence ?? '')) {
      reachability = 'internal_callable';
    }

    const enrichedBase: ReviewFinding = {
      ...finding,
      reachability,
      call_path: callPath
    };
    const { dataClass, reasons } = classifySensitiveDataForFinding(enrichedBase);
    return {
      ...enrichedBase,
      data_class: dataClass,
      data_classification_reasons: reasons
    };
  });
}

/**
 * Layer 1 Call-Graph Reachability Weighting for Dependency CVEs (`osv-scanner` / `CP-CVE-*`):
 * Downgrades CVEs in unused/unimported packages while escalating CISA KEV / reachable imports.
 */
export function annotateDependencyCveReachability(
  findings: ReviewFinding[],
  importedPackages: Set<string>
): ReviewFinding[] {
  const normalized = new Set(Array.from(importedPackages).map((p) => p.toLowerCase()));
  return findings.map((f) => {
    const isDepCve = Boolean(f.cveId || /^CP-OSV-|^CP-CVE-/i.test(f.rule_id || ''));
    if (!isDepCve) return f;
    const pkgMatch = /"([^"@]+)(?:@[^"]+)?"|`([^`@]+)(?:@[^`]+)?`/.exec(`${f.title} ${f.body}`);
    const pkgName = (pkgMatch?.[1] || pkgMatch?.[2] || '').toLowerCase();
    if (!pkgName) return f;

    const isImported = normalized.has(pkgName) || Array.from(normalized).some((imp) => imp.startsWith(`${pkgName}/`));
    if (!isImported && !f.cisaKev) {
      return {
        ...f,
        severity: f.severity === 'critical' ? 'medium' : 'low',
        reachability: 'isolated_unreachable',
        confidence: Math.min(f.confidence, 0.72),
        body: `${f.body}\n\n_Reachability note: \`${pkgName}\` was not directly imported inside scanned source modules (unreachable dependency)._`
      };
    }
    if (isImported && (f.cisaKev || (f.epssScore ?? 0) >= 0.5)) {
      return {
        ...f,
        severity: 'critical',
        reachability: 'external_reachable',
        confidence: Math.max(f.confidence, 0.94)
      };
    }
    return f;
  });
}
