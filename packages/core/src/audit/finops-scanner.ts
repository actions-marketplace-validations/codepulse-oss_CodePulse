import crypto from 'node:crypto';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import jmespath from 'jmespath';
import YAML from 'yaml';
import { mapSeverityToTier, type FindingSeverity, type ReviewFinding } from '../types/review.js';
import { resolveSafeDirectory, safeResolveInside, toPosixPath } from '../utils/platform.js';

export interface FinOpsFindingSummary {
  findings: ReviewFinding[];
  estimatedMonthlyDeltaUsd: number;
  itemsScanned: number;
}

interface PricingCatalog {
  ratesMonthlyUsd: Record<string, number>;
}

const DEFAULT_PRICING: PricingCatalog = {
  ratesMonthlyUsd: {
    aws_nat_gateway: 32.85,
    aws_alb: 16.43,
    aws_gpu_instance_g4dn: 384,
    aws_gpu_instance_p4d: 23900,
    aws_rds_xlarge_multi_az: 520,
    k8s_nvidia_gpu_pod: 420,
    k8s_loadbalancer_service: 18,
    bigquery_full_scan_tb: 5
  }
};

function loadPricingCatalog(): PricingCatalog {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.join(__dirname, 'finops-pricing.json'),
    path.resolve(process.cwd(), 'packages/core/src/audit/finops-pricing.json')
  ];
  for (const p of candidates) {
    try {
      if (fsSync.existsSync(p)) {
        return JSON.parse(fsSync.readFileSync(p, 'utf8')) as PricingCatalog;
      }
    } catch {
      // fallback
    }
  }
  return DEFAULT_PRICING;
}

function addFinOpsHit(
  findings: ReviewFinding[],
  seen: Set<string>,
  opts: {
    ruleId: string;
    severity: FindingSeverity;
    file: string;
    line: number;
    monthlyUsd: number;
    title: string;
    body: string;
    recommendation: string;
  }
): number {
  const key = `${opts.ruleId}:${opts.file}:${opts.line}`;
  if (seen.has(key)) return 0;
  seen.add(key);
  findings.push({
    id: `fin-${crypto.createHash('sha1').update(key).digest('hex').slice(0, 10)}`,
    severity: opts.severity,
    tier: mapSeverityToTier(opts.severity),
    confidence: 0.9,
    category: 'reliability',
    title: `[FinOps] ${opts.title} (~$${opts.monthlyUsd.toFixed(0)}/mo est.)`,
    body: `${opts.body}\n\nEstimated monthly cloud spend delta: **~$${opts.monthlyUsd.toFixed(2)}/month**.`,
    file: opts.file,
    line_start: opts.line,
    line_end: opts.line,
    source: 'sast',
    rule_id: opts.ruleId,
    compliance_tags: ['FINOPS', 'CLOUD-COST'],
    blast_radius: {
      risk_score: opts.severity === 'high' ? 72 : 45,
      direct_callers: [],
      affected_tests: [],
      impacted_files: [opts.file]
    },
    recommendation: opts.recommendation,
    status: 'open'
  });
  return opts.monthlyUsd;
}

/**
 * Audit Terraform HCL, Kubernetes manifests (`jmespath`), Serverless configs, and SQL
 * for high-burn cloud cost anti-patterns using curated offline pricing data (`B13`).
 */
export async function runFinOpsAudit(options: {
  repoPath: string;
  files: string[];
}): Promise<FinOpsFindingSummary> {
  const safeRoot = resolveSafeDirectory(options.repoPath);
  const pricing = loadPricingCatalog().ratesMonthlyUsd;
  const findings: ReviewFinding[] = [];
  const seen = new Set<string>();
  let estimatedMonthlyDeltaUsd = 0;
  let itemsScanned = 0;

  for (const rel of options.files) {
    const posix = toPosixPath(rel);
    const ext = path.posix.extname(posix).toLowerCase();
    const isTf = ext === '.tf' || posix.endsWith('.tf.json');
    const isK8s = ext === '.yaml' || ext === '.yml';
    const isSqlOrCode = ext === '.sql' || ext === '.ts' || ext === '.js' || ext === '.py';
    if (!isTf && !isK8s && !isSqlOrCode) continue;

    let content = '';
    try {
      const abs = safeResolveInside(safeRoot, posix);
      const st = await fs.stat(abs);
      if (!st.isFile() || st.size > 400_000) continue;
      content = await fs.readFile(abs, 'utf8');
    } catch {
      continue;
    }

    itemsScanned++;
    const lines = content.split(/\r?\n/);

    if (isTf) {
      lines.forEach((line, idx) => {
        if (/resource\s+"aws_nat_gateway"/i.test(line)) {
          estimatedMonthlyDeltaUsd += addFinOpsHit(findings, seen, {
            ruleId: 'CP-FINOPS-NAT-GW',
            severity: 'medium',
            file: posix,
            line: idx + 1,
            monthlyUsd: pricing.aws_nat_gateway ?? 32.85,
            title: 'Managed AWS NAT Gateway provisioned without S3/DynamoDB VPC Gateway Endpoints',
            body: 'Each NAT Gateway accrues ~$32.85/mo base charge plus $0.045/GB egress when traffic could use free VPC Gateway Endpoints.',
            recommendation: 'Add `aws_vpc_endpoint` (`service_name = "com.amazonaws.<region>.s3"`) or consolidate single-AZ NAT in non-prod.'
          });
        }
        if (/instance_type\s*=\s*"(?:p4d|p3|g5|g4dn)\.[^"]+"/i.test(line)) {
          const isHeavy = /p4d|p3/i.test(line);
          estimatedMonthlyDeltaUsd += addFinOpsHit(findings, seen, {
            ruleId: 'CP-FINOPS-GPU-NODE',
            severity: 'high',
            file: posix,
            line: idx + 1,
            monthlyUsd: isHeavy ? (pricing.aws_gpu_instance_p4d ?? 23900) : (pricing.aws_gpu_instance_g4dn ?? 384),
            title: 'Always-on GPU compute instance declared without spot/scale-to-zero guard',
            body: 'Unbounded GPU instances generate massive continuous hourly burn when left idle outside inference bursts.',
            recommendation: 'Enable autoscaling min_size = 0, spot capacity providers, or scheduled shutdown outside active hours.'
          });
        }
        if (/resource\s+"aws_s3_bucket"/i.test(line) && !/aws_s3_bucket_lifecycle_configuration/i.test(content)) {
          estimatedMonthlyDeltaUsd += addFinOpsHit(findings, seen, {
            ruleId: 'CP-FINOPS-S3-LIFECYCLE',
            severity: 'low',
            file: posix,
            line: idx + 1,
            monthlyUsd: 25,
            title: 'S3 bucket missing lifecycle transition / expiration policy',
            body: 'Buckets without `aws_s3_bucket_lifecycle_configuration` accumulate orphaned multipart uploads and Standard-tier logs indefinitely.',
            recommendation: 'Attach `aws_s3_bucket_lifecycle_configuration` with `abort_incomplete_multipart_upload` and Intelligent-Tiering.'
          });
        }
      });
    }

    if (isK8s) {
      try {
        const docs = YAML.parseAllDocuments(content);
        for (const doc of docs) {
          const obj = doc.toJSON() as Record<string, unknown> | null;
          if (!obj || typeof obj !== 'object') continue;
          const kind = jmespath.search(obj, 'kind') as string | null;
          if (kind === 'Deployment' || kind === 'StatefulSet') {
            const containers = (jmespath.search(obj, 'spec.template.spec.containers') as Array<Record<string, unknown>> | null) ?? [];
            const replicas = Number(jmespath.search(obj, 'spec.replicas') ?? 1) || 1;
            for (const c of containers) {
              const gpuLimit =
                jmespath.search(c, 'resources.limits."nvidia.com/gpu"') ??
                jmespath.search(c, 'resources.requests."nvidia.com/gpu"');
              if (gpuLimit) {
                const count = Math.max(1, Number(gpuLimit) || 1) * replicas;
                estimatedMonthlyDeltaUsd += addFinOpsHit(findings, seen, {
                  ruleId: 'CP-FINOPS-K8S-GPU',
                  severity: 'high',
                  file: posix,
                  line: 1,
                  monthlyUsd: count * (pricing.k8s_nvidia_gpu_pod ?? 420),
                  title: `Kubernetes workload reserves ${count} GPU(s) continuously`,
                  body: `Deployment \`${String(jmespath.search(obj, 'metadata.name') || 'workload')}\` requests \`nvidia.com/gpu\` across ${replicas} replica(s) without KEDA/HPA scale-to-zero.`,
                  recommendation: 'Gate GPU nodepools behind Karpenter/KEDA scale-to-zero or time-sliced fractional GPUs.'
                });
              }
              const hasLimits = Boolean(jmespath.search(c, 'resources.limits.memory') || jmespath.search(c, 'resources.limits.cpu'));
              if (!hasLimits) {
                addFinOpsHit(findings, seen, {
                  ruleId: 'CP-FINOPS-K8S-NO-LIMITS',
                  severity: 'medium',
                  file: posix,
                  line: 1,
                  monthlyUsd: 15 * replicas,
                  title: 'Kubernetes container omits CPU/memory resource limits',
                  body: 'Unbounded pods force over-provisioned cluster autoscaling and noisy-neighbor OOM evictions.',
                  recommendation: 'Declare explicit `resources.requests` and `resources.limits` for CPU and memory.'
                });
              }
            }
          }
        }
      } catch {
        // Ignore multi-doc Helm templates with Jinja/Go delimiters cleanly
      }
    }

    if (isSqlOrCode && /(?:bigquery|@google-cloud\/bigquery|snowflake|athena)/i.test(content)) {
      lines.forEach((line, idx) => {
        if (/\bSELECT\s+\*\s+FROM\b/i.test(line) && !/\bLIMIT\b/i.test(line)) {
          estimatedMonthlyDeltaUsd += addFinOpsHit(findings, seen, {
            ruleId: 'CP-FINOPS-WAREHOUSE-SELECT-STAR',
            severity: 'high',
            file: posix,
            line: idx + 1,
            monthlyUsd: (pricing.bigquery_full_scan_tb ?? 5) * 12,
            title: 'Unbounded `SELECT *` on columnar cloud data warehouse query',
            body: 'Columnar warehouses bill per byte scanned across all columns; `SELECT *` without projection or partition filters triggers full table scans.',
            recommendation: 'Select explicit required columns and enforce partition filter predicates.'
          });
        }
      });
    }
  }

  return {
    findings,
    estimatedMonthlyDeltaUsd: Number(estimatedMonthlyDeltaUsd.toFixed(2)),
    itemsScanned
  };
}
