import fs from 'node:fs';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';
import type { ScanWorkerOutboundMessage, ScanWorkerPayload } from './scan-worker.js';
import { createAiClientsFromSettings } from './queue-ai.js';
import {
  CodePulseDatabase,
  CodePulseReviewEngine,
  GitAdapter,
  TelemetryManager,
  getFlightRecorder,
  saveMarkdownReport,
  scanMainBranch,
  writeLocalCrashLog,
  type AuditDepth,
  type JobRow,
  type ReviewMode,
  type ReviewOutput,
  type ReviewProgressEvent,
  type ReviewTarget
} from '@codepulse-oss/core';

export interface EnqueueScanInput {
  repoId?: string;
  repoPath?: string;
  target: ReviewTarget;
  mode: ReviewMode;
  auditDepth?: AuditDepth;
  resumeCheckpoint?: boolean;
  executeTests?: boolean;
  baseRef?: string;
  headRef?: string;
  prNumber?: number;
  prScope?: 'auto_incremental' | 'full_pr' | 'single_commit';
  targetCommitSha?: string;
  directoryPath?: string;
  enableExternalSast?: boolean;
  saveMarkdownOnce?: boolean;
  exportDir?: string;
  profileId?: string;
  discoveryProfileId?: string;
  verifierProfileId?: string;
  autofixProfileId?: string;
  prepareRepo?: (ctx: {
    signal: AbortSignal;
    reportProgress: (progress: number, message: string) => void;
  }) => Promise<{
    repoPath: string;
    baseRef?: string;
    headRef?: string;
  }>;
}

export interface QueueEvent {
  type: 'job_created' | 'job_updated' | 'job_completed' | 'job_failed' | 'job_cancelled' | 'progress';
  jobId: string;
  job?: JobRow;
  progressEvent?: ReviewProgressEvent;
}

/**
 * Persistent SQLite-backed concurrent worker queue (default concurrency 4)
 * allowing PR reviews, main-branch audits, docs, and revalidations to run in parallel
 * while supporting blocking `waitForJob()` for closed-loop AI agents.
 */
const ORIGINAL_NATIVE_FETCH = globalThis.fetch;

function resolveScanWorkerScriptPath(): string | null {
  if (process.env.CODEPULSE_DISABLE_SCAN_WORKERS === '1') return null;
  if (process.env.CODEPULSE_SCAN_WORKER_PATH) {
    const explicit = path.resolve(process.env.CODEPULSE_SCAN_WORKER_PATH);
    return fs.existsSync(explicit) ? explicit : null;
  }
  try {
    const candidate = fileURLToPath(new URL('./scan-worker.js', import.meta.url));
    if (fs.existsSync(candidate)) return candidate;
  } catch {
    // Fallback to in-process execution when bundled without separate worker file
  }
  return null;
}

export class JobQueueManager {
  private readonly emitter = new EventEmitter();
  private readonly pendingQueue: Array<{ jobId: string; input: EnqueueScanInput }> = [];
  private readonly activeJobs = new Set<string>();
  private readonly activeJobSignatures = new Map<string, string>();
  private readonly activeJobPrKeys = new Map<string, string>();
  private readonly cancelledJobs = new Set<string>();
  private readonly jobControllers = new Map<string, AbortController>();
  private readonly jobWorkers = new Map<string, Worker>();
  private readonly engine: CodePulseReviewEngine;
  private shuttingDown = false;
  public readonly telemetry: TelemetryManager;

  constructor(
    public readonly db: CodePulseDatabase,
    public concurrency: number = Number(process.env.CODEPULSE_CONCURRENCY ?? 4),
    public readonly appVersion: string = '3.4.1'
  ) {
    this.engine = new CodePulseReviewEngine(db);
    this.telemetry = new TelemetryManager(db);
    // Reconcile any interrupted jobs from a previous crashed/closed session so zombie cards never linger on startup
    this.db.reconcileZombieJobs();
    const savedConc = db.getSetting<number>('queue.concurrency');
    if (typeof savedConc === 'number' && savedConc >= 1 && savedConc <= 16) {
      this.concurrency = savedConc;
    }
    if (
      (this.telemetry.hasCompletedConsent() || process.env.CODEPULSE_HEADLESS === '1') &&
      !process.env.NODE_TEST_CONTEXT &&
      process.env.CODEPULSE_DISABLE_TELEMETRY !== '1'
    ) {
      void this.telemetry.sendHeartbeatOncePerDay(this.appVersion).catch(() => undefined);
    }
  }

  setConcurrency(next: number): number {
    const clamped = Math.max(1, Math.min(16, Math.round(next)));
    this.concurrency = clamped;
    this.db.setSetting('queue.concurrency', clamped);
    this.pumpQueue();
    return clamped;
  }

  clearCompleted(): number {
    const count = this.db.clearCompletedJobs();
    this.emitEvent({ type: 'job_updated', jobId: '' });
    return count;
  }

  subscribe(listener: (ev: QueueEvent) => void): () => void {
    this.emitter.on('event', listener);
    return () => this.emitter.off('event', listener);
  }

  private emitEvent(ev: QueueEvent): void {
    this.emitter.emit('event', ev);
  }

  getActiveCount(): number {
    return this.activeJobs.size;
  }

  getPendingCount(): number {
    return this.pendingQueue.length;
  }

  /**
   * Reconcile any orphan DB rows marked `running` when not tracked in memory `activeJobs`
   * so the Cockpit counter and queue cards never disagree on running job counts.
   */
  reconcileOrphanJobs(): number {
    let fixed = 0;
    const queuedIds = new Set(this.pendingQueue.map((item) => item.jobId));
    for (const j of this.db.listJobs(100)) {
      if (j.status === 'running' && !this.activeJobs.has(j.id)) {
        this.db.updateJobProgress(j.id, {
          status: 'failed',
          currentStep: 'Reconciled interrupted scan',
          errorMessage: 'Interrupted background scan reconciled cleanly.'
        });
        fixed++;
      } else if (j.status === 'queued' && !this.activeJobs.has(j.id) && !queuedIds.has(j.id)) {
        this.db.updateJobProgress(j.id, {
          status: 'cancelled',
          currentStep: 'Cancelled orphan queued job'
        });
        fixed++;
      }
    }
    return fixed;
  }

  hasActiveOrQueuedPrJob(repoId: string, prNumber: number): boolean {
    const prKey = `${repoId}#${prNumber}`;
    for (const activeId of this.activeJobs) {
      if (this.activeJobPrKeys.get(activeId) === prKey) return true;
    }
    return this.pendingQueue.some((item) => item.input.repoId === repoId && item.input.prNumber === prNumber);
  }

  enqueueScan(input: EnqueueScanInput): JobRow {
    const absPath = input.repoPath ? path.resolve(input.repoPath) : '';
    const repo =
      (input.repoId ? this.db.getRepo(input.repoId) : null) ??
      (absPath ? this.db.getRepoByLocalPath(absPath) : null) ??
      (absPath
        ? this.db.upsertRepo({
            name: path.basename(absPath) || 'workspace',
            localPath: absPath
          })
        : null);
    if (!repo) {
      throw new Error('Repository record or local repoPath is required to enqueue scan.');
    }

    // Deduplicate identical active/pending jobs ONLY when repo, target, prNumber, mode, scope, and AI model signature match
    // (allows comparing multiple AI models on the exact same PR/repo in parallel!)
    const targetPr = input.prNumber ?? null;
    const aiSig = [
      input.profileId ?? '',
      input.discoveryProfileId ?? '',
      input.verifierProfileId ?? '',
      input.autofixProfileId ?? '',
      input.prScope ?? '',
      input.targetCommitSha ?? ''
    ].join('|');
    const jobSignature = [repo.id, input.target, targetPr ?? '', input.mode, input.directoryPath ?? '', aiSig].join('::');

    for (const activeId of this.activeJobs) {
      if (this.activeJobSignatures.get(activeId) === jobSignature) {
        const existing = this.db.getJob(activeId);
        if (existing) return existing;
      }
    }
    const pendingDup = this.pendingQueue.find((item) => {
      const pSig = [
        item.input.repoId ?? '',
        item.input.target,
        item.input.prNumber ?? '',
        item.input.mode,
        item.input.directoryPath ?? '',
        [
          item.input.profileId ?? '',
          item.input.discoveryProfileId ?? '',
          item.input.verifierProfileId ?? '',
          item.input.autofixProfileId ?? '',
          item.input.prScope ?? '',
          item.input.targetCommitSha ?? ''
        ].join('|')
      ].join('::');
      return pSig === jobSignature;
    });
    if (pendingDup) {
      const existingPending = this.db.getJob(pendingDup.jobId);
      if (existingPending) return existingPending;
    }

    const job = this.db.createJob({
      repoId: repo.id,
      target: input.target,
      mode: input.mode,
      baseRef: input.baseRef,
      headRef: input.headRef,
      prNumber: input.prNumber
    });
    this.activeJobSignatures.set(job.id, jobSignature);
    if (input.prNumber) {
      this.activeJobPrKeys.set(job.id, `${repo.id}#${input.prNumber}`);
    }

    this.emitEvent({ type: 'job_created', jobId: job.id, job });
    this.pendingQueue.push({
      jobId: job.id,
      input: { ...input, repoId: repo.id, ...(absPath ? { repoPath: absPath } : {}) }
    });
    this.pumpQueue();
    return job;
  }

  cancelJob(jobId: string): JobRow | null {
    this.cancelledJobs.add(jobId);
    const ctrl = this.jobControllers.get(jobId);
    if (ctrl && !ctrl.signal.aborted) {
      ctrl.abort();
    }
    const worker = this.jobWorkers.get(jobId);
    if (worker) {
      try {
        worker.postMessage({ type: 'abort' });
      } catch {
        // Ignore postMessage on closing worker
      }
      const watchdog = setTimeout(() => {
        const w = this.jobWorkers.get(jobId);
        if (w) {
          this.jobWorkers.delete(jobId);
          void w.terminate().catch(() => undefined);
        }
      }, 1200);
      watchdog.unref?.();
    }
    const idx = this.pendingQueue.findIndex((item) => item.jobId === jobId);
    if (idx >= 0) {
      this.pendingQueue.splice(idx, 1);
    }
    const freedActive = this.activeJobs.delete(jobId);
    this.activeJobSignatures.delete(jobId);
    this.activeJobPrKeys.delete(jobId);
    const updated = this.db.updateJobProgress(jobId, {
      status: 'cancelled',
      currentStep: 'Cancelled by user'
    });
    if (updated) {
      this.emitEvent({ type: 'job_cancelled', jobId, job: updated });
    }
    if (freedActive && !this.shuttingDown) {
      this.pumpQueue();
    }
    return updated;
  }

  /**
   * Cancel and tear down all queued/active jobs and worker threads belonging to a specific repository.
   */
  async cancelJobsForRepo(repoId: string, waitMs = 600): Promise<number> {
    const targetJobIds = new Set<string>();
    for (const pending of this.pendingQueue) {
      if (pending.input.repoId === repoId) targetJobIds.add(pending.jobId);
    }
    for (const jobId of this.activeJobs) {
      const job = this.db.getJob(jobId);
      if (job?.repoId === repoId) targetJobIds.add(jobId);
    }
    for (const job of this.db.listJobs(100)) {
      if (job.repoId === repoId && (job.status === 'queued' || job.status === 'running')) {
        targetJobIds.add(job.id);
      }
    }

    const activeWorkers: Worker[] = [];
    for (const jobId of targetJobIds) {
      const w = this.jobWorkers.get(jobId);
      if (w) activeWorkers.push(w);
      this.cancelJob(jobId);
    }

    if (activeWorkers.length > 0) {
      await Promise.race([
        Promise.allSettled(activeWorkers.map((w) => w.terminate().catch(() => undefined))),
        new Promise<void>((r) => setTimeout(r, waitMs))
      ]);
    }
    return targetJobIds.size;
  }

  getActiveRepoIds(): Set<string> {
    const repoIds = new Set<string>();
    for (const pending of this.pendingQueue) {
      if (pending.input.repoId) repoIds.add(pending.input.repoId);
    }
    for (const jobId of this.activeJobs) {
      const job = this.db.getJob(jobId);
      if (job?.repoId) repoIds.add(job.repoId);
    }
    return repoIds;
  }

  getActiveRepoPaths(): string[] {
    const paths: string[] = [];
    for (const pending of this.pendingQueue) {
      if (pending.input.repoPath) paths.push(path.resolve(pending.input.repoPath));
    }
    for (const repoId of this.getActiveRepoIds()) {
      const repo = this.db.getRepo(repoId);
      if (repo?.localPath) paths.push(path.resolve(repo.localPath));
    }
    return paths;
  }

  /**
   * Cancel all queued/running jobs and terminate active worker threads without permanently stopping the queue.
   */
  async cancelAllJobs(waitMs = 1500): Promise<number> {
    const targetJobIds = new Set<string>();
    for (const pending of this.pendingQueue) {
      targetJobIds.add(pending.jobId);
    }
    for (const jobId of this.activeJobs) {
      targetJobIds.add(jobId);
    }
    for (const jobId of this.jobWorkers.keys()) {
      targetJobIds.add(jobId);
    }
    for (const job of this.db.listJobs(200)) {
      if (job.status === 'queued' || job.status === 'running') {
        targetJobIds.add(job.id);
      }
    }

    const activeWorkers: Worker[] = [];
    for (const jobId of targetJobIds) {
      const w = this.jobWorkers.get(jobId);
      if (w) activeWorkers.push(w);
      this.cancelJob(jobId);
    }

    if (activeWorkers.length > 0) {
      await Promise.race([
        Promise.allSettled(activeWorkers.map((w) => w.terminate().catch(() => undefined))),
        new Promise<void>((r) => setTimeout(r, waitMs))
      ]);
      await Promise.allSettled(activeWorkers.map((w) => w.terminate().catch(() => undefined)));
      this.jobWorkers.clear();
    }
    return targetJobIds.size;
  }

  /**
   * Gracefully abort and terminate all active/queued scan workers before closing SQLite.
   */
  async shutdown(waitMs = 1500): Promise<void> {
    this.shuttingDown = true;
    const queuedCopy = this.pendingQueue.splice(0, this.pendingQueue.length);
    for (const q of queuedCopy) {
      this.cancelledJobs.add(q.jobId);
      this.activeJobSignatures.delete(q.jobId);
      this.activeJobPrKeys.delete(q.jobId);
      try {
        this.db.updateJobProgress(q.jobId, { status: 'cancelled', currentStep: 'Cancelled on shutdown' });
      } catch {
        // DB may already be closing
      }
    }

    const workers = Array.from(this.jobWorkers.entries());
    for (const [jobId, ctrl] of this.jobControllers.entries()) {
      this.cancelledJobs.add(jobId);
      if (!ctrl.signal.aborted) ctrl.abort();
    }
    for (const [, worker] of workers) {
      try {
        worker.postMessage({ type: 'abort' });
      } catch {
        // Ignore already-closed worker port
      }
    }

    if (workers.length > 0) {
      await Promise.race([
        new Promise<void>((r) => setTimeout(r, Math.min(350, waitMs))),
        Promise.allSettled(workers.map(([, w]) => w.terminate().catch(() => undefined)))
      ]);
      await Promise.allSettled(workers.map(([, w]) => w.terminate().catch(() => undefined)));
    }

    this.jobWorkers.clear();
    this.jobControllers.clear();
    this.activeJobs.clear();
    this.activeJobSignatures.clear();
    this.activeJobPrKeys.clear();
  }

  /**
   * Event-driven blocking wait for a scan job to complete, fail, or be cancelled.
   */
  waitForJob(jobId: string, timeoutMs = 180_000): Promise<JobRow> {
    const current = this.db.getJob(jobId);
    if (!current) {
      return Promise.reject(new Error(`Job not found: ${jobId}`));
    }
    if (current.status === 'completed' || current.status === 'failed' || current.status === 'cancelled') {
      return Promise.resolve(current);
    }

    return new Promise((resolve, reject) => {
      let timer: NodeJS.Timeout | null = null;
      const unsub = this.subscribe((ev) => {
        if (ev.jobId !== jobId) return;
        const job = ev.job ?? this.db.getJob(jobId);
        if (!job) return;
        if (job.status === 'completed' || job.status === 'failed' || job.status === 'cancelled') {
          if (timer) clearTimeout(timer);
          unsub();
          resolve(job);
        }
      });

      timer = setTimeout(() => {
        unsub();
        reject(new Error(`Timed out waiting for job ${jobId} after ${timeoutMs}ms`));
      }, timeoutMs);
    });
  }

  private pumpQueue(): void {
    const limit = Math.max(1, this.concurrency);
    while (this.activeJobs.size < limit && this.pendingQueue.length > 0) {
      const next = this.pendingQueue.shift()!;
      if (this.cancelledJobs.has(next.jobId)) continue;
      this.activeJobs.add(next.jobId);
      void this.executeJob(next.jobId, next.input).finally(() => {
        this.activeJobs.delete(next.jobId);
        this.pumpQueue();
      });
    }
  }

  private async executeJob(jobId: string, input: EnqueueScanInput): Promise<void> {
    const repoId = input.repoId!;
    const startMs = performance.now();
    const controller = new AbortController();
    this.jobControllers.set(jobId, controller);
    try {
      if (this.cancelledJobs.has(jobId)) {
        controller.abort();
        return;
      }

      const aiClients = createAiClientsFromSettings(this.db, input);
      const aiClient = aiClients.primary;
      const modelBadge = `${aiClients.byStage.discovery.config.provider}/${aiClients.byStage.discovery.config.model}`;
      const verifierBadge = `${aiClients.byStage.verifier.config.provider}/${aiClients.byStage.verifier.config.model}`;

      const started = this.db.updateJobProgress(jobId, {
        status: 'running',
        progress: 2,
        currentStep: input.prepareRepo
          ? `[${modelBadge}] Preparing repository clone & refs...`
          : `[${modelBadge}] Starting CodePulse pipeline...`
      });
      if (started) this.emitEvent({ type: 'job_updated', jobId, job: started });

      let effectiveRepoPath = input.repoPath ? path.resolve(input.repoPath) : '';
      let effectiveBaseRef = input.baseRef;
      let effectiveHeadRef = input.headRef;

      if (input.prepareRepo) {
        const prep = await input.prepareRepo({
          signal: controller.signal,
          reportProgress: (progress, message) => {
            if (controller.signal.aborted || this.cancelledJobs.has(jobId)) return;
            const j = this.db.updateJobProgress(jobId, { progress, currentStep: message });
            if (j) {
              this.emitEvent({
                type: 'progress',
                jobId,
                job: j,
                progressEvent: {
                  timestamp: new Date().toISOString(),
                  jobId,
                  lane: 'git',
                  stage: 'clone',
                  progress,
                  message
                }
              });
            }
          }
        });
        if (this.cancelledJobs.has(jobId) || controller.signal.aborted) return;
        effectiveRepoPath = path.resolve(prep.repoPath);
        if (prep.baseRef !== undefined) effectiveBaseRef = prep.baseRef;
        if (prep.headRef !== undefined) effectiveHeadRef = prep.headRef;
      }

      if (!effectiveRepoPath) {
        throw new Error('Repository path could not be resolved before running scan.');
      }

      const explicitUserCap = this.db.getSetting<number>('ai.maxTokensPerJob');
      const enableOsv = this.db.getSetting<boolean>('scan.enableOsv', true) !== false;
      const enableRadar = this.db.getSetting<boolean>('scan.enableRadar', true) !== false;
      const includeSeoGeo = this.db.getSetting<boolean>('scan.includeSeoGeo', true) !== false;
      let output: ReviewOutput;
      let tokensUsed = 0;
      let costUsd = 0;

      const workerScript =
        this.db.dbPath !== ':memory:' && globalThis.fetch === ORIGINAL_NATIVE_FETCH
          ? resolveScanWorkerScriptPath()
          : null;

      if (workerScript) {
        const workerRes = await new Promise<{
          output: ReviewOutput;
          tokensUsed: number;
          costUsd: number;
        }>((resolve, reject) => {
          const payload: ScanWorkerPayload = {
            dbPath: this.db.dbPath,
            jobId,
            repoId,
            effectiveRepoPath,
            target: input.target,
            mode: input.mode,
            auditDepth: input.auditDepth,
            resumeCheckpoint: input.resumeCheckpoint,
            executeTests: input.executeTests,
            baseRef: effectiveBaseRef,
            headRef: effectiveHeadRef,
            prNumber: input.prNumber,
            prScope: input.prScope,
            targetCommitSha: input.targetCommitSha,
            directoryPath: input.directoryPath,
            enableExternalSast: input.enableExternalSast,
            ...(typeof explicitUserCap === 'number' && explicitUserCap > 0 ? { explicitUserCap } : {}),
            enableOsv,
            enableRadar,
            includeSeoGeo,
            profileId: input.profileId,
            discoveryProfileId: input.discoveryProfileId,
            verifierProfileId: input.verifierProfileId,
            autofixProfileId: input.autofixProfileId
          };
          const worker = new Worker(workerScript, { workerData: payload });
          this.jobWorkers.set(jobId, worker);
          let settled = false;

          const finishErr = (err: Error) => {
            if (settled) return;
            settled = true;
            this.jobWorkers.delete(jobId);
            void worker.terminate().catch(() => undefined);
            reject(err);
          };

          worker.on('message', (raw: ScanWorkerOutboundMessage) => {
            if (!raw || typeof raw !== 'object') return;
            if (raw.type === 'flight') {
              const e = raw.entry;
              if (e && e.event && e.source) {
                getFlightRecorder().record({
                  ts: e.ts,
                  level: e.level,
                  source: e.source,
                  event: e.event,
                  message: e.message,
                  detail: e.detail,
                  durationMs: e.durationMs,
                  statusCode: e.statusCode
                });
              }
              return;
            }
            if (raw.type === 'progress') {
              if (controller.signal.aborted || this.cancelledJobs.has(jobId)) return;
              const j = this.db.updateJobProgress(jobId, {
                progress: raw.progressEvent.progress,
                currentStep: raw.progressEvent.message
              });
              this.emitEvent({
                type: 'progress',
                jobId,
                job: j ?? undefined,
                progressEvent: { ...raw.progressEvent, jobId }
              });
            } else if (raw.type === 'done') {
              if (settled) return;
              settled = true;
              this.jobWorkers.delete(jobId);
              void worker.terminate().catch(() => undefined);
              resolve({
                output: raw.output,
                tokensUsed: raw.tokensUsed,
                costUsd: raw.costUsd
              });
            } else if (raw.type === 'error') {
              const e = new Error(raw.message);
              e.name = raw.name || 'Error';
              finishErr(e);
            }
          });
          worker.on('error', (err) => finishErr(err));
          worker.on('exit', (code) => {
            if (settled) return;
            if (this.cancelledJobs.has(jobId) || controller.signal.aborted) {
              finishErr(new DOMException('Scan cancelled', 'AbortError'));
            } else if (code !== 0) {
              finishErr(new Error(`Scan worker exited with code ${code}`));
            }
          });
        });
        output = workerRes.output;
        tokensUsed = workerRes.tokensUsed;
        costUsd = workerRes.costUsd;
      } else if (input.target === 'main_full') {
        const res = await scanMainBranch(this.db, {
          repoId,
          repoPath: effectiveRepoPath,
          jobId,
          mode: input.mode,
          auditDepth: input.auditDepth,
          resumeCheckpoint: input.resumeCheckpoint,
          executeTests: input.executeTests,
          enableExternalSast: input.enableExternalSast,
          enableOsv,
          enableRadar,
          includeSeoGeo,
          ...(typeof explicitUserCap === 'number' && explicitUserCap > 0 ? { explicitUserCap } : {}),
          aiClient,
          aiClientsByStage: aiClients.byStage,
          signal: controller.signal,
          onProgress: (progress, message) => {
            if (controller.signal.aborted || this.cancelledJobs.has(jobId)) return;
            const j = this.db.updateJobProgress(jobId, { progress, currentStep: message });
            if (j) {
              this.emitEvent({
                type: 'progress',
                jobId,
                job: j,
                progressEvent: {
                  timestamp: new Date().toISOString(),
                  jobId,
                  lane: 'main',
                  stage: '7-stage',
                  progress,
                  message
                }
              });
            }
          }
        });
        output = res.output;
      } else {
        output = await this.engine.runReview({
          repoId,
          repoPath: effectiveRepoPath,
          target: input.target,
          mode: input.mode,
          auditDepth: input.auditDepth,
          executeTests: input.executeTests,
          baseRef: effectiveBaseRef,
          headRef: effectiveHeadRef,
          prNumber: input.prNumber,
          prScope: input.prScope,
          targetCommitSha: input.targetCommitSha,
          directoryPath: input.directoryPath,
          enableExternalSast: input.enableExternalSast,
          enableOsv,
          ...(typeof explicitUserCap === 'number' && explicitUserCap > 0 ? { explicitUserCap } : {}),
          aiClient,
          aiClientsByStage: aiClients.byStage,
          signal: controller.signal,
          onEvent: (progressEvent) => {
            if (controller.signal.aborted || this.cancelledJobs.has(jobId)) return;
            const j = this.db.updateJobProgress(jobId, {
              progress: progressEvent.progress,
              currentStep: progressEvent.message
            });
            this.emitEvent({
              type: 'progress',
              jobId,
              job: j ?? undefined,
              progressEvent: { ...progressEvent, jobId }
            });
          }
        });
      }

      if (this.cancelledJobs.has(jobId) || controller.signal.aborted) return;

      if (output.pipelineMetrics) {
        output.pipelineMetrics.discoveryModel = output.pipelineMetrics.discoveryModel || modelBadge;
        output.pipelineMetrics.verifierModel = output.pipelineMetrics.verifierModel || verifierBadge;
      }

      await this.db.saveFindingsAsync(jobId, repoId, output.findings);
      this.db.recordPulseScore({
        repoId,
        jobId,
        findings: output.findings
      });

      if (input.prNumber) {
        const gitForCp = new GitAdapter(effectiveRepoPath);
        const resolvedHeadSha =
          input.prScope === 'single_commit' && input.targetCommitSha
            ? input.targetCommitSha
            : await gitForCp.resolveCommitSha(effectiveHeadRef || 'HEAD');
        if (resolvedHeadSha) {
          this.db.upsertPrReviewCheckpoint({
            repoId,
            prNumber: input.prNumber,
            baseRef: effectiveBaseRef || 'main',
            ...(input.prScope === 'single_commit'
              ? { additionalReviewedCommits: [resolvedHeadSha] }
              : {
                  lastReviewedHeadSha: resolvedHeadSha,
                  lastReviewedJobId: jobId
                })
          });
        }
      }
      if (!workerScript) {
        tokensUsed = aiClient.budgeter.getUsedTokens();
        costUsd = aiClient.budgeter.estimateCostUsd(aiClient.config.model);
      }

      // Optional automated or one-shot Markdown persistence
      const outputRule = this.db.getOutputRuleForRepo(repoId);
      const shouldSaveMd = input.saveMarkdownOnce || Boolean(outputRule?.autoSave);
      if (shouldSaveMd) {
        const git = new GitAdapter(effectiveRepoPath);
        const branch = (await git.isGitRepo()) ? await git.getCurrentBranch() : 'local';
        const repo = this.db.getRepo(repoId);
        const rawExportRoot =
          input.exportDir ??
          outputRule?.exportDir ??
          process.env.CODEPULSE_EXPORT_ROOT ??
          path.join(effectiveRepoPath, 'reports');
        const exportRoot = path.isAbsolute(rawExportRoot)
          ? rawExportRoot
          : path.resolve(effectiveRepoPath, rawExportRoot);
        await saveMarkdownReport({
          exportRoot,
          filenameTemplate: outputRule?.filenameTemplate ?? '{repo}-{branch}-{date}-{mode}.md',
          output,
          context: {
            repoName: repo?.name ?? path.basename(effectiveRepoPath),
            branch,
            prNumber: input.prNumber,
            mode: input.mode,
            target: input.target
          }
        });
      }

      const aiZeroWarning =
        output.pipelineMetrics?.lastAiError &&
        output.pipelineMetrics.totalEligibleFiles > 0 &&
        output.pipelineMetrics.filesAuditedByAi === 0
          ? `Completed with AI Warning: ${output.pipelineMetrics.lastAiError.slice(0, 140)}`
          : 'Completed';
      const completed = this.db.updateJobProgress(jobId, {
        status: 'completed',
        progress: 100,
        currentStep: aiZeroWarning,
        verdict: output.verdict,
        mergeGatePassed: output.merge_gate.passed,
        summary: output.summary,
        result: output,
        tokensUsed,
        estimatedCostUsd: costUsd
      });
      if (completed) {
        this.emitEvent({ type: 'job_completed', jobId, job: completed });
        void this.telemetry
          .recordAndFlush({
            eventType: 'scan_completed',
            appVersion: this.appVersion,
            aiProvider: aiClient.config.provider,
            scanTarget: input.target,
            scanMode: input.mode,
            output,
            durationMs: performance.now() - startMs
          })
          .catch(() => undefined);
      }
    } catch (err) {
      if (this.cancelledJobs.has(jobId) || (err as Error).name === 'AbortError') {
        return;
      }
      const failed = this.db.updateJobProgress(jobId, {
        status: 'failed',
        currentStep: 'Failed',
        errorMessage: (err as Error).message
      });
      void writeLocalCrashLog({ component: 'scan-queue', error: err, detail: `mode=${input.mode} target=${input.target}` }).catch(() => undefined);
      if (failed) {
        this.emitEvent({ type: 'job_failed', jobId, job: failed });
        void this.telemetry
          .recordAndFlush({
            eventType: 'scan_failed',
            appVersion: this.appVersion,
            scanTarget: input.target,
            scanMode: input.mode,
            errorCode: 'SCAN_FAILED',
            durationMs: performance.now() - startMs
          })
          .catch(() => undefined);
      }
    } finally {
      this.jobWorkers.delete(jobId);
      this.jobControllers.delete(jobId);
      this.activeJobSignatures.delete(jobId);
      this.activeJobPrKeys.delete(jobId);
    }
  }
}
