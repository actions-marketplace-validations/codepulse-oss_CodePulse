import { Webhooks } from '@octokit/webhooks';
import type { Octokit } from '@octokit/rest';
import type { CodePulseDatabase, PrRuleFeedbackSignal } from '@codepulse-oss/core';
import { parsePrCommentCommand, type ParsedPrCommand } from './commands.js';
import { parseFinishingTouchesSelections, type FinishingTouchAction } from './finishing-touches.js';
import { getForgeProvider } from './providers/registry.js';
import type {
  ForgeGateStatus,
  ForgeInlineFinding,
  ForgeRepoRef,
  GitForgeConfig,
  GitForgeId
} from './providers/types.js';

export interface PrEventTrigger {
  type: 'pull_request' | 'pr_comment' | 'pr_review_comment' | 'pr_finishing_touches';
  provider?: GitForgeId;
  owner: string;
  repo: string;
  project?: string;
  prNumber: number;
  headSha: string;
  previousHeadSha?: string;
  isSynchronize?: boolean;
  baseRef: string;
  headRef: string;
  prTitle?: string;
  installationId?: number;
  command?: ParsedPrCommand;
  finishingTouches?: FinishingTouchAction[];
  commentId?: number;
  commentAuthor?: string;
  commentAuthorAssociation?: string;
  commentFile?: string;
  commentLine?: number;
}

export function extractRuleIdFromCommentBody(body: string): string | null {
  const ruleMatch = /Rule:\s*`([^`]+)`/i.exec(body);
  if (ruleMatch?.[1]) return ruleMatch[1].trim();
  const cpMatch = /\b(CP-[A-Z0-9-]+)\b/.exec(body);
  if (cpMatch?.[1]) return cpMatch[1];
  const findingIdMatch = /CodePulse Finding ID:\s*`([^`]+)`/i.exec(body);
  return findingIdMatch?.[1] ? `finding:${findingIdMatch[1].trim()}` : null;
}

export function classifyFeedbackReplyText(body: string): PrRuleFeedbackSignal | null {
  const trimmed = body.trim();
  if (!trimmed) return null;
  if (/\b(?:false[\s-]?positive|fp|not\s+an?\s+issue|not\s+a\s+bug)\b/i.test(trimmed)) {
    return 'false_positive';
  }
  if (/\b(?:ignore(?:\s+this|\s+rule)?|suppress|mute|noisy|bad\s+finding)\b/i.test(trimmed)) {
    return 'ignore';
  }
  if (/(?:👎|^\s*-1\s*$)/.test(trimmed)) {
    return 'thumbs_down';
  }
  if (/(?:👍|^\s*\+1\s*$)/.test(trimmed)) {
    return 'thumbs_up';
  }
  return null;
}

/**
 * Poll GitHub comment reactions (`+1`/`-1`) and `"false positive"` / `"ignore"` replies
 * on CodePulse PR comments and persist weighted rule suppression telemetry into `pr_rule_feedback`.
 */
export async function pollPrCommentFeedbackSignals(options: {
  octokit: Octokit;
  db: CodePulseDatabase;
  repoId: string;
  owner: string;
  repo: string;
  prNumber: number;
}): Promise<number> {
  const { octokit, db, repoId, owner, repo, prNumber } = options;
  let recorded = 0;

  const listReviewComments = (octokit.pulls as unknown as { listReviewComments?: typeof octokit.pulls.listReviewComments })
    ?.listReviewComments;
  if (typeof listReviewComments !== 'function') {
    return 0;
  }

  try {
    const revRes = await listReviewComments.call(octokit.pulls, {
      owner,
      repo,
      pull_number: prNumber,
      per_page: 50
    });
    const reviewComments = revRes.data ?? [];
    const byId = new Map<number, { body: string; ruleId: string | null }>();

    for (const c of reviewComments) {
      const body = c.body ?? '';
      if (body.includes('CodePulse Finding ID:') || body.includes('Rule:')) {
        byId.set(c.id, { body, ruleId: extractRuleIdFromCommentBody(body) });
      }
    }

    // Check explicit reactions (+1 / -1) on CodePulse inline comments when API supports it
    const listReactions = (
      octokit.reactions as unknown as { listForPullRequestReviewComment?: typeof octokit.reactions.listForPullRequestReviewComment }
    )?.listForPullRequestReviewComment;
    if (typeof listReactions === 'function') {
      for (const [commentId, meta] of byId.entries()) {
        if (!meta.ruleId) continue;
        try {
          const reactRes = await listReactions.call(octokit.reactions, {
            owner,
            repo,
            comment_id: commentId,
            per_page: 30
          });
          for (const reaction of reactRes.data ?? []) {
            const signal: PrRuleFeedbackSignal | null =
              reaction.content === '+1'
                ? 'thumbs_up'
                : reaction.content === '-1'
                  ? 'thumbs_down'
                  : null;
            if (!signal) continue;
            const dedupeKey = `gh:feedback_reaction:${repoId}:${reaction.id}`;
            if (db.getSetting<boolean>(dedupeKey)) continue;
            db.setSetting(dedupeKey, true);
            db.recordPrRuleFeedback({
              repoId,
              ruleId: meta.ruleId,
              signal,
              actor: reaction.user?.login ?? null,
              note: `reaction:${reaction.content} on comment ${commentId}`
            });
            recorded++;
          }
        } catch {
          // Skip transient reaction read failure
        }
      }
    }

    // Check human replies ("false positive", "ignore", etc.) attached to CodePulse review threads
    for (const c of reviewComments) {
      const parentId = (c as { in_reply_to_id?: number }).in_reply_to_id;
      if (!parentId) continue;
      const parentMeta = byId.get(parentId);
      if (!parentMeta?.ruleId) continue;
      const signal = classifyFeedbackReplyText(c.body ?? '');
      if (!signal) continue;
      const dedupeKey = `gh:feedback_reply:${repoId}:${c.id}`;
      if (db.getSetting<boolean>(dedupeKey)) continue;
      db.setSetting(dedupeKey, true);
      db.recordPrRuleFeedback({
        repoId,
        ruleId: parentMeta.ruleId,
        signal,
        actor: c.user?.login ?? null,
        note: (c.body ?? '').slice(0, 180)
      });
      recorded++;
    }
  } catch {
    // Non-fatal telemetry polling
  }

  return recorded;
}

export interface PollerStateStore {
  seenHeadShas: Map<string, string>;
  lastUpdatedAt: Map<string, string>;
  seenCommentIds: Set<number>;
}

/**
 * Windows Zero-Port Poller: periodically inspects open PRs & PR comments on
 * connected public/private repos via PAT or `gh` CLI with zero inbound ports required.
 */
export class GitHubRepoPoller {
  private timer: NodeJS.Timeout | null = null;
  private readonly state: PollerStateStore = {
    seenHeadShas: new Map(),
    lastUpdatedAt: new Map(),
    seenCommentIds: new Set()
  };

  constructor(
    private readonly octokit: Octokit,
    private readonly db: CodePulseDatabase,
    private readonly onTrigger: (trigger: PrEventTrigger) => Promise<void> | void
  ) {}

  async pollRepoOnce(owner: string, repo: string): Promise<PrEventTrigger[]> {
    const triggers: PrEventTrigger[] = [];
    const { data: prs } = await this.octokit.pulls.list({
      owner,
      repo,
      state: 'open',
      sort: 'updated',
      direction: 'desc',
      per_page: 20
    });

    for (const pr of prs) {
      const prKey = `${owner}/${repo}#${pr.number}`;
      const lastSeenSha = this.state.seenHeadShas.get(prKey) ?? this.db.getSetting<string>(`gh:pr_sha:${prKey}`);

      if (lastSeenSha !== pr.head.sha) {
        this.state.seenHeadShas.set(prKey, pr.head.sha);
        this.db.setSetting(`gh:pr_sha:${prKey}`, pr.head.sha);
        const trig: PrEventTrigger = {
          type: 'pull_request',
          owner,
          repo,
          prNumber: pr.number,
          headSha: pr.head.sha,
          baseRef: pr.base.ref,
          headRef: pr.head.ref,
          prTitle: pr.title
        };
        triggers.push(trig);
        await this.onTrigger(trig);
      }

      const prUpdatedAt = pr.updated_at || '';
      const lastUpdatedAt = this.state.lastUpdatedAt.get(prKey) ?? this.db.getSetting<string>(`gh:pr_updated:${prKey}`);
      if (prUpdatedAt && lastUpdatedAt === prUpdatedAt) {
        continue;
      }
      if (prUpdatedAt) {
        this.state.lastUpdatedAt.set(prKey, prUpdatedAt);
        this.db.setSetting(`gh:pr_updated:${prKey}`, prUpdatedAt);
      }

      const { data: comments } = await this.octokit.issues.listComments({
        owner,
        repo,
        issue_number: pr.number,
        sort: 'created',
        direction: 'desc',
        per_page: 30
      });

      for (const comment of comments) {
        if (this.state.seenCommentIds.has(comment.id)) continue;
        const alreadyHandled = this.db.getSetting<boolean>(`gh:comment_handled:${comment.id}`);
        if (alreadyHandled) {
          this.state.seenCommentIds.add(comment.id);
          continue;
        }

        const parsed = parsePrCommentCommand(comment.body ?? '');
        this.state.seenCommentIds.add(comment.id);
        this.db.setSetting(`gh:comment_handled:${comment.id}`, true);

        if (parsed) {
          const trig: PrEventTrigger = {
            type: 'pr_comment',
            owner,
            repo,
            prNumber: pr.number,
            headSha: pr.head.sha,
            baseRef: pr.base.ref,
            headRef: pr.head.ref,
            command: parsed,
            commentId: comment.id,
            commentAuthor: comment.user?.login,
            commentAuthorAssociation: comment.author_association
          };
          triggers.push(trig);
          await this.onTrigger(trig);
        }
      }

      const repoRec = this.db
        .listRepos()
        .find((r) => r.githubOwner === owner && r.githubRepo === repo);
      if (repoRec) {
        await pollPrCommentFeedbackSignals({
          octokit: this.octokit,
          db: this.db,
          repoId: repoRec.id,
          owner,
          repo,
          prNumber: pr.number
        });
      }
    }

    return triggers;
  }

  startPolling(repos: Array<{ owner: string; repo: string }>, intervalSeconds = 60): void {
    this.stop();
    if (intervalSeconds <= 0 || repos.length === 0) return;

    const tick = async () => {
      for (const r of repos) {
        try {
          await this.pollRepoOnce(r.owner, r.repo);
        } catch {
          // Continue polling other repos on transient error
        }
      }
    };

    this.timer = setInterval(() => {
      void tick();
    }, intervalSeconds * 1000);
    if (typeof this.timer.unref === 'function') this.timer.unref();
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }
}

/**
 * Create a GitHub Webhook verifier + router for server/tunnel deployments,
 * supporting `pull_request`, `issue_comment`, and `pull_request_review_comment`.
 */
export function createWebhookRouter(
  secret: string,
  onTrigger: (trigger: PrEventTrigger) => Promise<void> | void
): Webhooks {
  const webhooks = new Webhooks({ secret });

  webhooks.on(['pull_request.opened', 'pull_request.synchronize', 'pull_request.reopened'], async ({ payload }) => {
    const installationId = (payload as { installation?: { id?: number } }).installation?.id;
    const beforeSha = (payload as { before?: string }).before;
    await onTrigger({
      type: 'pull_request',
      owner: payload.repository.owner.login,
      repo: payload.repository.name,
      prNumber: payload.pull_request.number,
      headSha: payload.pull_request.head.sha,
      ...(payload.action === 'synchronize' ? { isSynchronize: true, ...(beforeSha ? { previousHeadSha: beforeSha } : {}) } : {}),
      baseRef: payload.pull_request.base.ref,
      headRef: payload.pull_request.head.ref,
      prTitle: payload.pull_request.title,
      installationId
    });
  });

  webhooks.on('issue_comment.edited', async ({ payload }) => {
    if (!payload.issue.pull_request) return;
    const body = payload.comment.body ?? '';
    if (!body.includes('<!-- codepulse-summary -->')) return;
    const prevBody = (payload.changes as { body?: { from?: string } } | undefined)?.body?.from;
    const selected = parseFinishingTouchesSelections(body, prevBody);
    if (selected.length === 0) return;
    const installationId = (payload as { installation?: { id?: number } }).installation?.id;
    await onTrigger({
      type: 'pr_finishing_touches',
      owner: payload.repository.owner.login,
      repo: payload.repository.name,
      prNumber: payload.issue.number,
      headSha: '',
      baseRef: payload.repository.default_branch,
      headRef: '',
      installationId,
      finishingTouches: selected,
      commentId: payload.comment.id,
      commentAuthor: payload.comment.user?.login,
      commentAuthorAssociation: payload.comment.author_association
    });
  });

  webhooks.on('issue_comment.created', async ({ payload }) => {
    if (!payload.issue.pull_request) return;
    const parsed = parsePrCommentCommand(payload.comment.body);
    if (!parsed) return;
    const installationId = (payload as { installation?: { id?: number } }).installation?.id;

    await onTrigger({
      type: 'pr_comment',
      owner: payload.repository.owner.login,
      repo: payload.repository.name,
      prNumber: payload.issue.number,
      headSha: '',
      baseRef: payload.repository.default_branch,
      headRef: '',
      installationId,
      command: parsed,
      commentId: payload.comment.id,
      commentAuthor: payload.comment.user?.login,
      commentAuthorAssociation: payload.comment.author_association
    });
  });

  webhooks.on('pull_request_review_comment.created', async ({ payload }) => {
    const parsed = parsePrCommentCommand(payload.comment.body);
    if (!parsed) return;
    const installationId = (payload as { installation?: { id?: number } }).installation?.id;

    await onTrigger({
      type: 'pr_review_comment',
      owner: payload.repository.owner.login,
      repo: payload.repository.name,
      prNumber: payload.pull_request.number,
      headSha: payload.pull_request.head.sha,
      baseRef: payload.pull_request.base.ref,
      headRef: payload.pull_request.head.ref,
      installationId,
      command: parsed,
      commentId: payload.comment.id,
      commentAuthor: payload.comment.user?.login,
      commentAuthorAssociation: payload.comment.author_association,
      commentFile: payload.comment.path,
      commentLine: payload.comment.line ?? payload.comment.original_line ?? undefined
    });
  });

  return webhooks;
}

/**
 * Universal Local-First Forge Bot & Poller supporting ALL 5 API forges
 * (GitHub, GitLab, Bitbucket, Azure DevOps, Gitea/Forgejo) using the user's
 * own Project Bot Token / PAT — zero central servers required.
 */
export class UniversalForgePoller {
  private readonly seenShas = new Map<string, string>();

  constructor(
    private readonly db: CodePulseDatabase,
    private readonly onTrigger: (trigger: PrEventTrigger) => Promise<void> | void
  ) {}

  async pollRepoOnce(cfg: GitForgeConfig, repoRef: ForgeRepoRef): Promise<PrEventTrigger[]> {
    const adapter = getForgeProvider(cfg.provider);
    const prs = await adapter.listOpenPullRequests(cfg, repoRef);
    const triggers: PrEventTrigger[] = [];

    for (const pr of prs) {
      const key = `${cfg.provider}:${repoRef.project ? `${repoRef.project}/` : ''}${repoRef.owner}/${repoRef.repo}#${pr.id}`;
      const sha = pr.headSha || `${pr.sourceBranch}:${pr.id}`;
      const prevSha = this.seenShas.get(key) ?? this.db.getSetting<string>(`forge:pr_sha:${key}`);
      if (prevSha !== sha) {
        this.seenShas.set(key, sha);
        this.db.setSetting(`forge:pr_sha:${key}`, sha);
        const trig: PrEventTrigger = {
          type: 'pull_request',
          provider: cfg.provider,
          owner: repoRef.owner,
          repo: repoRef.repo,
          project: repoRef.project,
          prNumber: pr.id,
          headSha: sha,
          baseRef: pr.targetBranch,
          headRef: pr.sourceBranch,
          prTitle: pr.title
        };
        triggers.push(trig);
        await this.onTrigger(trig);
      }
    }
    return triggers;
  }

  async publishReviewAndGate(
    cfg: GitForgeConfig,
    repoRef: ForgeRepoRef,
    prId: number,
    headSha: string,
    findings: ForgeInlineFinding[],
    summaryMarkdown: string,
    gateStatus: ForgeGateStatus
  ): Promise<{ postedCount: number; summaryId?: string | number; statusOk: boolean }> {
    const adapter = getForgeProvider(cfg.provider);
    const review = await adapter.postInlineReviewComments(cfg, repoRef, prId, findings, summaryMarkdown);
    let statusOk = true;
    if (headSha) {
      const st = await adapter.updateCommitStatus(cfg, repoRef, headSha, gateStatus).catch(() => ({ ok: false }));
      statusOk = st.ok;
    }
    return { ...review, statusOk };
  }
}
