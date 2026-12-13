import { api, showToast, withButtonLoading } from '../api';
import { escapeHtml, state } from '../types';

interface PrFeedbackRuleStat {
  ruleId: string;
  thumbsUp: number;
  thumbsDown: number;
  fpReports: number;
  ignoreReports: number;
  autoDemoted: boolean;
  lastSignal: string;
  updatedAt: string;
}

export async function loadPrTriageWorkspaceUi(btnEl?: HTMLElement | null): Promise<void> {
  const root = document.getElementById('prTriageWorkspaceRoot');
  if (!root) return;

  await withButtonLoading(btnEl || null, async () => {
    const repo = state.repos.find((r) => r.id === state.selectedRepoId) ?? state.repos[0] ?? null;
    if (!repo) {
      root.innerHTML = '<div class="card muted">Connect a repository to inspect Pull Requests, PR feedback accuracy, and automated fixes.</div>';
      return;
    }

    const [pendingRes, feedbackRes] = await Promise.all([
      api<{ pendingPrs?: Array<{ key: string; owner: string; repo: string; prNumber: number; title?: string; headRef: string; baseRef: string }> }>(
        '/api/github/pending-prs'
      ).catch(() => ({ pendingPrs: [] })),
      api<{
        stats?: PrFeedbackRuleStat[];
        summary?: { rulesCount: number; autoDemotedCount: number; totalShown: number; totalHelpful: number; totalFp: number; helpfulRatePct: number };
      }>(`/api/repos/${encodeURIComponent(repo.id)}/pr-feedback`).catch(() => ({ stats: [], summary: undefined }))
    ]);

    const pending = pendingRes.pendingPrs || [];
    const stats = feedbackRes.stats || [];
    const sum = feedbackRes.summary;
    const prJobs = state.jobs.filter((j) => j.repoId === repo.id && (j.target === 'pr' || Boolean(j.prNumber))).slice(0, 10);

    root.innerHTML = `
      <div class="toolbar">
        <button type="button" class="btn btn-primary" onclick="pollGithubNow(this)">Sync Open PRs</button>
        <button type="button" class="btn btn-secondary" onclick="openPrFeedbackModal(this)">Draft PR Review</button>
        <button type="button" class="btn btn-secondary" onclick="openContributePrModal(this)">Contribute Fix PR</button>
        <button type="button" class="btn btn-ghost" onclick="loadPrTriageWorkspaceUi(this)">Refresh Triage Inbox</button>
      </div>

      <div class="grid2" style="gap:10px">
        <div class="card form-stack">
          <div class="card-header">
            <h3 style="margin:0;font-size:13px">PR Triage Inbox (${escapeHtml(repo.name)})</h3>
            <span class="pill pill-muted">${pending.length} pending · ${prJobs.length} reviewed</span>
          </div>
          ${
            pending.length === 0
              ? '<div class="muted">No unreviewed open PR alerts queued. Click Sync Open PRs or launch a PR scan.</div>'
              : pending
                  .map(
                    (p) => `
                  <div class="list-item">
                    <div class="finding-top">
                      <strong>#${p.prNumber} · ${escapeHtml(p.title || p.key)}</strong>
                      <span class="pill pill-info">${escapeHtml(p.headRef)} &rarr; ${escapeHtml(p.baseRef)}</span>
                    </div>
                    <div class="finding-actions" style="margin-top:6px">
                      <button type="button" class="btn btn-xs btn-primary" onclick="reviewPendingPrNotice('${escapeHtml(p.key)}', this)">Run PR Audit</button>
                    </div>
                  </div>`
                  )
                  .join('')
          }
          ${
            prJobs.length > 0
              ? `<div class="form-stack" style="margin-top:6px">${prJobs
                  .map(
                    (j) => `
                  <div class="list-item clickable" onclick="selectJob('${escapeHtml(j.id)}'); switchTab('findings')">
                    <div class="finding-top">
                      <span><strong>${j.prNumber ? `PR #${j.prNumber}` : escapeHtml(j.target)}</strong> · ${escapeHtml(j.mode)}</span>
                      <span class="pill ${j.status === 'completed' ? 'pill-ok' : 'pill-muted'}">${escapeHtml(j.verdict || j.status)}</span>
                    </div>
                    <div class="muted mono" style="font-size:11px">${escapeHtml(j.summary || 'Click to open findings')}</div>
                  </div>`
                  )
                  .join('')}</div>`
              : ''
          }
        </div>

        <div class="card form-stack">
          <div class="card-header">
            <h3 style="margin:0;font-size:13px">PR Comment Slash Commands</h3>
            <span class="pill pill-accent">Interactive Bot</span>
          </div>
          <div class="muted" style="font-size:12px">Comment directly on any GitHub PR thread or issue to invoke CodePulse:</div>
          <div class="list-item mono" style="font-size:11.5px">/codepulse review &nbsp;&mdash;&nbsp; Re-run incremental multi-pass PR audit</div>
          <div class="list-item mono" style="font-size:11.5px">/codepulse autofix &nbsp;&mdash;&nbsp; Verified batch patch commit on non-protected branch</div>
          <div class="list-item mono" style="font-size:11.5px">/codepulse describe &nbsp;&mdash;&nbsp; Summarize walkthrough, blast radius &amp; risk</div>
          <div class="list-item mono" style="font-size:11.5px">/codepulse checks &nbsp;&mdash;&nbsp; Pre-merge policy, CI &amp; acceptance checks</div>
          <div class="list-item mono" style="font-size:11.5px">/codepulse ask &lt;question&gt; &nbsp;&mdash;&nbsp; AST-grounded Q&amp;A on the PR diff</div>
        </div>
      </div>

      <div class="card form-stack" style="margin-top:10px">
        <div class="card-header">
          <h3 style="margin:0;font-size:13px">Rule Feedback &amp; Accuracy Telemetry</h3>
          <span class="pill ${sum && sum.helpfulRatePct >= 80 ? 'pill-ok' : 'pill-muted'}">${sum ? `${sum.helpfulRatePct}% helpful · ${sum.autoDemotedCount} auto-demoted` : 'No votes yet'}</span>
        </div>
        ${
          stats.length === 0
            ? '<div class="muted">No thumbs-up / false-positive rule feedback recorded for this repository yet. Dismissing noisy findings or reacting on GitHub PR comments tunes accuracy automatically.</div>'
            : `<table class="cp-data-table"><thead><tr><th>Rule ID</th><th>Helpful (+)</th><th>Down / FP (-)</th><th>Ignored</th><th>State</th></tr></thead><tbody>${stats
                .map(
                  (r) => `<tr>
                    <td class="mono">${escapeHtml(r.ruleId)}</td>
                    <td class="mono">${r.thumbsUp}</td>
                    <td class="mono">${r.thumbsDown + r.fpReports}</td>
                    <td class="mono">${r.ignoreReports}</td>
                    <td>${r.autoDemoted ? '<span class="pill pill-warn">Auto-Demoted</span>' : '<span class="pill pill-ok">Active</span>'}</td>
                  </tr>`
                )
                .join('')}</tbody></table>`
        }
      </div>`;
  });
}

export async function reviewPendingPrNotice(key: string, btnEl?: HTMLElement | null): Promise<void> {
  await withButtonLoading(btnEl || null, async () => {
    const res = await api<{ error?: string }>('/api/github/pending-prs/review', {
      method: 'POST',
      body: JSON.stringify({ key })
    });
    if (res.error) return showToast('err', res.error);
    showToast('ok', `Queued PR audit for ${key}.`);
    await loadPrTriageWorkspaceUi();
  });
}
