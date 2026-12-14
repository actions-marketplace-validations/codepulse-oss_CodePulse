import { api, showToast, withButtonLoading } from './api';
import { safeShowModal } from './modal-manager';
import { logToRunnerTerminal, runTerminalCommand } from './terminal-runner';
import { escapeHtml, state } from './types';

export async function runSelectiveRetestUi(btnEl?: HTMLElement | null): Promise<void> {
  if (!state.selectedRepoId) return void showToast('err', 'Select a local repository first.');
  await withButtonLoading(btnEl, async () => {
    const res = await api<{
      changedFiles: string[];
      impactedFiles: string[];
      affectedTests: string[];
      executed: boolean;
      passed: boolean;
      durationMs: number;
      output: string;
      error?: string;
    }>('/api/testing/selective-retest', {
      method: 'POST',
      body: JSON.stringify({ repoId: state.selectedRepoId })
    });
    if (res.error) return void showToast('err', res.error);
    logToRunnerTerminal(
      `Diff-Aware Selective Retest (${res.affectedTests.length} affected tests · ${res.executed ? (res.passed ? 'PASS' : 'FAIL') : 'NONE'})`,
      res.output || 'No matching tests affected by diff.',
      res.executed && !res.passed
    );
    showToast(
      res.executed && !res.passed ? 'err' : 'ok',
      `Selective Retest: ${res.affectedTests.length} test(s) checked (${res.passed ? 'Passed' : 'Failed'}).`
    );
  });
}

export async function runVerifyRuntimeUi(btnEl?: HTMLElement | null): Promise<void> {
  if (!state.selectedRepoId) return void showToast('err', 'Select a local repository first.');
  const urlVal =
    (document.getElementById('liveAuditUrlInput') as HTMLInputElement | null)?.value.trim() ||
    (document.getElementById('seoLiveUrlInput') as HTMLInputElement | null)?.value.trim() ||
    undefined;
  await withButtonLoading(btnEl, async () => {
    const res = await api<{ passed: boolean; summary: string; error?: string }>('/api/runtime/verify', {
      method: 'POST',
      body: JSON.stringify({ repoId: state.selectedRepoId, targetUrl: urlVal, passiveDast: true })
    });
    if (res.error) return void showToast('err', res.error);
    logToRunnerTerminal('Ephemeral Runtime Verification Loop', res.summary, !res.passed);
    showToast(res.passed ? 'ok' : 'err', res.summary);
  });
}

export async function openPrReceiptModal(jobId?: string | null, btnEl?: HTMLElement | null): Promise<void> {
  const id = jobId || state.selectedJobId;
  if (!id) return void showToast('err', 'Select a completed scan run first.');
  await withButtonLoading(btnEl, async () => {
    const receipt = await api<{
      receiptId: string;
      verdict: string;
      mergeGatePassed: boolean;
      digestSha256: string;
      markdown: string;
      error?: string;
    }>(`/api/jobs/${encodeURIComponent(id)}/pr-receipt`);
    if (receipt.error) return void showToast('err', receipt.error);

    await navigator.clipboard?.writeText(receipt.markdown).catch(() => undefined);
    const modal = document.getElementById('savedReportModal') as HTMLDialogElement | null;
    const title = document.getElementById('savedReportTitle');
    const meta = document.getElementById('savedReportMeta');
    const body = document.getElementById('savedReportBody');
    if (modal && title && meta && body) {
      title.textContent = `PR Guarantee Receipt (${receipt.receiptId})`;
      meta.textContent = `Verdict: ${receipt.verdict.toUpperCase()} · Merge Gate: ${receipt.mergeGatePassed ? 'PASSED' : 'BLOCKED'} · SHA256: ${receipt.digestSha256.slice(0, 24)}… (Copied to clipboard)`;
      body.innerHTML = `<pre class="code-block" style="white-space:pre-wrap">${escapeHtml(receipt.markdown)}</pre>`;
      safeShowModal(modal);
    }
    showToast('ok', `PR Guarantee Receipt ${receipt.receiptId} generated & copied to clipboard.`);
  });
}

export async function submitTerminalPrompt(ev: Event): Promise<void> {
  ev.preventDefault();
  const inp = document.getElementById('terminalCmdInput') as HTMLInputElement | null;
  if (!inp) return;
  const cmd = inp.value.trim();
  if (!cmd) return;
  inp.value = '';
  await runTerminalCommand(cmd);
}

export async function runTerminalCommandChip(cmd: string): Promise<void> {
  const inp = document.getElementById('terminalCmdInput') as HTMLInputElement | null;
  if (inp) inp.value = cmd;
  await runTerminalCommand(cmd);
}
