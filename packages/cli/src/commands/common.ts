import os from 'node:os';
import path from 'node:path';
import {
  renderReviewMarkdown,
  renderSarifReport,
  type ReviewMode,
  type ReviewOutput,
  type ReviewTarget
} from '@codepulse-oss/core';
import {
  ensureManagedRepoClone,
  fetchPublicPrMetadata,
  isPublicRepoInputLike,
  parsePublicRepoInput,
  resolveGitHubAuth,
  type ParsedPublicRepoInput
} from '@codepulse-oss/github';
import { readPackageVersion } from '../args.js';

export async function resolveCliTargetContext(
  rest: string[],
  flags: Record<string, string | boolean>,
  options: { cloneRemote?: boolean } = { cloneRemote: true }
): Promise<{
  repoPath: string;
  repoName: string;
  parsedRemote?: ParsedPublicRepoInput;
  prNumber?: number;
  baseRef?: string;
  headRef?: string;
}> {
  const rawUrlArg =
    rest.find((arg) => isPublicRepoInputLike(arg)) ??
    (typeof flags.url === 'string' && flags.url.trim() ? flags.url.trim() : undefined);

  if (!rawUrlArg) {
    const repoPath = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
    return { repoPath, repoName: path.basename(repoPath) };
  }

  const parsedRemote = parsePublicRepoInput(rawUrlArg);
  const auth = await resolveGitHubAuth().catch(() => null);
  let baseRef = 'main';
  let headRef: string | undefined;

  if (parsedRemote.kind === 'pr' && parsedRemote.prNumber) {
    try {
      const prMeta = await fetchPublicPrMetadata({
        provider: parsedRemote.provider,
        owner: parsedRemote.owner,
        repo: parsedRemote.repo,
        prNumber: parsedRemote.prNumber,
        token: auth?.token
      });
      baseRef = prMeta.baseRef || baseRef;
      headRef = `origin/pr-${parsedRemote.prNumber}`;
    } catch {
      headRef = `origin/pr-${parsedRemote.prNumber}`;
    }
  }

  const reposCacheRoot = process.env.CODEPULSE_REPOS_CACHE ?? path.join(os.homedir(), '.codepulse', 'repos');
  const repoPath =
    options.cloneRemote !== false
      ? await ensureManagedRepoClone({
          reposCacheRoot,
          provider: parsedRemote.provider,
          owner: parsedRemote.owner,
          repo: parsedRemote.repo,
          cloneUrl: parsedRemote.cloneUrl,
          token: auth?.token,
          prNumber: parsedRemote.prNumber,
          baseRef
        })
      : path.join(reposCacheRoot, parsedRemote.owner, parsedRemote.repo);

  return {
    repoPath,
    repoName: parsedRemote.fullName,
    parsedRemote,
    ...(parsedRemote.prNumber ? { prNumber: parsedRemote.prNumber } : {}),
    ...(parsedRemote.kind === 'pr' ? { baseRef: `origin/${baseRef}`, headRef } : { baseRef })
  };
}

export async function renderOutputByFormat(
  output: ReviewOutput,
  format: string,
  context: { repoName: string; mode: ReviewMode; target: ReviewTarget }
): Promise<string> {
  if (format === 'sarif') {
    return JSON.stringify(renderSarifReport(output, { toolVersion: await readPackageVersion() }), null, 2);
  }
  if (format === 'json') {
    return JSON.stringify(output, null, 2);
  }
  return renderReviewMarkdown(output, context);
}
