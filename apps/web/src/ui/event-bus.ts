import mitt from 'mitt';

export type CockpitEvents = {
  'repo:selected': { repoId: string | null };
  'job:selected': { jobId: string | null };
  'tab:changed': { tab: string; workspace?: string };
  'findings:updated': { jobId: string; count: number };
  'theme:changed': { themeId: string; mode: 'dark' | 'light' };
  'automation:saved': { repoId: string };
  'findings:filterChanged': { query: string; groupBy: string };
};

export const cockpitBus = mitt<CockpitEvents>();
