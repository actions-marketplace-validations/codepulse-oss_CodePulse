export interface ThemeDef {
  id: string;
  label: string;
  mode: 'dark' | 'light';
  colors: [string, string, string];
}

export interface ArcheologyMeta {
  commitSha: string;
  ageDays: number;
  author: string;
  summary: string;
}

export interface FindingItem {
  id: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  tier?: string;
  confidence: number;
  category: string;
  title: string;
  body: string;
  file: string;
  line_start: number;
  line_end: number;
  symbol?: string;
  source: string;
  rule_id?: string;
  blast_radius: {
    risk_score: number;
    direct_callers: string[];
    affected_tests: string[];
    impacted_files: string[];
  };
  recommendation: string;
  patch_suggestion?: string;
  evidence?: string;
  reachability?: string;
  call_path?: string[];
  corroborated_by?: string[];
  compliance_tags?: string[];
  cveId?: string;
  epssScore?: number;
  epssPercentile?: number;
  cisaKev?: boolean;
  archeology?: ArcheologyMeta;
  verification_status?: 'verified' | 'refuted' | 'unverified';
  verification_evidence?: string;
  debate?: {
    status?: string;
    reviewer_argument?: string;
    skeptic_argument?: string;
    resolution_note?: string;
  };
  architectureSplitPlan?: {
    reason: string;
    instabilityScore: number;
    ca: number;
    ce: number;
    suggestedModules: Array<{ targetFile: string; symbols: string[]; rationale: string }>;
  };
  status: string;
}

export interface ReviewOutputPayload {
  verdict: string;
  summary: string;
  merge_gate: {
    passed: boolean;
    blockers_count: number;
    high_count: number;
    reason: string;
  };
  findings: FindingItem[];
  next_steps?: string[];
  seoScore?: number;
  geoScore?: number;
  patchCoveragePercent?: number;
  pipelineMetrics?: {
    stagesCompleted: number;
    filesAuditedByAi: number;
    totalEligibleFiles: number;
    actualTokensUsed: number;
    agent2VerifiedCount: number;
    agent2RefutedCount: number;
    agent2ContestedCount?: number;
    auditDepth?: string;
    discoveryModel?: string;
    verifierModel?: string;
    chunksProcessed?: number;
    totalChunks?: number;
    variantsFound?: number;
    resumedFromCheckpoint?: boolean;
    budgetStoppedEarly?: boolean;
    budgetWarning?: string;
    lastAiError?: string;
    prScopeNote?: string;
    prEffectiveScope?: string;
    elapsedMs?: number;
    totalLinesScanned?: number;
    filesPerMin?: number;
    linesPerSec?: number;
    stageTimings?: Array<{ stage: number; name: string; durationMs: number; itemsProcessed?: number }>;
    diagnosticTraces?: Array<{
      timestamp: string;
      stage: number;
      batch?: number;
      fileRange?: string;
      provider?: string;
      model?: string;
      status?: number;
      payloadBytes?: number;
      outcome: string;
      detail?: string;
    }>;
  };
}

export interface JobItem {
  id: string;
  repoId: string;
  repoName?: string;
  target: string;
  mode: string;
  status: string;
  progress: number;
  currentStep?: string;
  startedAt?: string | null;
  completedAt?: string | null;
  createdAt?: string | null;
  prNumber?: number | null;
  verdict?: string | null;
  mergeGatePassed?: boolean | null;
  summary?: string | null;
  prMetrics?: {
    reviewEffortScore: number;
    estimatedMinutes: number;
    changeTypes: string[];
  };
  resultJson?: ReviewOutputPayload | null;
}

export interface RepoItem {
  id: string;
  name: string;
  localPath?: string | null;
  githubOwner?: string | null;
  githubRepo?: string | null;
  defaultBranch?: string;
  sourceType?: 'local' | 'github' | 'external_public' | 'gitlab' | 'bitbucket' | 'azure-devops' | 'gitea' | 'generic-git';
  isOwnedByUser?: boolean;
  providerUrl?: string | null;
}

export interface OnboardingState {
  completed: boolean;
  deferred: boolean;
  pillDismissed?: boolean;
  currentStep: number;
  steps: Record<'ai' | 'github' | 'target' | 'privacy' | 'tour', 'pending' | 'done' | 'skipped'>;
}

export interface UiState {
  lang: string;
  theme: string;
  authToken: string;
  repos: RepoItem[];
  selectedRepoId: string | null;
  jobs: JobItem[];
  fullJobCache: Record<string, JobItem>;
  selectedJobId: string | null;
  selectedFindingIds: string[];
  findingsViewCleared: boolean;
  activeFindingIndex: number;
  visibleFindingIds: string[];
  modelCatalog: Record<string, string[]>;
  githubRepos: Array<{ fullName: string; owner: string; name: string; defaultBranch: string; private: boolean; description?: string }>;
  onboardingChecked: boolean;
  onboardingState: OnboardingState;
  devicePollTimer: ReturnType<typeof setTimeout> | null;
  devicePollActive: boolean;
  deviceSession: { sessionId: string; interval: number } | null;
  lastUpdateState: Record<string, unknown> | null;
  starPromptDismissed: boolean;
  consentCompleted: boolean;
  aiProfiles: Array<{
    id: string;
    name: string;
    provider: string;
    model: string;
    fastModel?: string;
    baseUrl?: string;
    temperature: number;
    maxOutputTokens: number;
    timeoutSec: number;
    privacyFirewall: boolean;
    hasApiKey?: boolean;
    maskedKey?: string;
    hasCustomHeaders?: boolean;
  }>;
  activeProfileId: string;
  pollinationsAck: boolean;
  airGapMode: boolean;
  graphData: {
    nodes: Array<{ id: string; file: string; kind: string; name: string; lineStart: number; lineEnd: number }>;
    edges: Array<{ file: string; line: number; targetName: string; kind: string }>;
    slices: Array<{ name: string; domain: string; riskScore: number; status: string; files?: string[] }>;
  };
  graphZoom: number;
  graphPanX: number;
  graphPanY: number;
  docsCache: Record<string, string> | null;
  legalCache: Record<string, string> | null;
  activeDocSection: string;
  wsRefreshTimer: ReturnType<typeof setTimeout> | null;
  activeSse: EventSource | null;
}

export const THEMES_CATALOG: ThemeDef[] = [
  { id: 'obsidian', label: 'Obsidian', mode: 'dark', colors: ['#0b0d11', '#11141a', '#5e6ad2'] },
  { id: 'slate', label: 'Midnight Slate', mode: 'dark', colors: ['#10151e', '#161d29', '#3b82f6'] },
  { id: 'nord', label: 'Nord Arctic', mode: 'dark', colors: ['#2e3440', '#3b4252', '#88c0d0'] },
  { id: 'tokyo', label: 'Tokyo Night', mode: 'dark', colors: ['#1a1b26', '#1f2335', '#7aa2f7'] },
  { id: 'emerald', label: 'Emerald Terminal', mode: 'dark', colors: ['#07130f', '#0b1c16', '#10b981'] },
  { id: 'rose', label: 'Rosé Pine', mode: 'dark', colors: ['#191724', '#1f1d2e', '#ebbcba'] },
  { id: 'dracula', label: 'Dracula Violet', mode: 'dark', colors: ['#1e1f29', '#282a36', '#bd93f9'] },
  { id: 'amber', label: 'Solar Amber', mode: 'dark', colors: ['#16110b', '#1f1810', '#f59e0b'] },
  { id: 'light', label: 'Clean Light', mode: 'light', colors: ['#f8f9fb', '#ffffff', '#4f46e5'] },
  { id: 'paper', label: 'Warm Paper', mode: 'light', colors: ['#f7f4ec', '#fffdf8', '#b45309'] },
  { id: 'pink', label: 'Sakura Pink', mode: 'dark', colors: ['#140d16', '#1e1322', '#ec4899'] },
  { id: 'blush', label: 'Blush Rose Light', mode: 'light', colors: ['#fff8fa', '#ffffff', '#db2777'] },
  { id: 'catppuccin', label: 'Catppuccin Mocha', mode: 'dark', colors: ['#1e1e2e', '#26263a', '#cba6f7'] },
  { id: 'gruvbox', label: 'Gruvbox Warm', mode: 'dark', colors: ['#1d2021', '#282828', '#fabd2f'] },
  { id: 'synthwave', label: 'Synthwave Night', mode: 'dark', colors: ['#161326', '#211c36', '#ff6ac1'] },
  { id: 'ocean', label: 'Oceanic Deep', mode: 'dark', colors: ['#0b1924', '#112636', '#06b6d4'] },
  { id: 'forest', label: 'Evergreen Moss', mode: 'dark', colors: ['#0d1712', '#14241c', '#22c55e'] },
  { id: 'crimson', label: 'Crimson Velvet', mode: 'dark', colors: ['#170e12', '#23141b', '#f43f5e'] },
  { id: 'solarized', label: 'Solarized Day', mode: 'light', colors: ['#fdf6e3', '#eee8d5', '#268bd2'] },
  { id: 'contrast', label: 'High-Contrast OLED', mode: 'dark', colors: ['#000000', '#0d0d0d', '#3b82f6'] }
];

export const LIGHT_THEME_IDS = new Set<string>(
  THEMES_CATALOG.filter((theme) => theme.mode === 'light').map((theme) => theme.id)
);

export function isLightThemeId(themeId: string): boolean {
  return LIGHT_THEME_IDS.has(themeId);
}

interface I18nBundle {
  DEFAULT_LOCALE: string;
  LOCALE_META: Record<string, { label: string; dir: string }>;
  I18N: Record<string, Record<string, string>>;
}

export function getI18nBundle(): I18nBundle {
  return (globalThis as unknown as { CODEPULSE_I18N: I18nBundle }).CODEPULSE_I18N;
}

const bundle = getI18nBundle();

export const state: UiState = {
  lang: localStorage.getItem('codepulse_lang') || bundle.DEFAULT_LOCALE || 'en',
  theme: localStorage.getItem('codepulse_theme') || 'obsidian',
  authToken: localStorage.getItem('codepulse_auth_token') || '',
  repos: [],
  selectedRepoId: null,
  jobs: [],
  fullJobCache: {},
  selectedJobId: null,
  selectedFindingIds: [],
  findingsViewCleared: false,
  activeFindingIndex: 0,
  visibleFindingIds: [],
  modelCatalog: {},
  githubRepos: [],
  onboardingChecked: false,
  onboardingState: {
    completed: false,
    deferred: false,
    pillDismissed: false,
    currentStep: 0,
    steps: { ai: 'pending', github: 'pending', target: 'pending', privacy: 'pending', tour: 'pending' }
  },
  devicePollTimer: null,
  devicePollActive: false,
  deviceSession: null,
  lastUpdateState: null,
  starPromptDismissed: false,
  consentCompleted: false,
  aiProfiles: [],
  activeProfileId: '',
  pollinationsAck: false,
  airGapMode: false,
  graphData: { nodes: [], edges: [], slices: [] },
  graphZoom: 1,
  graphPanX: 0,
  graphPanY: 0,
  docsCache: null,
  legalCache: null,
  activeDocSection: 'architectureMd',
  wsRefreshTimer: null,
  activeSse: null
};

export function t(key: string, vars: Record<string, string | number> = {}): string {
  const b = getI18nBundle();
  const dict = b.I18N[state.lang] || b.I18N.en;
  let str = dict[key] ?? b.I18N.en[key] ?? key;
  for (const [k, v] of Object.entries(vars)) {
    str = str.replace(new RegExp(`\\{${k}\\}`, 'g'), String(v));
  }
  return str;
}

export function escapeHtml(s: unknown): string {
  const map: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  return String(s ?? '').replace(/[&<>"']/g, (c) => map[c] ?? c);
}
