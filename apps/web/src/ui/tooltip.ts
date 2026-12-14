import { computePosition, flip, offset, shift } from '@floating-ui/dom';
import { state } from './types';

type LocaleDict = Record<string, string>;

const TIP_TRANSLATIONS: Record<string, LocaleDict> = {
  en: {
    verdict: 'Overall release recommendation based on open blockers and verification checks.',
    mergeGate: 'Blocks merge when verified Critical or High blockers remain open.',
    walkthrough: 'Guided 30-second tour through the highest-risk findings first.',
    aiContext: 'Copies a compact summary of the architecture and findings for your AI coding assistant.',
    sarif: 'Downloads a GitHub Code Scanning and CI-compatible SARIF v2.1.0 security file.',
    prReceipt: 'Signed audit summary showing checks run, coverage, and verification status.',
    agentPrompt: 'Copies a ready-to-paste fix prompt with exact files, lines, impact, and verify command.',
    stages: 'Completed audit stages out of 7 (AST -> AI Review -> Synthesis -> Verifier -> Variants -> Compliance -> Report).',
    agent2: 'Double-checked independently by a second verification model using code and graph lookups.',
    reach_external: 'Externally Reachable: user input or public routes can reach this symbol directly.',
    reach_internal: 'Internal Path: called from inside the project; check caller input validation.',
    reach_isolated: 'Unreachable (Dead Path): no active caller reaches this symbol in the call graph.',
    impact: 'Blast Radius score (0-100) from dependent callers, tests, and cross-file coupling.',
    confidence: 'Verified confidence score combining deterministic checks and independent verifier cross-checks.',
    kev: 'CISA Known Exploited Vulnerability: confirmed active exploitation in the wild.',
    epss: 'FIRST EPSS probability (0-100%) that this CVE will be exploited within 30 days.',
    cve: 'Click to view the official CVE.org advisory and affected package details.',
    autoReviewPr: 'Automatically scan newly opened or updated GitHub PRs and post review comments.',
    terminalLock: 'Runs allowlisted developer commands strictly inside this repository folder.',
    queue: 'Active running scans compared to your configured parallel worker limit.',
    sidebarToggle: 'Show or hide the left sidebar (Ctrl+B).',
    cmdPalette: 'Search actions, files, findings, and tabs (Ctrl+K).',
    aiDrawer: 'Open or close the interactive AI chat assistant and session toggles (Ctrl+L).',
    settingsBtn: 'Open CodePulse Settings (Ctrl+,).',
    connectRepoMenu: 'Connect a local folder, GitHub/Git forge repo, public URL, live site, or saved report.',
    addLocalRepo: 'Add a workspace folder from this computer.',
    addGithubRepo: 'Pick a public or private repository from GitHub.',
    importGitUrl: 'Clone and scan any public repository or pull request URL.',
    fullAuditBtn: 'Run a full deep audit across the entire repository.',
    reviewLocalBtn: 'Review your uncommitted local edits using Debate Review.',
    scanLiveUrlBtn: 'Audit a live website URL for SEO, AI visibility (GEO), and Core Web Vitals.',
    scanConfigBtn: 'Show or hide scan target, mode, depth, and AI model options.',
    refreshPrsBtn: 'Fetch the latest open pull requests for the active GitHub repository.',
    syncGithubBtn: 'Check GitHub right now for new PR commits and review triggers.',
    recalcEstBtn: 'Recalculate token and cost estimates for the selected target and mode.',
    clearQueueBtn: 'Remove finished and failed scans from the queue list.',
    tabFindings: 'Prioritized findings, side-by-side diff viewer, traces, and 1-click Auto-Fix.',
    tabGraph: 'Interactive AST call-graph, file coupling, and blast radius simulator.',
    tabMainAudit: 'Full-repository architectural slices, PageRank hotspots, and complexity.',
    tabTrends: 'Pulse score history, fix velocity, and SBOM license breakdown.',
    tabSeoGeo: 'Technical SEO, AI Search (GEO), Web Vitals, and passive security checks.',
    tabDocs: 'Generated architecture overviews, diagrams, API catalog, and database ERD.',
    tabRules: 'Custom .codepulse.yml rules, AST patterns, ignore list, and Git hooks.',
    tabBridge: 'MCP endpoints and 1-click agent integration for Cursor, Claude, Codex & VS Code.'
  },
  ar: {
    verdict: 'التوصية النهائية بناءً على الثغرات الحرجة والعالية ونتائج التحقق.',
    mergeGate: 'تمنع الدمج تلقائياً إذا بقيت مشاكل حرجة أو عالية مفتوحة.',
    walkthrough: 'جولة تفاعلية سريعة (30 ثانية) تمر على أخطر النتائج بالترتيب.',
    aiContext: 'ينسخ ملخصاً مضغوطاً للمعمارية والنتائج لمساعد البرمجة الذكي.',
    sarif: 'تنزيل ملف SARIF v2.1.0 المتوافق مع GitHub Code Scanning.',
    prReceipt: 'إيصال تدقيق موثق يعرض المراحل المنفذة وتغطية الفروقات وحالة التحقق.',
    agentPrompt: 'ينسخ أمر إصلاح جاهزاً بالملفات والأسطر ونطاق التأثير وأمر التحقق.',
    stages: 'المراحل المكتملة من أصل 7 في خط الفحص المترابط.',
    agent2: 'تم التحقق منه بشكل مستقل عبر نموذج التحقق المستقل.',
    reach_external: 'قابل للوصول خارجياً: يمكن للمسارات العامة الوصول لهذه الدالة.',
    reach_internal: 'مسار داخلي: تُستدعى من داخل المشروع؛ تحقق من فحص المدخلات.',
    reach_isolated: 'مسار غير مستخدم: لا يوجد مستدعٍ نشط يصل إليه في الرسم البياني.',
    impact: 'درجة تأثير نطاق الانفجار (0-100) بناءً على الدوال والملفات المعتمدة عليه.',
    confidence: 'نسبة الثقة بعد الدمج بين القواعد الحتمية والتحقق المزدوج.',
    kev: 'ثغرة مستغلة فعلياً ضمن سجل CISA KEV.',
    epss: 'احتمالية الاستغلال خلال 30 يوماً حسب مؤشر FIRST EPSS.',
    cve: 'انقر لعرض تفاصيل الثغرة الرسمية من CVE.org.',
    autoReviewPr: 'فحص طلبات السحب الجديدة تلقائياً ونشر المراجعة على GitHub.',
    terminalLock: 'ينفذ أوامر المطور المسموحة بأمان داخل مجلد هذا المستودع فقط.',
    queue: 'المهام الجارية حالياً مقارنة بالحد الأقصى للتنفيذ المتوازي.',
    sidebarToggle: 'إظهار أو إخفاء الشريط الجانبي (Ctrl+B).',
    cmdPalette: 'البحث السريع عن الأوامر والملفات والنتائج (Ctrl+K).',
    aiDrawer: 'فتح أو إغلاق مساعد الذكاء الاصطناعي الجانبي (Ctrl+L).',
    settingsBtn: 'فتح تفضيلات CodePulse وإعدادات النماذج (Ctrl+,).',
    connectRepoMenu: 'ربط مجلد محلي أو مستودع Git أو رابط موقع مباشر.',
    addLocalRepo: 'إضافة مجلد مشروع محلي من جهازك.',
    addGithubRepo: 'اختيار مستودع من حسابك في GitHub.',
    importGitUrl: 'استنساخ وفحص أي رابط مستودع أو طلب سحب عام.',
    fullAuditBtn: 'تشغيل فحص شامل كامل لجميع ملفات المستودع.',
    reviewLocalBtn: 'مراجعة التعديلات المحلية غير المثبتة عبر Debate Review.',
    scanLiveUrlBtn: 'فحص موقع مباشر لتحليل SEO وGEO وسرعة Web Vitals.',
    scanConfigBtn: 'إظهار أو إخفاء خيارات الهدف والوضع والنماذج.',
    refreshPrsBtn: 'تحديث قائمة طلبات السحب المفتوحة على GitHub.',
    syncGithubBtn: 'مزامنة وفحص التحديثات الجديدة في مستودعات GitHub الآن.',
    recalcEstBtn: 'إعادة حساب التقدير المتوقع للتوكنز والوقت.',
    clearQueueBtn: 'إزالة المهام المكتملة من قائمة الانتظار.',
    tabFindings: 'النتائج المرتبة، مقارنة الكود، تتبع الأثر، والإصلاح التلقائي.',
    tabGraph: 'خريطة استدعاء AST ومحاكاة نطاق التأثير.',
    tabMainAudit: 'تدقيق معماري شامل للمستودع وبؤر التعقيد PageRank.',
    tabTrends: 'اتجاهات الأمان وسجل SBOM وتراخيص الحزم.',
    tabSeoGeo: 'فحص SEO وGEO وأداء الجوال وسطح المكتب وDAST السلبي.',
    tabDocs: 'توثيق المشروع التلقائي وشرح المعمارية.',
    tabRules: 'قواعد .codepulse.yml وخطافات Git وقوائم التجاهل.',
    tabBridge: 'جسر MCP وربط الوكلاء (Cursor وClaude وVS Code).'
  },
  es: {
    verdict: 'Recomendación general basada en bloqueadores críticos/altos y verificación.',
    mergeGate: 'Bloquea el merge si quedan fallos críticos o altos verificados sin resolver.',
    autoReviewPr: 'Analiza automáticamente nuevos PRs y publica comentarios en GitHub.',
    terminalLock: 'Ejecuta comandos seguros permitidos dentro de la carpeta del repositorio.',
    sidebarToggle: 'Mostrar u ocultar la barra lateral (Ctrl+B).',
    cmdPalette: 'Buscar acciones, archivos y pestañas (Ctrl+K).',
    aiDrawer: 'Abrir o cerrar el asistente de IA (Ctrl+L).',
    settingsBtn: 'Abrir preferencias de CodePulse (Ctrl+,).'
  },
  fr: {
    verdict: 'Recommandation globale basée sur les blocages critiques/élevés et la vérification.',
    mergeGate: 'Bloque la fusion tant que des problèmes critiques ou élevés restent ouverts.',
    autoReviewPr: 'Analyse automatiquement les nouvelles PR et publie les commentaires sur GitHub.',
    terminalLock: 'Exécute des commandes autorisées en toute sécurité dans ce dépôt.',
    sidebarToggle: 'Afficher ou masquer la barre latérale (Ctrl+B).',
    cmdPalette: 'Rechercher des actions, fichiers et onglets (Ctrl+K).',
    aiDrawer: 'Ouvrir ou fermer l’assistant IA (Ctrl+L).',
    settingsBtn: 'Ouvrir les préférences CodePulse (Ctrl+,).'
  },
  de: {
    verdict: 'Gesamtempfehlung basierend auf kritischen/hohen Blockern und Verifizierung.',
    mergeGate: 'Blockiert den Merge, solange kritische oder hohe Blocker offen sind.',
    autoReviewPr: 'Prüft neue GitHub-PRs automatisch und postet Kommentare.',
    terminalLock: 'Führt sichere freigegebene Befehle strikt in diesem Repo-Ordner aus.',
    sidebarToggle: 'Seitenleiste ein- oder ausblenden (Strg+B).',
    cmdPalette: 'Aktionen, Dateien und Tabs durchsuchen (Strg+K).',
    aiDrawer: 'KI-Assistenten ein- oder ausblenden (Strg+L).',
    settingsBtn: 'CodePulse-Einstellungen öffnen (Strg+,).'
  },
  zh: {
    verdict: '基于严重/高危阻断项与二次验证结果的总体合并建议。',
    mergeGate: '当存在未修复的严重或高危问题时阻止合并。',
    autoReviewPr: '自动扫描新增或更新的 GitHub PR 并发布评审意见。',
    terminalLock: '仅在此仓库目录内安全运行白名单开发命令。',
    sidebarToggle: '显示或隐藏左侧栏 (Ctrl+B)。',
    cmdPalette: '搜索操作、文件与标签页 (Ctrl+K)。',
    aiDrawer: '打开或关闭 AI 助手侧边栏 (Ctrl+L)。',
    settingsBtn: '打开 CodePulse 设置 (Ctrl+,)。'
  },
  ja: {
    verdict: '重大・高リスクのブロッカーと検証結果に基づく総合判定。',
    mergeGate: '未解決の重大または高リスク問題が残っている場合マージをブロックします。',
    autoReviewPr: '更新された GitHub PR を自動スキャンしてコメントを投稿します。',
    terminalLock: 'このリポジトリフォルダ内でのみ安全な許可コマンドを実行します。',
    sidebarToggle: 'サイドバーの表示/非表示を切り替えます (Ctrl+B)。',
    cmdPalette: '操作、ファイル、タブを検索します (Ctrl+K)。',
    aiDrawer: 'AI アシスタントドロワーを切り替えます (Ctrl+L)。',
    settingsBtn: 'CodePulse 設定を開きます (Ctrl+,)。'
  },
  pt: {
    verdict: 'Recomendação geral com base nos bloqueios críticos/altos e verificações.',
    mergeGate: 'Bloqueia o merge enquanto houver falhas críticas ou altas em aberto.',
    autoReviewPr: 'Analisa novos PRs do GitHub automaticamente e comenta.',
    terminalLock: 'Executa comandos seguros permitidos apenas dentro desta pasta.',
    sidebarToggle: 'Mostrar ou ocultar a barra lateral (Ctrl+B).',
    cmdPalette: 'Pesquisar ações, arquivos e abas (Ctrl+K).',
    aiDrawer: 'Abrir ou fechar o assistente de IA (Ctrl+L).',
    settingsBtn: 'Abrir preferências do CodePulse (Ctrl+,).'
  },
  ko: {
    verdict: '치명적/높음 차단 항목 및 검증 결과를 반영한 종합 병합 권고입니다.',
    mergeGate: '미해결 치명적/높음 문제가 남아 있으면 병합을 차단합니다.',
    autoReviewPr: '새 GitHub PR을 자동 스캔하고 리뷰 코멘트를 게시합니다.',
    terminalLock: '이 저장소 폴더 내에서만 허용된 안전 명령을 실행합니다.',
    sidebarToggle: '왼쪽 사이드바 표시/숨기기 (Ctrl+B).',
    cmdPalette: '작업, 파일 및 탭 검색 (Ctrl+K).',
    aiDrawer: 'AI 어시스턴트 서랍 열기/닫기 (Ctrl+L).',
    settingsBtn: 'CodePulse 설정 열기 (Ctrl+,).'
  }
};

export function tipText(key: string): string {
  const lang = state.lang || 'en';
  return TIP_TRANSLATIONS[lang]?.[key] || TIP_TRANSLATIONS.en[key] || '';
}

let tipEl: HTMLElement | null = null;
let showTimer: ReturnType<typeof setTimeout> | null = null;
let currentAnchor: HTMLElement | null = null;
let initialized = false;

export function hideTooltip(): void {
  if (showTimer) {
    clearTimeout(showTimer);
    showTimer = null;
  }
  currentAnchor = null;
  if (tipEl) {
    tipEl.classList.remove('is-visible');
    try {
      (tipEl as HTMLElement & { hidePopover?: () => void }).hidePopover?.();
    } catch {
      // Ignore popover close error
    }
    tipEl.remove();
    tipEl = null;
  }
}

function positionAndShow(anchor: HTMLElement, text: string): void {
  hideTooltip();
  currentAnchor = anchor;

  const box = document.createElement('div');
  box.className = 'cp-tooltip';
  box.setAttribute('role', 'tooltip');
  box.textContent = text;

  const modal = anchor.closest('dialog[open]') as HTMLElement | null;
  let usedPopover = false;
  try {
    box.setAttribute('popover', 'manual');
    document.body.appendChild(box);
    (box as HTMLElement & { showPopover?: () => void }).showPopover?.();
    usedPopover = true;
  } catch {
    box.removeAttribute('popover');
    (modal ?? document.body).appendChild(box);
  }
  if (!usedPopover && !box.parentElement) {
    (modal ?? document.body).appendChild(box);
  }
  tipEl = box;

  // `@floating-ui/dom` flip + shift keeps tooltips fully on-screen at 1280x800 and in RTL Arabic
  box.style.left = '0px';
  box.style.top = '0px';
  void computePosition(anchor, box, {
    strategy: 'fixed',
    placement: 'top',
    middleware: [offset(8), flip({ padding: 8, fallbackPlacements: ['bottom', 'right', 'left'] }), shift({ padding: 8 })]
  })
    .then(({ x, y }) => {
      if (tipEl !== box) return;
      box.style.left = `${Math.round(x)}px`;
      box.style.top = `${Math.round(y)}px`;
      requestAnimationFrame(() => box.classList.add('is-visible'));
    })
    .catch(() => {
      box.classList.add('is-visible');
    });
}

function isSuppressedTooltipTarget(el: HTMLElement): boolean {
  return Boolean(el.closest('#appMenuBar') || el.classList.contains('menubar-btn') || el.hasAttribute('data-no-tip'));
}

function resolveAnchorText(el: HTMLElement): string {
  if (isSuppressedTooltipTarget(el)) return '';
  const key = el.dataset.tipKey;
  if (key) {
    const localized = tipText(key);
    if (localized) return localized;
  }
  if (el.dataset.tip) {
    return el.dataset.tip.trim();
  }
  const titleAttr = el.getAttribute('title')?.trim();
  if (titleAttr) {
    // Promote native title to data-tip so delayed browser tooltips never duplicate or lag
    el.dataset.tip = titleAttr;
    el.removeAttribute('title');
    return titleAttr;
  }
  return '';
}

const TIP_SELECTOR =
  '[data-tip], [data-tip-key], button[title]:not(.menubar-btn):not([data-no-tip]), a[title]:not([data-no-tip]), select[title]:not([data-no-tip]), input[title]:not([data-no-tip]), .switch-row[title], .toggle-pill[title], .pill[title], .status-item[title]';

export function initHoverTooltips(): void {
  if (initialized) return;
  initialized = true;

  document.addEventListener(
    'mouseover',
    (ev) => {
      const target = (ev.target as HTMLElement | null)?.closest<HTMLElement>(TIP_SELECTOR);
      if (!target || isSuppressedTooltipTarget(target)) return;
      if (target === currentAnchor && tipEl) return;
      const text = resolveAnchorText(target);
      if (!text) return;
      if (showTimer) clearTimeout(showTimer);
      showTimer = setTimeout(() => positionAndShow(target, text), 85);
    },
    { passive: true }
  );

  document.addEventListener(
    'mouseout',
    (ev) => {
      if (!currentAnchor && !showTimer) return;
      const related = ev.relatedTarget as HTMLElement | null;
      if (currentAnchor && related && currentAnchor.contains(related)) return;
      hideTooltip();
    },
    { passive: true }
  );

  document.addEventListener(
    'focusin',
    (ev) => {
      const target = (ev.target as HTMLElement | null)?.closest<HTMLElement>(TIP_SELECTOR);
      if (!target || isSuppressedTooltipTarget(target)) return;
      const text = resolveAnchorText(target);
      if (text) positionAndShow(target, text);
    },
    { passive: true }
  );

  document.addEventListener('focusout', () => hideTooltip(), { passive: true });
  document.addEventListener('scroll', () => hideTooltip(), { passive: true, capture: true });
  document.addEventListener('pointerdown', () => hideTooltip(), { passive: true, capture: true });
  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') hideTooltip();
  });
}
