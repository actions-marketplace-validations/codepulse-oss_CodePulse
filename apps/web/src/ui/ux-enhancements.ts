import autoAnimate from '@formkit/auto-animate';
import { animate } from 'motion';
import confetti from 'canvas-confetti';
import Split from 'split.js';
import Sortable from 'sortablejs';
import Panzoom from '@panzoom/panzoom';
import rough from 'roughjs';
import { toPng } from 'html-to-image';
import { showToast } from './api';

function isReducedMotionActive(): boolean {
  return (
    document.documentElement.classList.contains('reduced-motion') ||
    (typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches)
  );
}

/**
 * Attach `@formkit/auto-animate` strictly on non-virtualized compact lists
 * (`#repoList`, `#compareModelsCheckboxes`). NEVER attach to virtualized `#findingsList`.
 */
export function initSafeAutoAnimateLists(): void {
  if (isReducedMotionActive()) return;
  for (const id of ['repoList', 'compareModelsCheckboxes']) {
    const el = document.getElementById(id);
    if (el && !el.dataset.autoAnimated) {
      autoAnimate(el, { duration: 180 });
      el.dataset.autoAnimated = '1';
    }
  }
}

/**
 * Run a crisp WAAPI spring/ease entrance via `motion` on tab panel switches or modals.
 */
export function animateSurfaceEntrance(el: HTMLElement | null): void {
  if (!el || isReducedMotionActive()) return;
  try {
    const controls = animate(el, { opacity: [0.65, 1], transform: ['translateY(4px)', 'translateY(0px)'] }, { duration: 0.18 });
    void controls.finished?.then(() => {
      el.style.transform = '';
      el.style.opacity = '';
    }).catch(() => undefined);
  } catch {
    // Graceful no-op under headless/test DOM environments
  }
}

/**
 * Fire subtle non-intrusive celebration burst when reaching a 100/100 Pulse Score or green Merge Gate.
 */
export function celebrateGreenPassUi(): void {
  if (isReducedMotionActive()) return;
  try {
    void confetti({
      particleCount: 48,
      spread: 60,
      origin: { y: 0.72 }
    });
  } catch {
    // ignore canvas unavailability in headless browsers
  }
}

let activeParticlesContainer: { destroy: () => void; pause?: () => void; play?: () => void } | null = null;
let particlesInitSeq = 0;
let particlesLifecycleBound = false;

function buildParticlePresetOptions(themeId: string): Record<string, unknown> {
  const id = String(themeId || 'obsidian').toLowerCase();
  if (id === 'pink' || id === 'blush' || id === 'rose') {
    return {
      fullScreen: { enable: false },
      detectRetina: true,
      particles: {
        number: { value: 26 },
        color: { value: ['#fda4af', '#f472b6', '#fbcfe8'] },
        shape: { type: 'circle' },
        size: { value: { min: 2, max: 4.5 } },
        move: { enable: true, speed: 0.85, direction: 'bottom-right', outModes: { default: 'out' }, random: true },
        opacity: { value: { min: 0.35, max: 0.75 } }
      }
    };
  }
  if (id === 'emerald' || id === 'forest') {
    return {
      fullScreen: { enable: false },
      detectRetina: true,
      particles: {
        number: { value: 32 },
        color: { value: ['#10b981', '#34d399', '#22c55e'] },
        shape: { type: 'square' },
        size: { value: { min: 1.5, max: 3 } },
        move: { enable: true, speed: 1.4, direction: 'bottom', straight: true, outModes: { default: 'out' } },
        opacity: { value: { min: 0.25, max: 0.65 } }
      }
    };
  }
  if (id === 'cyber' || id === 'synthwave' || id === 'tokyo' || id === 'dracula') {
    return {
      fullScreen: { enable: false },
      detectRetina: true,
      particles: {
        number: { value: 28 },
        color: { value: ['#7aa2f7', '#bd93f9', '#38bdf8'] },
        links: { enable: true, distance: 120, color: '#7aa2f7', opacity: 0.3, width: 1 },
        size: { value: { min: 1.5, max: 3 } },
        move: { enable: true, speed: 0.6, direction: 'none', outModes: { default: 'bounce' } },
        opacity: { value: 0.55 }
      }
    };
  }
  if (id === 'amber' || id === 'gruvbox') {
    return {
      fullScreen: { enable: false },
      detectRetina: true,
      particles: {
        number: { value: 26 },
        color: { value: ['#f59e0b', '#fb923c', '#fabd2f'] },
        shape: { type: 'circle' },
        size: { value: { min: 1.5, max: 3.5 } },
        move: { enable: true, speed: 0.9, direction: 'top', outModes: { default: 'out' } },
        opacity: { value: { min: 0.3, max: 0.7 } }
      }
    };
  }
  if (id === 'light' || id === 'paper' || id === 'solarized') {
    return {
      fullScreen: { enable: false },
      detectRetina: true,
      particles: {
        number: { value: 22 },
        color: { value: ['#334155', '#475569', '#64748b'] },
        shape: { type: 'triangle' },
        size: { value: { min: 2, max: 4 } },
        move: { enable: true, speed: 0.45, direction: 'none', outModes: { default: 'out' } },
        opacity: { value: 0.4 }
      }
    };
  }
  return {
    fullScreen: { enable: false },
    detectRetina: true,
    particles: {
      number: { value: 24 },
      color: { value: ['#cbd5e1', '#94a3b8', '#e2e8f0'] },
      size: { value: { min: 1, max: 2.5 } },
      move: { enable: true, speed: 0.45 },
      opacity: { value: 0.5 }
    }
  };
}

function bindParticleLifecycleListeners(): void {
  if (particlesLifecycleBound || typeof document === 'undefined') return;
  particlesLifecycleBound = true;
  document.addEventListener('visibilitychange', () => {
    if (!activeParticlesContainer) return;
    if (document.hidden) activeParticlesContainer.pause?.();
    else activeParticlesContainer.play?.();
  });
  window.addEventListener('blur', () => {
    activeParticlesContainer?.pause?.();
  });
  window.addEventListener('focus', () => {
    if (!document.hidden) activeParticlesContainer?.play?.();
  });
}

/**
 * Initialize `@tsparticles/slim` subtle ambient canvas strictly opt-in (OFF by default).
 * Reuses the canonical `#cpAmbientParticles` container ID cleanly across rapid toggles & theme changes.
 */
export async function toggleAmbientParticlesUi(enable: boolean, themeId?: string): Promise<void> {
  const seq = ++particlesInitSeq;
  try {
    localStorage.setItem('codepulse_particles_enabled', enable ? '1' : '0');
  } catch {
    // ignore storage errors
  }

  if (activeParticlesContainer) {
    try {
      activeParticlesContainer.destroy();
    } catch {
      // ignore destroy error
    }
    activeParticlesContainer = null;
  }

  const existing = document.getElementById('cpAmbientParticles');
  if (!enable || isReducedMotionActive()) {
    existing?.remove();
    return;
  }

  const { tsParticles } = await import('@tsparticles/engine');
  const { loadSlim } = await import('@tsparticles/slim');
  await loadSlim(tsParticles);
  if (seq !== particlesInitSeq) return;

  let host = document.getElementById('cpAmbientParticles');
  if (!host) {
    host = document.createElement('div');
    host.id = 'cpAmbientParticles';
    host.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:15;opacity:0.38;overflow:hidden';
    document.body.prepend(host);
  } else {
    host.replaceChildren();
    host.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:15;opacity:0.38;overflow:hidden';
  }

  const activeTheme = themeId || document.documentElement.getAttribute('data-theme') || 'obsidian';
  const container = await tsParticles.load({
    id: 'cpAmbientParticles',
    options: buildParticlePresetOptions(activeTheme) as never
  });

  if (seq !== particlesInitSeq) {
    try {
      container?.destroy();
    } catch {
      // ignore stale cleanup
    }
    return;
  }

  if (container) {
    activeParticlesContainer = container as unknown as { destroy: () => void; pause?: () => void; play?: () => void };
    bindParticleLifecycleListeners();
  }
}

/**
 * Attach Split.js draggable gutters cleanly on flex-based `.split-resizable` / `#trendsGraphSplit` containers
 * (never fighting `.cockpit-shell` CSS Grid layout).
 */
export function initSplitPanelGutters(leftId: string, rightId: string): void {
  if (typeof window === 'undefined' || window.innerWidth < 900) return;
  const left = document.getElementById(leftId);
  const right = document.getElementById(rightId);
  if (!left || !right || !left.parentElement || left.parentElement.dataset.splitBound) return;
  if (getComputedStyle(left.parentElement).display !== 'flex') return;
  left.parentElement.dataset.splitBound = '1';
  Split([`#${leftId}`, `#${rightId}`], {
    sizes: [50, 50],
    minSize: [240, 240],
    gutterSize: 6
  });
}

/**
 * Enable drag-and-drop reordering via SortableJS for AI Fallback Chain chips or repo items.
 */
export function initSortableFallbackList(containerId: string, onOrderChanged?: (items: string[]) => void): void {
  const el = document.getElementById(containerId);
  if (!el || el.dataset.sortableBound) return;
  el.dataset.sortableBound = '1';
  Sortable.create(el, {
    animation: 150,
    ghostClass: 'sortable-ghost',
    onEnd: () => {
      if (!onOrderChanged) return;
      const ordered = Array.from(el.children)
        .map((c) => (c as HTMLElement).dataset.sortKey || c.textContent?.trim() || '')
        .filter(Boolean);
      onOrderChanged(ordered);
    }
  });
}

const panzoomRegistry = new Map<string, ReturnType<typeof Panzoom>>();

/**
 * Attach interactive Panzoom (wheel zoom + mouse drag) and optional Rough.js sketch frame
 * to any rendered Mermaid diagram container.
 */
export function attachMermaidInteractiveControls(boxId: string): void {
  const box = document.getElementById(boxId);
  if (!box) return;
  const svg = box.querySelector('svg');
  if (!svg) return;
  try {
    const pz = Panzoom(svg as unknown as HTMLElement, { maxScale: 4, minScale: 0.45, step: 0.15 });
    panzoomRegistry.set(boxId, pz);
    box.addEventListener(
      'wheel',
      (e) => {
        if (e.ctrlKey || e.metaKey) pz.zoomWithWheel(e);
      },
      { passive: false }
    );
  } catch {
    // Graceful fallback if Panzoom element is detached
  }
}

export function panzoomBoxAction(boxId: string, factor: number): void {
  const pz = panzoomRegistry.get(boxId);
  if (!pz) return;
  if (factor === 1) {
    pz.reset();
    return;
  }
  const curScale = pz.getScale();
  pz.zoom(Math.max(0.45, Math.min(4, curScale * factor)), { animate: !isReducedMotionActive() });
}

export function toggleRoughSketchOnDiagram(boxId: string): void {
  const box = document.getElementById(boxId);
  const svg = box?.querySelector('svg');
  if (!box || !svg) return;
  const existing = box.querySelector('svg.cp-rough-overlay');
  if (existing) {
    existing.remove();
    return;
  }
  const rc = rough.svg(svg);
  const rect = svg.getBoundingClientRect();
  const w = Math.max(240, Math.round(rect.width || 600));
  const h = Math.max(120, Math.round(rect.height || 300));
  const frame = rc.rectangle(6, 6, w - 12, h - 12, {
    stroke: '#60a5fa',
    strokeWidth: 1.4,
    roughness: 1.8
  });
  frame.setAttribute('class', 'cp-rough-overlay-path');
  svg.appendChild(frame);
}

/**
 * Copy or download any UI card / dashboard / scorecard element cleanly as a crisp PNG image via `html-to-image`.
 */
export async function copyElementAsPngUi(selectorOrId: string, filename = 'codepulse-card.png'): Promise<void> {
  const target =
    document.getElementById(selectorOrId) ?? document.querySelector<HTMLElement>(selectorOrId);
  if (!target) {
    showToast('warn', 'Card element not visible yet.');
    return;
  }
  try {
    const dataUrl = await toPng(target, { pixelRatio: 2, cacheBust: true });
    if (navigator.clipboard && 'ClipboardItem' in window) {
      try {
        const blob = await (await fetch(dataUrl)).blob();
        await navigator.clipboard.write([new ClipboardItem({ 'image/png': blob })]);
        showToast('ok', 'Copied high-res card PNG to clipboard!');
        return;
      } catch {
        // Clipboard permission denied; fall through to download
      }
    }
    const a = document.createElement('a');
    a.href = dataUrl;
    a.download = filename;
    a.click();
    showToast('ok', `Exported ${filename}`);
  } catch (err) {
    showToast('err', `PNG export failed: ${(err as Error).message}`);
  }
}
