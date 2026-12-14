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

export { toggleAmbientParticlesUi, resolveParticleSignature, type AmbientParticleSignature, type AmbientParticleToggleOptions } from './ambient-particles';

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
