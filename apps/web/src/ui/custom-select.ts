/**
 * Reusable accessible, theme-aware custom frosted dropdown replacement for native <select>.
 * Keeps the underlying <select> synchronized so direct `.value` reads, `onchange`,
 * dynamic `<option>` updates, and Playwright `page.selectOption()` continue working identically.
 */
import { computePosition, flip, offset, shift, size } from '@floating-ui/dom';

const UPGRADED_ATTR = 'data-cp-select-upgraded';
let activePopup: HTMLElement | null = null;
let activeCleanup: (() => void) | null = null;
let initializedGlobalListeners = false;

export function closeCustomSelectMenus(): void {
  if (activeCleanup) {
    activeCleanup();
    activeCleanup = null;
  }
  if (activePopup) {
    try {
      (activePopup as HTMLElement & { hidePopover?: () => void }).hidePopover?.();
    } catch {
      // Ignore if popover was not open in Top Layer
    }
    activePopup.remove();
    activePopup = null;
  }
}

function getSelectedLabel(select: HTMLSelectElement): string {
  const opt = select.selectedOptions?.[0] ?? select.options[select.selectedIndex];
  return (opt?.textContent || select.value || 'Select...').trim();
}

export function syncCustomSelectFace(select: HTMLSelectElement): void {
  const wrap = select.closest('.cp-select-wrap');
  const faceText = wrap?.querySelector<HTMLElement>('.cp-select-face-text');
  const nextLabel = getSelectedLabel(select);
  if (faceText && faceText.textContent !== nextLabel) {
    faceText.textContent = nextLabel;
  }
  if (wrap && wrap.classList.contains('is-disabled') !== select.disabled) {
    wrap.classList.toggle('is-disabled', select.disabled);
  }
}

function openCustomSelectMenu(select: HTMLSelectElement): void {
  closeCustomSelectMenus();
  if (select.disabled) return;

  const wrap = select.closest('.cp-select-wrap') as HTMLElement | null;
  if (!wrap) return;
  wrap.classList.add('is-open');

  const rect = wrap.getBoundingClientRect();
  const popup = document.createElement('div');
  popup.className = 'cp-select-menu';
  popup.setAttribute('role', 'listbox');
  if (select.id) popup.dataset.for = select.id;

  let focusedIdx = Math.max(0, select.selectedIndex);
  const optionButtons: HTMLButtonElement[] = [];

  const appendOptionButton = (opt: HTMLOptionElement) => {
    const idx = optionButtons.length;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `cp-select-option${opt.selected ? ' is-selected' : ''}`;
    btn.dataset.value = opt.value;
    btn.setAttribute('role', 'option');
    btn.setAttribute('aria-selected', String(opt.selected));
    btn.disabled = opt.disabled;
    btn.textContent = opt.textContent || opt.value;
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      if (opt.disabled) return;
      const changed = select.value !== opt.value;
      select.value = opt.value;
      select.dispatchEvent(new Event('change', { bubbles: true }));
      if (!changed && select.id === 'settingsSoundFxPreset') {
        (window as unknown as { onSoundFxPresetSelected?: () => void }).onSoundFxPresetSelected?.();
      }
      syncCustomSelectFace(select);
      closeCustomSelectMenus();
    });
    optionButtons.push(btn);
    popup.appendChild(btn);
    if (opt.selected) focusedIdx = idx;
  };

  Array.from(select.children).forEach((child) => {
    if (child.tagName === 'OPTGROUP') {
      const grp = child as HTMLOptGroupElement;
      if (grp.label) {
        const hdr = document.createElement('div');
        hdr.className = 'cp-select-group-label';
        hdr.textContent = grp.label;
        popup.appendChild(hdr);
      }
      Array.from(grp.children).forEach((sub) => {
        if (sub.tagName === 'OPTION') appendOptionButton(sub as HTMLOptionElement);
      });
    } else if (child.tagName === 'OPTION') {
      appendOptionButton(child as HTMLOptionElement);
    }
  });

  // Mount inside open <dialog> Top Layer via popover="manual" (with open-dialog DOM fallback)
  const openDialog = select.closest('dialog[open]') as HTMLElement | null;
  const hostLayer = openDialog ?? document.body;
  let promotedToPopover = false;
  try {
    popup.setAttribute('popover', 'manual');
    hostLayer.appendChild(popup);
    (popup as HTMLElement & { showPopover?: () => void }).showPopover?.();
    promotedToPopover = true;
  } catch {
    popup.removeAttribute('popover');
    if (!popup.parentElement) hostLayer.appendChild(popup);
  }
  if (!promotedToPopover && !popup.parentElement) {
    hostLayer.appendChild(popup);
  }
  activePopup = popup;

  const menuWidth = Math.max(rect.width, Math.min(340, popup.offsetWidth || rect.width));
  popup.style.width = `${Math.round(menuWidth)}px`;
  popup.style.left = '0px';
  popup.style.top = '0px';
  // `@floating-ui/dom`: flip above when no room below, shift inside viewport (LTR + RTL Arabic safe)
  void computePosition(wrap, popup, {
    strategy: 'fixed',
    placement: 'bottom-start',
    middleware: [
      offset(4),
      flip({ padding: 8, fallbackPlacements: ['top-start'] }),
      shift({ padding: 8 }),
      size({
        padding: 8,
        apply({ availableHeight, elements }) {
          elements.floating.style.maxHeight = `${Math.max(120, Math.min(280, Math.floor(availableHeight)))}px`;
        }
      })
    ]
  })
    .then(({ x, y }) => {
      if (activePopup !== popup) return;
      popup.style.left = `${Math.round(x)}px`;
      popup.style.top = `${Math.round(y)}px`;
    })
    .catch(() => {
      popup.style.left = `${Math.round(Math.max(8, Math.min(rect.left, window.innerWidth - menuWidth - 8)))}px`;
      popup.style.top = `${Math.round(Math.min(window.innerHeight - 288, rect.bottom + 4))}px`;
    });

  const highlightIdx = (idx: number) => {
    focusedIdx = (idx + optionButtons.length) % Math.max(1, optionButtons.length);
    optionButtons.forEach((b, i) => b.classList.toggle('is-highlighted', i === focusedIdx));
    optionButtons[focusedIdx]?.scrollIntoView({ block: 'nearest' });
  };
  highlightIdx(focusedIdx);

  const onKeyDown = (e: KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      closeCustomSelectMenus();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      highlightIdx(focusedIdx + 1);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      highlightIdx(focusedIdx - 1);
    } else if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      optionButtons[focusedIdx]?.click();
    }
  };

  window.addEventListener('keydown', onKeyDown, true);
  activeCleanup = () => {
    wrap.classList.remove('is-open');
    window.removeEventListener('keydown', onKeyDown, true);
  };
}

export function upgradeSelectElement(select: HTMLSelectElement): void {
  if (select.multiple || select.size > 1 || select.dataset.noCustomSelect === 'true') return;
  if (select.getAttribute(UPGRADED_ATTR) === '1') {
    syncCustomSelectFace(select);
    return;
  }
  select.setAttribute(UPGRADED_ATTR, '1');

  const wrap = document.createElement('div');
  wrap.className = 'cp-select-wrap';
  if (select.classList.contains('header-ai-select')) {
    wrap.classList.add('cp-select-compact');
  }

  const parent = select.parentNode;
  if (!parent) return;
  parent.insertBefore(wrap, select);
  wrap.appendChild(select);

  const face = document.createElement('div');
  face.className = 'cp-select-face';
  face.setAttribute('aria-hidden', 'true');
  const labelSpan = document.createElement('span');
  labelSpan.className = 'cp-select-face-text';
  labelSpan.textContent = getSelectedLabel(select);

  const caret = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  caret.setAttribute('width', '12');
  caret.setAttribute('height', '12');
  caret.setAttribute('viewBox', '0 0 24 24');
  caret.setAttribute('fill', 'none');
  caret.setAttribute('stroke', 'currentColor');
  caret.setAttribute('stroke-width', '2');
  caret.classList.add('cp-select-caret');
  const poly = document.createElementNS('http://www.w3.org/2000/svg', 'polyline');
  poly.setAttribute('points', '6 9 12 15 18 9');
  caret.appendChild(poly);

  face.appendChild(labelSpan);
  face.appendChild(caret);
  wrap.appendChild(face);

  select.classList.add('cp-native-select');

  select.addEventListener('mousedown', (ev) => {
    if (ev.button !== 0) return;
    ev.preventDefault();
    if (activePopup && activePopup.dataset.for === select.id && select.id) {
      closeCustomSelectMenus();
      return;
    }
    select.focus();
    openCustomSelectMenu(select);
  });

  select.addEventListener('keydown', (ev) => {
    if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp' || ev.key === 'Enter' || ev.key === ' ') {
      if (!activePopup) {
        ev.preventDefault();
        openCustomSelectMenu(select);
      }
    }
  });

  select.addEventListener('change', () => syncCustomSelectFace(select));

  // Keep face synchronized when options/values are mutated dynamically by JS
  const optObserver = new MutationObserver(() => syncCustomSelectFace(select));
  optObserver.observe(select, { childList: true, subtree: true, attributes: true });
}

export function initCustomSelects(root: Document | HTMLElement = document): void {
  if (!initializedGlobalListeners) {
    initializedGlobalListeners = true;
    document.addEventListener(
      'pointerdown',
      (ev) => {
        const target = ev.target as HTMLElement | null;
        if (!target?.closest('.cp-select-wrap') && !target?.closest('.cp-select-menu')) {
          closeCustomSelectMenus();
        }
      },
      { passive: true, capture: true }
    );
    document.addEventListener('click', (ev) => {
      const target = ev.target as HTMLElement | null;
      if (!target?.closest('.cp-select-wrap') && !target?.closest('.cp-select-menu')) {
        closeCustomSelectMenus();
      }
    });
    window.addEventListener('resize', () => closeCustomSelectMenus());
    let domSyncPending = false;
    const domObserver = new MutationObserver(() => {
      if (domSyncPending) return;
      domSyncPending = true;
      queueMicrotask(() => {
        domSyncPending = false;
        document.querySelectorAll<HTMLSelectElement>(`select:not([${UPGRADED_ATTR}="1"])`).forEach((sel) => {
          upgradeSelectElement(sel);
        });
      });
    });
    domObserver.observe(document.body, { childList: true, subtree: true });
  }
  root.querySelectorAll<HTMLSelectElement>('select').forEach((sel) => upgradeSelectElement(sel));
}
