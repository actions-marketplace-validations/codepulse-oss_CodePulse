import { promoteToastStackTopLayer } from './api';
import { closeFloatingDropdown, isPointInsideActiveDropdown } from './components/dropdown-portal';
import { closeCustomSelectMenus } from './custom-select';
import { hideTooltip } from './tooltip';

export interface SafeShowModalOptions {
  /** Allow opening above an already-open modal (used for system confirm/prompt alerts). */
  allowStacked?: boolean;
  /** Optional selector inside the dialog to receive initial focus. */
  focusSelector?: string;
}

const BACKDROP_HOOKED_ATTR = 'data-cp-backdrop-bound';

/**
 * Dismisses every transient Top-Layer / portal overlay (dropdown popovers, custom-select
 * popovers, and hover tooltips) so opening any <dialog> modal never fights with stale
 * pointer/focus traps or renders behind an open popover.
 */
export function prepareTopLayerForModal(): void {
  hideTooltip();
  closeCustomSelectMenus();
  closeFloatingDropdown();
  if (typeof document === 'undefined') return;
  try {
    document.querySelectorAll<HTMLElement>('[popover]:popover-open').forEach((el) => {
      if (el.id === 'toastStack' || el.tagName === 'DIALOG') return;
      try {
        (el as HTMLElement & { hidePopover?: () => void }).hidePopover?.();
      } catch {
        // ignore elements whose popover already closed
      }
      el.classList.add('hidden');
    });
  } catch {
    // `:popover-open` unsupported in older DOM shims
  }
}

function resolveDialogElement(target: string | HTMLDialogElement | null): HTMLDialogElement | null {
  if (!target) return null;
  if (typeof target === 'string') {
    const el = document.getElementById(target);
    return el instanceof HTMLDialogElement || el?.tagName === 'DIALOG' ? (el as HTMLDialogElement) : null;
  }
  return target;
}

/**
 * Canonically opens any HTMLDialogElement after clearing transient overlays, reconciling
 * stale non-modal `open` attributes, and optionally closing conflicting open dialogs.
 */
export function safeShowModal(
  target: string | HTMLDialogElement | null,
  opts: SafeShowModalOptions = {}
): HTMLDialogElement | null {
  const dlg = resolveDialogElement(target);
  if (!dlg || !dlg.isConnected) return null;

  prepareTopLayerForModal();

  if (!opts.allowStacked) {
    document.querySelectorAll<HTMLDialogElement>('dialog[open]').forEach((other) => {
      if (other !== dlg) {
        try {
          other.close();
        } catch {
          other.removeAttribute('open');
        }
      }
    });
  }

  // Recover if `open` attribute was left dangling without a top-layer `:modal` state
  let isTrueModal = false;
  try {
    isTrueModal = dlg.open && dlg.matches(':modal');
  } catch {
    isTrueModal = dlg.open;
  }
  if (dlg.hasAttribute('open') && !isTrueModal) {
    try {
      dlg.close();
    } catch {
      dlg.removeAttribute('open');
    }
  }

  if (!dlg.open) {
    try {
      dlg.showModal();
    } catch {
      // Fallback: force close any blocking state and retry once
      dlg.removeAttribute('open');
      dlg.showModal();
    }
  }

  if (!dlg.hasAttribute(BACKDROP_HOOKED_ATTR)) {
    dlg.setAttribute(BACKDROP_HOOKED_ATTR, '1');
    dlg.addEventListener('click', (ev) => {
      if (dlg.dataset.noBackdropClose === '1' || ev.target !== dlg) return;
      const r = dlg.getBoundingClientRect();
      const inside = ev.clientX >= r.left && ev.clientX <= r.right && ev.clientY >= r.top && ev.clientY <= r.bottom;
      if (!inside) {
        if (dlg.id === 'onboardingModal') {
          const w = window as unknown as { finishOnboardingLater?: () => Promise<void> };
          if (w.finishOnboardingLater) {
            void w.finishOnboardingLater();
            return;
          }
        }
        safeCloseModal(dlg);
      }
    });
  }

  promoteToastStackTopLayer();

  if (typeof requestAnimationFrame === 'function') {
    requestAnimationFrame(() => {
      if (!dlg.open) return;
      if (opts.focusSelector) {
        const targetEl = dlg.querySelector<HTMLElement>(opts.focusSelector);
        if (targetEl && typeof targetEl.focus === 'function') {
          targetEl.focus({ preventScroll: true });
          return;
        }
      }
      if (!dlg.contains(document.activeElement)) {
        const firstFocusable = dlg.querySelector<HTMLElement>(
          'button:not([disabled]):not(.hidden), [href], input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
        );
        firstFocusable?.focus({ preventScroll: true });
      }
    });
  }

  return dlg;
}

export function safeCloseModal(target: string | HTMLDialogElement | null): void {
  const dlg = resolveDialogElement(target);
  hideTooltip();
  closeCustomSelectMenus();
  closeFloatingDropdown();
  if (!dlg) return;
  if (dlg.open || dlg.hasAttribute('open')) {
    try {
      dlg.close();
    } catch {
      dlg.removeAttribute('open');
    }
  }
  promoteToastStackTopLayer();
}

let overlayHandlersInstalled = false;

/**
 * Installs capture-phase outside-pointerdown dismissal for tooltips, dropdown menus, and
 * custom-select menus WITHOUT cancelling propagation — guaranteeing the very 1st click
 * on any topbar button (#settingsBtn, etc.) opens immediately even while an overlay was open.
 */
export function initGlobalOverlayDismissHandlers(): void {
  if (overlayHandlersInstalled || typeof document === 'undefined') return;
  overlayHandlersInstalled = true;

  document.addEventListener(
    'pointerdown',
    (ev) => {
      hideTooltip();
      const target = ev.target as HTMLElement | null;
      if (!target) return;

      if (!target.closest('.cp-select-wrap') && !target.closest('.cp-select-menu')) {
        closeCustomSelectMenus();
      }
      if (!isPointInsideActiveDropdown(target)) {
        closeFloatingDropdown();
      }
    },
    true
  );

  window.addEventListener('blur', () => {
    hideTooltip();
  });
}

function getOrCreateSystemDialog(id: string): HTMLDialogElement {
  let dlg = document.getElementById(id) as HTMLDialogElement | null;
  if (!dlg) {
    dlg = document.createElement('dialog');
    dlg.id = id;
    dlg.className = 'modal cp-system-dialog';
    dlg.dataset.noBackdropClose = '0';
    document.body.appendChild(dlg);
  }
  return dlg;
}

/**
 * Non-blocking, theme-consistent in-app confirmation modal replacing native window.confirm()
 * (which freezes Electron focus / modal stacking).
 */
export function safeConfirmDialog(
  message: string,
  opts: { title?: string; confirmText?: string; cancelText?: string; danger?: boolean } = {}
): Promise<boolean> {
  return new Promise((resolve) => {
    const dlg = getOrCreateSystemDialog('cpConfirmDialog');
    dlg.setAttribute('role', 'alertdialog');
    dlg.setAttribute('aria-modal', 'true');
    dlg.setAttribute('aria-labelledby', 'cpConfirmTitle');
    dlg.innerHTML = '';

    const card = document.createElement('div');
    card.className = 'modal-card';
    card.style.maxWidth = '440px';

    const hdr = document.createElement('div');
    hdr.className = 'modal-hdr';
    const h3 = document.createElement('h3');
    h3.id = 'cpConfirmTitle';
    h3.textContent = opts.title || 'Confirm Action';
    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'btn btn-ghost btn-sm';
    closeBtn.textContent = '✕';
    hdr.appendChild(h3);
    hdr.appendChild(closeBtn);

    const body = document.createElement('div');
    body.className = 'form-stack';
    const p = document.createElement('p');
    p.style.margin = '0';
    p.style.lineHeight = '1.5';
    p.textContent = message;
    body.appendChild(p);

    const actions = document.createElement('div');
    actions.className = 'modal-actions';
    actions.style.marginTop = '12px';
    const cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.className = 'btn btn-secondary';
    cancelBtn.textContent = opts.cancelText || 'Cancel';
    const okBtn = document.createElement('button');
    okBtn.type = 'button';
    okBtn.className = opts.danger ? 'btn btn-danger' : 'btn btn-primary';
    okBtn.textContent = opts.confirmText || 'Confirm';
    actions.appendChild(cancelBtn);
    actions.appendChild(okBtn);
    body.appendChild(actions);

    card.appendChild(hdr);
    card.appendChild(body);
    dlg.appendChild(card);

    let settled = false;
    const finish = (val: boolean) => {
      if (settled) return;
      settled = true;
      safeCloseModal(dlg);
      resolve(val);
    };

    closeBtn.onclick = () => finish(false);
    cancelBtn.onclick = () => finish(false);
    okBtn.onclick = () => finish(true);
    dlg.oncancel = (ev) => {
      ev.preventDefault();
      finish(false);
    };
    dlg.onclose = () => {
      if (!settled) {
        settled = true;
        resolve(false);
      }
    };

    safeShowModal(dlg, { allowStacked: true, focusSelector: 'button.btn-primary, button.btn-danger' });
  });
}

/**
 * Non-blocking, theme-consistent input dialog replacing native window.prompt().
 */
export function safePromptDialog(
  message: string,
  defaultValue = '',
  opts: { title?: string; confirmText?: string; cancelText?: string; placeholder?: string } = {}
): Promise<string | null> {
  return new Promise((resolve) => {
    const dlg = getOrCreateSystemDialog('cpPromptDialog');
    dlg.setAttribute('aria-modal', 'true');
    dlg.setAttribute('aria-labelledby', 'cpPromptTitle');
    dlg.innerHTML = '';

    const card = document.createElement('div');
    card.className = 'modal-card';
    card.style.maxWidth = '460px';

    const hdr = document.createElement('div');
    hdr.className = 'modal-hdr';
    const h3 = document.createElement('h3');
    h3.id = 'cpPromptTitle';
    h3.textContent = opts.title || 'Input Required';
    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'btn btn-ghost btn-sm';
    closeBtn.textContent = '✕';
    hdr.appendChild(h3);
    hdr.appendChild(closeBtn);

    const form = document.createElement('form');
    form.className = 'form-stack';
    const p = document.createElement('p');
    p.style.margin = '0';
    p.style.lineHeight = '1.5';
    p.textContent = message;
    const input = document.createElement('input');
    input.type = 'text';
    input.className = 'input';
    input.value = defaultValue;
    if (opts.placeholder) input.placeholder = opts.placeholder;

    const actions = document.createElement('div');
    actions.className = 'modal-actions';
    actions.style.marginTop = '10px';
    const cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.className = 'btn btn-secondary';
    cancelBtn.textContent = opts.cancelText || 'Cancel';
    const okBtn = document.createElement('button');
    okBtn.type = 'submit';
    okBtn.className = 'btn btn-primary';
    okBtn.textContent = opts.confirmText || 'Submit';
    actions.appendChild(cancelBtn);
    actions.appendChild(okBtn);

    form.appendChild(p);
    form.appendChild(input);
    form.appendChild(actions);

    card.appendChild(hdr);
    card.appendChild(form);
    dlg.appendChild(card);

    let settled = false;
    const finish = (val: string | null) => {
      if (settled) return;
      settled = true;
      safeCloseModal(dlg);
      resolve(val);
    };

    closeBtn.onclick = () => finish(null);
    cancelBtn.onclick = () => finish(null);
    form.onsubmit = (ev) => {
      ev.preventDefault();
      finish(input.value);
    };
    dlg.oncancel = (ev) => {
      ev.preventDefault();
      finish(null);
    };
    dlg.onclose = () => {
      if (!settled) {
        settled = true;
        resolve(null);
      }
    };

    safeShowModal(dlg, { allowStacked: true, focusSelector: 'input.input' });
    requestAnimationFrame(() => input.select());
  });
}
