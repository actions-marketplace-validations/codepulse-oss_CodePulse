import { autoUpdate, computePosition, flip, offset, shift, type Placement } from '@floating-ui/dom';

interface ActivePopoverRecord {
  menu: HTMLElement;
  trigger: HTMLElement;
  cleanupAutoUpdate: (() => void) | null;
  originalParent: HTMLElement | null;
  nextSibling: Node | null;
  usedNativePopover: boolean;
}

const activePopovers = new Map<string, ActivePopoverRecord>();

function clearAncestorTransforms(el: HTMLElement | null): void {
  let cur: HTMLElement | null = el?.parentElement ?? null;
  while (cur && cur !== document.body) {
    if (cur.style.transform && cur.style.transform !== 'none') {
      cur.style.transform = '';
    }
    cur = cur.parentElement;
  }
}

export function closeFloatingDropdown(menuId?: string): void {
  const keys = menuId ? [menuId] : Array.from(activePopovers.keys());
  for (const id of keys) {
    const rec = activePopovers.get(id);
    if (!rec) continue;
    rec.cleanupAutoUpdate?.();
    if (rec.usedNativePopover) {
      try {
        (rec.menu as HTMLElement & { hidePopover?: () => void }).hidePopover?.();
      } catch {
        // already closed
      }
    } else if (rec.originalParent && rec.menu.parentElement === document.body) {
      rec.originalParent.insertBefore(rec.menu, rec.nextSibling);
    }
    rec.menu.classList.add('hidden');
    rec.trigger.setAttribute('aria-expanded', 'false');
    activePopovers.delete(id);
  }
  if (!menuId) {
    document.querySelectorAll<HTMLElement>('.dropdown-menu').forEach((m) => {
      try {
        if ((m as HTMLElement & { matches?: (s: string) => boolean }).matches?.(':popover-open')) {
          (m as HTMLElement & { hidePopover?: () => void }).hidePopover?.();
        }
      } catch {
        // ignore non-popover element
      }
      m.classList.add('hidden');
    });
    document.querySelectorAll('.menu-subpanel').forEach((s) => s.classList.add('hidden'));
  }
}

export function isPointInsideActiveDropdown(target: HTMLElement | null): boolean {
  if (!target) return false;
  if (target.closest('.dropdown-wrap') || target.closest('.dropdown-menu') || target.closest('.menu-subpanel')) {
    return true;
  }
  for (const rec of activePopovers.values()) {
    if (rec.menu.contains(target) || rec.trigger.contains(target)) return true;
  }
  return false;
}

export function openFloatingDropdown(menuId: string, preferredPlacement?: Placement): void {
  const menu = document.getElementById(menuId) as HTMLElement | null;
  if (!menu) return;
  const trigger =
    (menu.closest('.dropdown-wrap')?.querySelector('button') as HTMLElement | null) ||
    (document.querySelector(`[aria-controls="${menuId}"], [onclick*="${menuId}"]`) as HTMLElement | null);
  const wasHidden = menu.classList.contains('hidden');
  closeFloatingDropdown();
  if (!wasHidden || !trigger) return;

  const isRtl = document.documentElement.dir === 'rtl';
  const defaultPlacement: Placement = preferredPlacement || (menu.classList.contains('align-start') ? (isRtl ? 'bottom-end' : 'bottom-start') : (isRtl ? 'bottom-start' : 'bottom-end'));

  const originalParent = menu.parentElement;
  const nextSibling = menu.nextSibling;
  clearAncestorTransforms(trigger);

  let usedNativePopover = false;
  if (typeof (menu as HTMLElement & { showPopover?: () => void }).showPopover === 'function') {
    menu.setAttribute('popover', 'manual');
    try {
      (menu as HTMLElement & { showPopover: () => void }).showPopover();
      usedNativePopover = true;
    } catch {
      usedNativePopover = false;
    }
  }

  if (!usedNativePopover && menu.parentElement !== document.body) {
    document.body.appendChild(menu);
  }

  menu.classList.remove('hidden');
  menu.style.position = 'fixed';
  menu.style.margin = '0';
  menu.style.inset = 'auto';
  menu.style.zIndex = '2400';
  trigger.setAttribute('aria-expanded', 'true');

  const updatePos = () => {
    void computePosition(trigger, menu, {
      strategy: 'fixed',
      placement: defaultPlacement,
      middleware: [offset(6), flip({ padding: 8 }), shift({ padding: 8 })]
    }).then(({ x, y }) => {
      menu.style.left = `${Math.round(x)}px`;
      menu.style.top = `${Math.round(y)}px`;
    });
  };

  updatePos();
  const cleanupAutoUpdate = autoUpdate(trigger, menu, updatePos);
  activePopovers.set(menuId, {
    menu,
    trigger,
    cleanupAutoUpdate,
    originalParent,
    nextSibling,
    usedNativePopover
  });
}
