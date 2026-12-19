import { iconSvg } from './icons';
import { escapeHtml, state } from './types';

let toastSeq = 0;

export interface ToastAction {
  label: string;
  onClick: () => void | Promise<void>;
}

export function promoteToastStackTopLayer(stack?: HTMLElement | null): void {
  const targetStack = stack ?? document.getElementById('toastStack');
  if (!targetStack) return;
  const openDialogs = Array.from(document.querySelectorAll<HTMLDialogElement>('dialog[open]'));
  const targetParent = openDialogs[openDialogs.length - 1] ?? document.body;
  const pop = targetStack as HTMLElement & { showPopover?: () => void; hidePopover?: () => void };
  // Reparent #toastStack into the topmost open <dialog> so showModal() inertness never blocks pointer events
  if (targetStack.parentElement !== targetParent) {
    if (typeof pop.hidePopover === 'function' && targetStack.matches(':popover-open')) {
      try {
        pop.hidePopover();
      } catch {
        // ignore
      }
    }
    targetParent.appendChild(targetStack);
  }
  if (typeof pop.showPopover === 'function') {
    try {
      if (targetStack.matches(':popover-open')) {
        pop.hidePopover?.();
      }
      pop.showPopover();
    } catch {
      // Fallback CSS fixed positioning applies when popover API is unavailable
    }
  }
}

function removeToastElement(el: HTMLElement, stack: HTMLElement): void {
  el.remove();
  if (stack.childElementCount === 0) {
    const pop = stack as HTMLElement & { hidePopover?: () => void };
    if (typeof pop.hidePopover === 'function' && stack.matches(':popover-open')) {
      try {
        pop.hidePopover();
      } catch {
        // ignore
      }
    }
    if (stack.parentElement !== document.body) {
      document.body.appendChild(stack);
    }
  }
}

/**
 * Sonner-style stacked interactive toast cards rendered in the Top Layer above modals.
 */
export function showToast(
  type: string,
  message: string,
  timeoutMs = 4400,
  action?: ToastAction
): string | null {
  const stack = document.getElementById('toastStack');
  if (!stack) return null;
  while (stack.childElementCount >= 4) {
    stack.firstElementChild?.remove();
  }
  const id = `toast-${++toastSeq}`;
  const el = document.createElement('div');
  el.id = id;
  el.className = `toast toast-${type} sonner-toast`;

  const row = document.createElement('div');
  row.className = 'row-gap';
  if (type === 'loading') {
    const sp = document.createElement('span');
    sp.className = 'spin';
    row.appendChild(sp);
  } else {
    const icoWrap = document.createElement('span');
    icoWrap.className = 'toast-ico';
    icoWrap.innerHTML = iconSvg(type === 'ok' ? 'check' : type === 'err' ? 'warn' : 'shield', 14);
    row.appendChild(icoWrap);
  }
  const msgSpan = document.createElement('span');
  msgSpan.textContent = message;
  row.appendChild(msgSpan);

  const controls = document.createElement('div');
  controls.className = 'row-gap';
  if (action) {
    const actBtn = document.createElement('button');
    actBtn.type = 'button';
    actBtn.className = 'btn btn-xs btn-secondary';
    actBtn.textContent = action.label;
    actBtn.addEventListener('click', () => {
      void action.onClick();
      removeToastElement(el, stack);
    });
    controls.appendChild(actBtn);
  }
  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.className = 'btn btn-xs btn-ghost';
  closeBtn.setAttribute('aria-label', 'Dismiss toast');
  closeBtn.innerHTML = iconSvg('x', 12);
  closeBtn.addEventListener('click', () => removeToastElement(el, stack));
  controls.appendChild(closeBtn);

  el.appendChild(row);
  el.appendChild(controls);
  stack.appendChild(el);
  promoteToastStackTopLayer(stack);
  if (timeoutMs > 0 && type !== 'loading') {
    setTimeout(() => removeToastElement(el, stack), timeoutMs);
  }
  return id;
}

export function updateToast(id: string | null, type: string, message: string, timeoutMs = 4000): string | null {
  if (!id) return showToast(type, message, timeoutMs);
  const stack = document.getElementById('toastStack');
  const el = document.getElementById(id);
  if (!el || !stack) return showToast(type, message, timeoutMs);
  el.className = `toast toast-${type} sonner-toast`;
  el.innerHTML = `<span>${escapeHtml(message)}</span>`;
  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.className = 'btn btn-xs btn-ghost';
  closeBtn.textContent = '×';
  closeBtn.addEventListener('click', () => removeToastElement(el, stack));
  el.appendChild(closeBtn);
  promoteToastStackTopLayer(stack);
  if (timeoutMs > 0) setTimeout(() => removeToastElement(el, stack), timeoutMs);
  return id;
}

export async function withButtonLoading<T>(btnEl: HTMLButtonElement | HTMLElement | null | undefined, fn: () => Promise<T>): Promise<T> {
  if (!btnEl || !(btnEl instanceof HTMLButtonElement)) return fn();
  const prevHtml = btnEl.innerHTML;
  btnEl.disabled = true;
  btnEl.innerHTML = `<span class="spin"></span><span>${escapeHtml(btnEl.textContent || '...')}</span>`;
  try {
    return await fn();
  } finally {
    btnEl.disabled = false;
    btnEl.innerHTML = prevHtml;
  }
}

const inflightGetDedup = new Map<string, Promise<unknown>>();

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export async function api<T = any>(url: string, opts: RequestInit = {}): Promise<T> {
  const method = (opts.method || 'GET').toUpperCase();
  const isDedupGraphGet = method === 'GET' && /\/api\/graph\/[^/]+(?:\/pagerank)?(?:\?|$)/.test(url);
  if (isDedupGraphGet && inflightGetDedup.has(url)) {
    return inflightGetDedup.get(url) as Promise<T>;
  }
  const run = (async (): Promise<T> => {
  const headers: Record<string, string> = { 'Content-Type': 'application/json', ...((opts.headers as Record<string, string>) || {}) };
  if (state.authToken) {
    headers.Authorization = `Bearer ${state.authToken}`;
  }
  let res: Response;
  const startedAt = typeof performance !== 'undefined' ? performance.now() : Date.now();
  try {
    res = await fetch(url, { ...opts, headers });
  } catch (err) {
    const dur = Math.round((typeof performance !== 'undefined' ? performance.now() : Date.now()) - startedAt);
    const isAbort = (err as Error)?.name === 'AbortError';
    if (!url.includes('/api/telemetry/')) {
      window.dispatchEvent(
        new CustomEvent('cp:flight-event', {
          detail: {
            level: isAbort ? 'warn' : 'error',
            event: isAbort ? 'fetch_aborted' : 'fetch_failed',
            message: `${opts.method || 'GET'} ${url} (${dur}ms): ${(err as Error)?.message || String(err)}`
          }
        })
      );
    }
    throw err;
  }
  const rawJson = (await res.json().catch(() => null)) as (T & { errorCode?: string; error?: string }) | null;
  const json = (rawJson && typeof rawJson === 'object' ? rawJson : {}) as T & {
    errorCode?: string;
    error?: string;
    httpStatus?: number;
  };
  if (res.status === 401 && json?.errorCode === 'CODEPULSE_AUTH_REQUIRED') {
    try {
      document.querySelectorAll<HTMLElement>('[popover]:popover-open').forEach((el) => {
        if (el.id !== 'toastStack' && el.tagName !== 'DIALOG') {
          (el as HTMLElement & { hidePopover?: () => void }).hidePopover?.();
        }
      });
    } catch {
      // ignore unsupported popover-open selector
    }
    const dlg = document.getElementById('authModal') as HTMLDialogElement | null;
    if (dlg && !dlg.open) {
      dlg.showModal();
      promoteToastStackTopLayer();
    }
  }
  if (!res.ok) {
    return {
      ...json,
      error: json.error || res.statusText || `Request failed (HTTP ${res.status})`,
      httpStatus: res.status
    } as T;
  }
  return json;
  })();
  if (isDedupGraphGet) {
    inflightGetDedup.set(url, run);
    run.finally(() => inflightGetDedup.delete(url));
  }
  return run;
}

export function openExternalDoc(ev: Event, url: string): void {
  const bridge = (window as unknown as { codepulseDesktop?: { openExternal?: (u: string) => void } }).codepulseDesktop;
  if (bridge?.openExternal) {
    ev.preventDefault();
    bridge.openExternal(url);
  }
}

export function subscribeJobSse(
  jobId: string,
  onEvent: (ev: { type: string; job?: Record<string, unknown>; progressEvent?: { message?: string; progress?: number } }) => void
): void {
  if (state.activeSse) {
    state.activeSse.close();
    state.activeSse = null;
  }
  if (typeof EventSource === 'undefined') return;
  const qs = state.authToken ? `?token=${encodeURIComponent(state.authToken)}` : '';
  const es = new EventSource(`/api/jobs/${encodeURIComponent(jobId)}/stream${qs}`);
  state.activeSse = es;
  es.onmessage = (msg) => {
    try {
      const parsed = JSON.parse(msg.data) as {
        type: string;
        job?: Record<string, unknown>;
        progressEvent?: { message?: string; progress?: number };
      };
      onEvent(parsed);
      if (parsed.type === 'job_completed' || parsed.type === 'job_failed' || parsed.type === 'job_cancelled') {
        es.close();
        if (state.activeSse === es) state.activeSse = null;
      }
    } catch {
      // ignore malformed SSE chunk
    }
  };
  es.onerror = () => {
    es.close();
    if (state.activeSse === es) state.activeSse = null;
  };
}

export async function streamChatSse(
  message: string,
  repoId: string | null,
  onChunk: (delta: string) => void,
  onDone: (fullText: string) => void
): Promise<void> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (state.authToken) headers.Authorization = `Bearer ${state.authToken}`;
  const res = await fetch('/api/chat/stream', {
    method: 'POST',
    headers,
    body: JSON.stringify({ message, repoId })
  });
  if (!res.body || !res.headers.get('content-type')?.includes('text/event-stream')) {
    const json = (await res.json().catch(() => ({ reply: '' }))) as { reply?: string };
    onDone(json.reply || '');
    return;
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buf = '';
  let full = '';
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += decoder.decode(value, { stream: true });
    const lines = buf.split(/\r?\n/);
    buf = lines.pop() ?? '';
    for (const line of lines) {
      if (!line.startsWith('data:')) continue;
      try {
        const parsed = JSON.parse(line.slice(5).trim()) as { type: string; delta?: string; reply?: string };
        if (parsed.type === 'chunk' && parsed.delta) {
          full += parsed.delta;
          onChunk(parsed.delta);
        } else if (parsed.type === 'done') {
          onDone(parsed.reply || full);
        }
      } catch {
        // ignore chunk parse errors
      }
    }
  }
}
