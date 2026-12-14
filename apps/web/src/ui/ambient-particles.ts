export type AmbientParticleSignature =
  | 'sakura-petals'
  | 'matrix-glyphs'
  | 'cyber-constellation'
  | 'rising-embers'
  | 'ocean-bubbles'
  | 'nord-crystals'
  | 'crimson-shards'
  | 'space-starfield'
  | 'daylight-origami';

export interface AmbientParticleToggleOptions {
  /** True when the user explicitly clicked the Ambient Particles checkbox/control. */
  userInitiated?: boolean;
}

const FORCE_MOTION_KEY = 'codepulse_particles_force_motion';
const ENABLED_KEY = 'codepulse_particles_enabled';

const MATRIX_GLYPHS = ['0', '1', '{', '}', '/', '>', '<', ';', ':', '*'];

interface ParticleNode {
  x: number;
  y: number;
  vx: number;
  vy: number;
  size: number;
  alpha: number;
  phase: number;
  rot: number;
  vRot: number;
  colorIdx: number;
  glyph?: string;
}

interface ShootingStar {
  active: boolean;
  x: number;
  y: number;
  vx: number;
  vy: number;
  life: number;
  maxLife: number;
}

interface SignaturePalette {
  signature: AmbientParticleSignature;
  colors: string[];
  linkColor?: string;
  count: number;
}

export function resolveParticleSignature(themeId: string): AmbientParticleSignature {
  const id = String(themeId || 'obsidian').toLowerCase();
  if (id === 'pink' || id === 'blush' || id === 'rose') return 'sakura-petals';
  if (id === 'emerald' || id === 'forest') return 'matrix-glyphs';
  if (id === 'tokyo' || id === 'synthwave' || id === 'dracula' || id === 'catppuccin') return 'cyber-constellation';
  if (id === 'amber' || id === 'gruvbox') return 'rising-embers';
  if (id === 'ocean') return 'ocean-bubbles';
  if (id === 'nord') return 'nord-crystals';
  if (id === 'crimson') return 'crimson-shards';
  if (id === 'light' || id === 'paper' || id === 'solarized') return 'daylight-origami';
  return 'space-starfield';
}

function getSignaturePalette(themeId: string): SignaturePalette {
  const signature = resolveParticleSignature(themeId);
  switch (signature) {
    case 'sakura-petals':
      return {
        signature,
        colors: ['#fda4af', '#f472b6', '#fbcfe8', '#fb7185'],
        count: 28
      };
    case 'matrix-glyphs':
      return {
        signature,
        colors: ['#10b981', '#34d399', '#4ade80', '#a7f3d0'],
        count: 34
      };
    case 'cyber-constellation':
      return {
        signature,
        colors: ['#7aa2f7', '#c084fc', '#38bdf8', '#f472b6'],
        linkColor: '#7aa2f7',
        count: 30
      };
    case 'rising-embers':
      return {
        signature,
        colors: ['#f59e0b', '#fb923c', '#facc15', '#ef4444'],
        count: 30
      };
    case 'ocean-bubbles':
      return {
        signature,
        colors: ['#38bdf8', '#22d3ee', '#7dd3fc', '#bae6fd'],
        count: 26
      };
    case 'nord-crystals':
      return {
        signature,
        colors: ['#88c0d0', '#81a1c1', '#d8dee9', '#bae6fd'],
        count: 24
      };
    case 'crimson-shards':
      return {
        signature,
        colors: ['#ef4444', '#f87171', '#fb7185', '#fca5a5'],
        count: 24
      };
    case 'daylight-origami':
      return {
        signature,
        colors: ['#1d4ed8', '#0284c7', '#4338ca', '#0f766e'],
        linkColor: '#3b82f6',
        count: 24
      };
    case 'space-starfield':
    default:
      return {
        signature: 'space-starfield',
        colors: ['#e2e8f0', '#93c5fd', '#cbd5e1', '#f8fafc'],
        count: 42
      };
  }
}

function shouldSuppressForReducedMotion(): boolean {
  if (typeof document === 'undefined') return true;
  if (document.documentElement.classList.contains('reduced-motion')) return true;
  try {
    if (localStorage.getItem(FORCE_MOTION_KEY) === '1') return false;
  } catch {
    // ignore storage restriction
  }
  return Boolean(typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches);
}

class CanvasAmbientEngine {
  private readonly host: HTMLDivElement;
  private readonly canvas: HTMLCanvasElement;
  private readonly ctx: CanvasRenderingContext2D | null;
  private readonly palette: SignaturePalette;
  private width = 1280;
  private height = 800;
  private rafId: number | null = null;
  private paused = false;
  private destroyed = false;
  private lastTs = 0;
  private nodes: ParticleNode[] = [];
  private shootingStar: ShootingStar = { active: false, x: 0, y: 0, vx: 0, vy: 0, life: 0, maxLife: 40 };
  private nextShootingIn = 180;
  private resizeObserver: ResizeObserver | null = null;
  private readonly onResizeFallback: () => void;

  constructor(host: HTMLDivElement, themeId: string) {
    this.host = host;
    this.palette = getSignaturePalette(themeId);
    this.host.dataset.themeId = themeId;
    this.host.dataset.themeSignature = this.palette.signature;

    this.canvas = document.createElement('canvas');
    this.canvas.setAttribute('aria-hidden', 'true');
    this.canvas.style.width = '100%';
    this.canvas.style.height = '100%';
    this.canvas.style.display = 'block';
    this.canvas.style.pointerEvents = 'none';
    this.host.replaceChildren(this.canvas);

    this.ctx = this.canvas.getContext('2d');
    this.syncDimensions();
    this.seedNodes();

    this.onResizeFallback = () => this.syncDimensions();
    if (typeof ResizeObserver !== 'undefined') {
      this.resizeObserver = new ResizeObserver(() => this.syncDimensions());
      this.resizeObserver.observe(this.host);
    } else if (typeof window !== 'undefined') {
      window.addEventListener('resize', this.onResizeFallback);
    }

    this.drawFrame(0);
    this.scheduleNext();
  }

  private syncDimensions(): void {
    const dpr = Math.min(2, typeof window !== 'undefined' ? window.devicePixelRatio || 1 : 1);
    const w = Math.max(320, this.host.clientWidth || (typeof window !== 'undefined' ? window.innerWidth : 1280));
    const h = Math.max(240, this.host.clientHeight || (typeof window !== 'undefined' ? window.innerHeight : 800));
    this.width = w;
    this.height = h;
    this.canvas.width = Math.round(w * dpr);
    this.canvas.height = Math.round(h * dpr);
    if (this.ctx) {
      this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }
  }

  private seedNodes(): void {
    const sig = this.palette.signature;
    this.nodes = Array.from({ length: this.palette.count }, (_, idx) => {
      const rand = (seedOffset: number) => {
        const x = Math.sin((idx + 1) * 91.345 + seedOffset * 17.13) * 43758.5453;
        return x - Math.floor(x);
      };
      const base: ParticleNode = {
        x: rand(1) * this.width,
        y: rand(2) * this.height,
        vx: (rand(3) - 0.5) * 0.5,
        vy: (rand(4) - 0.5) * 0.5,
        size: 3 + rand(5) * 4.5,
        alpha: 0.48 + rand(6) * 0.28,
        phase: rand(7) * Math.PI * 2,
        rot: rand(8) * Math.PI * 2,
        vRot: (rand(9) - 0.5) * 0.025,
        colorIdx: idx % this.palette.colors.length
      };

      if (sig === 'sakura-petals') {
        base.vx = 0.35 + rand(3) * 0.45;
        base.vy = 0.65 + rand(4) * 0.55;
        base.size = 5.5 + rand(5) * 4.5;
      } else if (sig === 'matrix-glyphs') {
        base.vx = 0;
        base.vy = 1.15 + rand(4) * 1.15;
        base.size = 12 + Math.floor(rand(5) * 4);
        base.glyph = MATRIX_GLYPHS[idx % MATRIX_GLYPHS.length];
      } else if (sig === 'cyber-constellation' || sig === 'daylight-origami') {
        base.vx = (rand(3) - 0.5) * 0.65;
        base.vy = (rand(4) - 0.5) * 0.65;
        base.size = sig === 'daylight-origami' ? 5.5 + rand(5) * 4 : 2.6 + rand(5) * 2.2;
      } else if (sig === 'rising-embers') {
        base.vx = (rand(3) - 0.5) * 0.35;
        base.vy = -(0.55 + rand(4) * 0.75);
        base.size = 2.4 + rand(5) * 3.4;
      } else if (sig === 'ocean-bubbles') {
        base.vx = (rand(3) - 0.5) * 0.25;
        base.vy = -(0.45 + rand(4) * 0.55);
        base.size = 4 + rand(5) * 6;
      } else if (sig === 'nord-crystals') {
        base.vx = (rand(3) - 0.5) * 0.28;
        base.vy = 0.42 + rand(4) * 0.42;
        base.size = 5 + rand(5) * 4.5;
      } else if (sig === 'crimson-shards') {
        base.vx = (rand(3) - 0.5) * 0.45;
        base.vy = 0.32 + rand(4) * 0.4;
        base.size = 5 + rand(5) * 4;
      } else {
        base.vx = (rand(3) - 0.5) * 0.12;
        base.vy = (rand(4) - 0.5) * 0.12;
        base.size = 1.4 + rand(5) * 2.1;
      }
      return base;
    });
  }

  private stepNodes(dtFactor: number, timeSec: number): void {
    const sig = this.palette.signature;
    for (const n of this.nodes) {
      if (sig === 'sakura-petals' || sig === 'ocean-bubbles' || sig === 'rising-embers') {
        n.x += (n.vx + Math.sin(timeSec * 1.4 + n.phase) * 0.35) * dtFactor;
      } else {
        n.x += n.vx * dtFactor;
      }
      n.y += n.vy * dtFactor;
      n.rot += n.vRot * dtFactor;

      if (sig === 'cyber-constellation' || sig === 'daylight-origami') {
        if (n.x < 8) {
          n.x = 8;
          n.vx = Math.abs(n.vx);
        } else if (n.x > this.width - 8) {
          n.x = this.width - 8;
          n.vx = -Math.abs(n.vx);
        }
        if (n.y < 8) {
          n.y = 8;
          n.vy = Math.abs(n.vy);
        } else if (n.y > this.height - 8) {
          n.y = this.height - 8;
          n.vy = -Math.abs(n.vy);
        }
      } else {
        if (n.x > this.width + 16) n.x = -12;
        else if (n.x < -16) n.x = this.width + 12;
        if (n.y > this.height + 16) n.y = -12;
        else if (n.y < -16) n.y = this.height + 12;
      }
    }

    if (sig === 'space-starfield') {
      if (!this.shootingStar.active) {
        this.nextShootingIn -= dtFactor;
        if (this.nextShootingIn <= 0) {
          this.shootingStar = {
            active: true,
            x: this.width * (0.15 + Math.random() * 0.55),
            y: this.height * (0.08 + Math.random() * 0.25),
            vx: 9.5,
            vy: 4.8,
            life: 0,
            maxLife: 36
          };
          this.nextShootingIn = 220 + Math.random() * 180;
        }
      } else {
        this.shootingStar.x += this.shootingStar.vx * dtFactor;
        this.shootingStar.y += this.shootingStar.vy * dtFactor;
        this.shootingStar.life += dtFactor;
        if (this.shootingStar.life >= this.shootingStar.maxLife) {
          this.shootingStar.active = false;
        }
      }
    }
  }

  private drawFrame(tsMs: number): void {
    const ctx = this.ctx;
    if (!ctx) return;
    const dtFactor = this.lastTs ? Math.min(2.5, Math.max(0.4, (tsMs - this.lastTs) / 16.667)) : 1;
    this.lastTs = tsMs;
    const timeSec = tsMs / 1000;

    this.stepNodes(dtFactor, timeSec);
    ctx.clearRect(0, 0, this.width, this.height);

    const sig = this.palette.signature;

    // Network links first for constellation & daylight-origami
    if ((sig === 'cyber-constellation' || sig === 'daylight-origami') && this.palette.linkColor) {
      const maxDist = sig === 'cyber-constellation' ? 145 : 135;
      const baseAlpha = sig === 'cyber-constellation' ? 0.36 : 0.28;
      ctx.strokeStyle = this.palette.linkColor;
      ctx.lineWidth = sig === 'cyber-constellation' ? 1.1 : 0.9;
      for (let i = 0; i < this.nodes.length; i++) {
        const a = this.nodes[i]!;
        for (let j = i + 1; j < this.nodes.length; j++) {
          const b = this.nodes[j]!;
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const d = Math.hypot(dx, dy);
          if (d < maxDist) {
            ctx.globalAlpha = baseAlpha * (1 - d / maxDist);
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.stroke();
          }
        }
      }
    }

    for (const n of this.nodes) {
      const color = this.palette.colors[n.colorIdx]!;
      ctx.save();
      ctx.translate(n.x, n.y);

      if (sig === 'sakura-petals') {
        ctx.rotate(n.rot);
        ctx.globalAlpha = n.alpha;
        ctx.fillStyle = color;
        for (let p = 0; p < 5; p++) {
          ctx.rotate((Math.PI * 2) / 5);
          ctx.beginPath();
          ctx.ellipse(0, -n.size * 0.45, n.size * 0.28, n.size * 0.48, 0, 0, Math.PI * 2);
          ctx.fill();
        }
      } else if (sig === 'matrix-glyphs') {
        ctx.font = `600 ${Math.round(n.size)}px ui-monospace, SFMono-Regular, Menlo, monospace`;
        ctx.fillStyle = color;
        ctx.globalAlpha = n.alpha * 0.3;
        ctx.fillText(n.glyph || '1', 0, -n.size * 1.8);
        ctx.globalAlpha = n.alpha * 0.58;
        ctx.fillText(n.glyph || '0', 0, -n.size * 0.9);
        ctx.globalAlpha = Math.min(0.85, n.alpha * 1.1);
        ctx.fillText(n.glyph || '1', 0, 0);
      } else if (sig === 'cyber-constellation') {
        ctx.globalAlpha = n.alpha;
        ctx.fillStyle = color;
        ctx.shadowColor = color;
        ctx.shadowBlur = 8;
        ctx.beginPath();
        ctx.arc(0, 0, n.size, 0, Math.PI * 2);
        ctx.fill();
      } else if (sig === 'rising-embers') {
        const flicker = 0.72 + 0.28 * Math.sin(timeSec * 5 + n.phase);
        ctx.globalAlpha = n.alpha * flicker;
        ctx.fillStyle = color;
        ctx.shadowColor = color;
        ctx.shadowBlur = 10;
        ctx.beginPath();
        ctx.arc(0, 0, n.size, 0, Math.PI * 2);
        ctx.fill();
      } else if (sig === 'ocean-bubbles') {
        ctx.globalAlpha = n.alpha;
        ctx.strokeStyle = color;
        ctx.lineWidth = 1.25;
        ctx.beginPath();
        ctx.arc(0, 0, n.size, 0, Math.PI * 2);
        ctx.stroke();
        ctx.beginPath();
        ctx.arc(-n.size * 0.32, -n.size * 0.32, Math.max(1, n.size * 0.24), Math.PI * 0.9, Math.PI * 1.6);
        ctx.stroke();
      } else if (sig === 'nord-crystals') {
        ctx.rotate(n.rot);
        ctx.globalAlpha = n.alpha;
        ctx.strokeStyle = color;
        ctx.lineWidth = 1.2;
        for (let arm = 0; arm < 3; arm++) {
          ctx.rotate(Math.PI / 3);
          ctx.beginPath();
          ctx.moveTo(-n.size, 0);
          ctx.lineTo(n.size, 0);
          ctx.stroke();
        }
      } else if (sig === 'crimson-shards') {
        ctx.rotate(n.rot);
        ctx.globalAlpha = n.alpha;
        ctx.fillStyle = color;
        ctx.beginPath();
        ctx.moveTo(0, -n.size);
        ctx.lineTo(n.size * 0.58, 0);
        ctx.lineTo(0, n.size);
        ctx.lineTo(-n.size * 0.58, 0);
        ctx.closePath();
        ctx.fill();
      } else if (sig === 'daylight-origami') {
        ctx.rotate(n.rot);
        ctx.globalAlpha = Math.min(0.65, n.alpha);
        ctx.strokeStyle = color;
        ctx.fillStyle = color;
        ctx.lineWidth = 1.1;
        ctx.beginPath();
        ctx.moveTo(0, -n.size);
        ctx.lineTo(n.size * 0.86, n.size * 0.6);
        ctx.lineTo(-n.size * 0.86, n.size * 0.6);
        ctx.closePath();
        ctx.stroke();
        ctx.globalAlpha = Math.min(0.22, n.alpha * 0.35);
        ctx.fill();
      } else {
        const twinkle = 0.55 + 0.45 * Math.sin(timeSec * 2.4 + n.phase);
        ctx.globalAlpha = Math.min(0.88, n.alpha * twinkle);
        ctx.fillStyle = color;
        ctx.beginPath();
        ctx.arc(0, 0, n.size, 0, Math.PI * 2);
        ctx.fill();
      }

      ctx.restore();
    }

    if (sig === 'space-starfield' && this.shootingStar.active) {
      const s = this.shootingStar;
      const fade = 1 - s.life / s.maxLife;
      ctx.save();
      ctx.globalAlpha = Math.max(0, fade * 0.85);
      ctx.strokeStyle = '#f8fafc';
      ctx.lineWidth = 1.6;
      ctx.beginPath();
      ctx.moveTo(s.x, s.y);
      ctx.lineTo(s.x - s.vx * 5.5, s.y - s.vy * 5.5);
      ctx.stroke();
      ctx.restore();
    }
  }

  private scheduleNext(): void {
    if (this.destroyed || this.paused) return;
    if (typeof requestAnimationFrame !== 'function') return;
    this.rafId = requestAnimationFrame((ts) => {
      if (this.destroyed || this.paused) return;
      this.drawFrame(ts);
      this.scheduleNext();
    });
  }

  pause(): void {
    this.paused = true;
    if (this.rafId !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(this.rafId);
      this.rafId = null;
    }
  }

  play(): void {
    if (this.destroyed || !this.paused) return;
    this.paused = false;
    this.lastTs = 0;
    this.scheduleNext();
  }

  destroy(): void {
    this.destroyed = true;
    this.pause();
    if (this.resizeObserver) {
      this.resizeObserver.disconnect();
      this.resizeObserver = null;
    } else if (typeof window !== 'undefined') {
      window.removeEventListener('resize', this.onResizeFallback);
    }
    this.canvas.remove();
  }
}

let activeEngine: CanvasAmbientEngine | null = null;
let lifecycleBound = false;

function bindLifecycleListeners(): void {
  if (lifecycleBound || typeof document === 'undefined') return;
  lifecycleBound = true;
  document.addEventListener('visibilitychange', () => {
    if (!activeEngine) return;
    if (document.hidden) activeEngine.pause();
    else activeEngine.play();
  });
  window.addEventListener('blur', () => activeEngine?.pause());
  window.addEventListener('focus', () => {
    if (!document.hidden) activeEngine?.play();
  });
}

export async function toggleAmbientParticlesUi(
  enable: boolean,
  themeId?: string,
  opts: AmbientParticleToggleOptions = {}
): Promise<void> {
  try {
    localStorage.setItem(ENABLED_KEY, enable ? '1' : '0');
    if (opts.userInitiated) {
      if (enable) localStorage.setItem(FORCE_MOTION_KEY, '1');
      else localStorage.removeItem(FORCE_MOTION_KEY);
    } else if (!enable) {
      localStorage.removeItem(FORCE_MOTION_KEY);
    }
  } catch {
    // ignore storage errors
  }

  const existing = document.getElementById('cpAmbientParticles') as HTMLDivElement | null;
  if (!enable || shouldSuppressForReducedMotion()) {
    if (activeEngine) {
      activeEngine.destroy();
      activeEngine = null;
    }
    existing?.remove();
    return;
  }

  const activeTheme = themeId || document.documentElement.getAttribute('data-theme') || 'obsidian';
  if (activeEngine && existing?.isConnected && existing.dataset.themeId === activeTheme && existing.querySelector('canvas')) {
    return;
  }

  if (activeEngine) {
    activeEngine.destroy();
    activeEngine = null;
  }

  let host = existing;
  if (!host) {
    host = document.createElement('div');
    host.id = 'cpAmbientParticles';
    document.body.appendChild(host);
  }

  activeEngine = new CanvasAmbientEngine(host, activeTheme);
  bindLifecycleListeners();
}
