import { converter, formatHex, wcagContrast } from 'culori';
import { createAvatar } from '@dicebear/core';
import { shapes } from '@dicebear/collection';

const toOklch = converter('oklch');

export interface GeneratedOklchTheme {
  seed: string;
  mode: 'dark' | 'light';
  vars: Record<string, string>;
  contrastRatio: number;
  isAchromatic: boolean;
}

const CUSTOM_OKLCH_KEY = 'codepulse_custom_oklch_theme_v1';

const OKLCH_VAR_KEYS = [
  '--bg',
  '--surface',
  '--surface-2',
  '--surface-3',
  '--border',
  '--border-strong',
  '--text',
  '--text-strong',
  '--muted',
  '--accent',
  '--accent-soft',
  '--accent-hover'
] as const;

/**
 * Generate a WCAG AA (`contrastRatio >= 4.5:1`) accessible CodePulse palette in OKLCH space
 * from any single seed hex/CSS color using `culori`, cleanly preserving neutral grayscale chroma=0
 * on achromatic seeds (`#000000`, `#ffffff`, grays).
 */
export function generateAccessibleThemeFromSeed(
  seedColor: string,
  mode: 'dark' | 'light' = 'dark'
): GeneratedOklchTheme {
  const parsed = toOklch(seedColor) ?? { mode: 'oklch' as const, l: 0.62, c: 0.16, h: 250 };
  const rawC = typeof parsed.c === 'number' && Number.isFinite(parsed.c) ? parsed.c : 0;
  const isAchromatic = rawC < 0.004 || !Number.isFinite(parsed.h);
  const hue = isAchromatic ? 0 : (parsed.h as number);

  const neutralC = isAchromatic ? 0 : 0.015;
  const surface2C = isAchromatic ? 0 : 0.02;
  const borderC = isAchromatic ? 0 : 0.024;
  const accentL = isAchromatic
    ? (mode === 'dark' ? 0.78 : 0.24)
    : (mode === 'dark' ? 0.68 : 0.46);
  const accentHoverL = isAchromatic
    ? (mode === 'dark' ? 0.88 : 0.16)
    : (mode === 'dark' ? 0.75 : 0.39);
  const accentC = isAchromatic ? 0 : Math.min(0.22, Math.max(0.11, rawC));

  const bg = formatHex({ mode: 'oklch', l: mode === 'dark' ? 0.14 : 0.96, c: neutralC, h: hue });
  const surface = formatHex({ mode: 'oklch', l: mode === 'dark' ? 0.18 : 0.99, c: neutralC, h: hue });
  const surface2 = formatHex({ mode: 'oklch', l: mode === 'dark' ? 0.23 : 0.93, c: surface2C, h: hue });
  const surface3 = formatHex({ mode: 'oklch', l: mode === 'dark' ? 0.11 : 0.89, c: neutralC, h: hue });

  let borderL = mode === 'dark' ? 0.31 : 0.83;
  const border = formatHex({ mode: 'oklch', l: borderL, c: borderC, h: hue });

  let borderStrongL = mode === 'dark' ? 0.42 : 0.62;
  let borderStrong = formatHex({ mode: 'oklch', l: borderStrongL, c: borderC, h: hue });
  for (let i = 0; i < 8 && wcagContrast(borderStrong, surface) < 3.0; i++) {
    borderStrongL = mode === 'dark' ? Math.min(0.75, borderStrongL + 0.04) : Math.max(0.35, borderStrongL - 0.04);
    borderStrong = formatHex({ mode: 'oklch', l: borderStrongL, c: borderC, h: hue });
  }

  let textL = mode === 'dark' ? 0.93 : 0.19;
  let text = formatHex({ mode: 'oklch', l: textL, c: isAchromatic ? 0 : 0.008, h: hue });
  let ratio = wcagContrast(text, surface);
  for (let guard = 0; ratio < 4.55 && guard < 12; guard++) {
    textL = mode === 'dark' ? Math.min(0.99, textL + 0.02) : Math.max(0.05, textL - 0.02);
    text = formatHex({ mode: 'oklch', l: textL, c: isAchromatic ? 0 : 0.006, h: hue });
    ratio = wcagContrast(text, surface);
  }
  const textStrong = formatHex({
    mode: 'oklch',
    l: mode === 'dark' ? Math.min(0.99, textL + 0.05) : Math.max(0.04, textL - 0.08),
    c: 0,
    h: 0
  });

  let mutedL = mode === 'dark' ? 0.72 : 0.42;
  let muted = formatHex({ mode: 'oklch', l: mutedL, c: isAchromatic ? 0 : 0.018, h: hue });
  for (let mutedGuard = 0; wcagContrast(muted, surface) < 4.5 && mutedGuard < 10; mutedGuard++) {
    mutedL = mode === 'dark' ? Math.min(0.9, mutedL + 0.03) : Math.max(0.15, mutedL - 0.03);
    muted = formatHex({ mode: 'oklch', l: mutedL, c: isAchromatic ? 0 : 0.016, h: hue });
  }

  const accent = formatHex({ mode: 'oklch', l: accentL, c: accentC, h: hue });
  const accentHover = formatHex({ mode: 'oklch', l: accentHoverL, c: accentC, h: hue });
  const accentSoft = `${accent}29`;

  return {
    seed: seedColor,
    mode,
    contrastRatio: +ratio.toFixed(2),
    isAchromatic,
    vars: {
      '--bg': bg,
      '--surface': surface,
      '--surface-2': surface2,
      '--surface-3': surface3,
      '--border': border,
      '--border-strong': borderStrong,
      '--text': text,
      '--text-strong': textStrong,
      '--muted': muted,
      '--accent': accent,
      '--accent-soft': accentSoft,
      '--accent-hover': accentHover
    }
  };
}

export function getSavedOklchTheme(): GeneratedOklchTheme | null {
  try {
    const raw = localStorage.getItem(CUSTOM_OKLCH_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as GeneratedOklchTheme;
    if (parsed && parsed.vars && typeof parsed.seed === 'string') {
      return parsed;
    }
  } catch {
    // ignore malformed storage
  }
  return null;
}

export function applyGeneratedOklchTheme(theme: GeneratedOklchTheme, persist = true): void {
  const root = document.documentElement;
  for (const [k, v] of Object.entries(theme.vars)) {
    root.style.setProperty(k, v);
  }
  root.setAttribute('data-theme', theme.mode === 'light' ? 'light' : 'obsidian');
  if (persist) {
    try {
      localStorage.setItem(CUSTOM_OKLCH_KEY, JSON.stringify(theme));
    } catch {
      // ignore storage quota errors
    }
  }
}

export function restoreSavedOklchTheme(): GeneratedOklchTheme | null {
  const saved = getSavedOklchTheme();
  if (!saved) return null;
  applyGeneratedOklchTheme(saved, false);
  return saved;
}

export function clearSavedOklchTheme(): void {
  const root = document.documentElement;
  for (const prop of OKLCH_VAR_KEYS) {
    root.style.removeProperty(prop);
  }
  try {
    localStorage.removeItem(CUSTOM_OKLCH_KEY);
  } catch {
    // ignore
  }
}

/**
 * Deterministic offline geometric/bot SVG badge for repository rows & scorecards using DiceBear.
 */
export function generateRepoAvatarSvgUri(seed: string): string {
  const avatar = createAvatar(shapes, {
    seed: seed || 'codepulse-workspace',
    size: 28,
    radius: 6
  });
  return avatar.toDataUri();
}
