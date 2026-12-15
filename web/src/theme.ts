import { createDarkTheme, createLightTheme, type BrandVariants, type Theme } from '@fluentui/react-components';

// Shared palettes and accents (the same as Synapse's: one app family). Logwatch's own accent is violet.

export type ThemeId = 'system' | 'dark' | 'dim' | 'black' | 'light';
export type Resolved = Exclude<ThemeId, 'system'>;

export type Prefs = {
  theme: ThemeId;
  accent: string;
  glass: boolean;
  motion: boolean;
  scale: 'small' | 'normal' | 'large';
  density: 'compact' | 'normal' | 'comfy';
  font: 'inter' | 'segoe' | 'system';
  browserNotify: boolean;
  /** Seconds between board refreshes (0 = only on demand). */
  refresh: number;
  /** Tab the board opens on ('last' = the one viewed last). */
  start: string;
  /** Sidebar tab order and the tabs this user hid. */
  tabOrder?: string[];
  hiddenTabs?: string[];
  /** Theme add-on: id, '' = none picked on purpose, undefined = the owner's default theme (if any). */
  addonTheme?: string | null;
  /** Use the theme add-on's accent instead of `accent`. */
  themeAccent: boolean;
  /** Extensions this user turned on. */
  extensions?: Record<string, boolean>;
};

/** What a theme add-on layers over the built-in palettes (see addons/host.ts ThemeSpec). */
export type ThemeOverlay = {
  id: string;
  modes?: ('dark' | 'light')[]; accent?: string;
  palette?: Partial<Record<'dark' | 'light', Record<string, string>>>;
  tokens?: Partial<Record<'dark' | 'light', Record<string, string>>>;
  vars?: Partial<Record<'dark' | 'light' | 'all', Record<string, string>>>;
  /** CSS variables from the theme's own settings. */
  settingVars?: Record<string, string>;
} | null;

export const DEFAULT_PREFS: Prefs = {
  theme: 'dark', accent: '#9085e9', glass: true, motion: true, scale: 'normal', density: 'normal',
  font: 'inter', browserNotify: false, refresh: 60, start: 'last', themeAccent: true,
};

export const ACCENTS: [string, string][] = [
  ['Violet', '#9085e9'], ['Blue', '#4dabf7'], ['Teal', '#20c997'], ['Green', '#69db7c'],
  ['Amber', '#fcc419'], ['Orange', '#ff922b'], ['Pink', '#f783ac'], ['Red', '#ff6b6b'],
];

type Pal = { bg: string; side: string; panel: string; panel2: string; hover: string; line: string; line2: string; text: string; dim: string; mute: string };

export const PALETTES: Record<Resolved, Pal> = {
  dark: { bg: '#121214', side: '#18181b', panel: '#1f1f22', panel2: '#28282c', hover: '#2e2e33', line: '#2c2c30', line2: '#3d3d42', text: '#f2f2f3', dim: '#adadb3', mute: '#7a7a80' },
  dim: { bg: '#1b1c20', side: '#202126', panel: '#26272d', panel2: '#2e3036', hover: '#34363d', line: '#33353b', line2: '#43454c', text: '#f2f2f3', dim: '#b0b1b8', mute: '#7e8087' },
  black: { bg: '#000000', side: '#0a0a0b', panel: '#111113', panel2: '#18181b', hover: '#1f1f23', line: '#1f1f22', line2: '#2e2e33', text: '#f2f2f3', dim: '#a8a8ae', mute: '#76767c' },
  light: { bg: '#f5f5f5', side: '#fafafa', panel: '#ffffff', panel2: '#f0f0f0', hover: '#ebebeb', line: '#e0e0e0', line2: '#d1d1d1', text: '#242424', dim: '#424242', mute: '#707070' },
};

export const THEME_NAMES: Record<ThemeId, string> = { system: 'System', dark: 'Dark', dim: 'Dim', black: 'Black', light: 'Light' };

const hex = (h: string) => { const n = parseInt(h.replace('#', '').padEnd(6, '0').slice(0, 6), 16); return [(n >> 16) & 255, (n >> 8) & 255, n & 255]; };
const toHex = (c: number[]) => `#${c.map((v) => Math.round(Math.max(0, Math.min(255, v))).toString(16).padStart(2, '0')).join('')}`;
export const mix = (a: string, b: string, t: number) => { const x = hex(a), y = hex(b); return toHex(x.map((v, i) => v + (y[i] - v) * t)); };
export const isHex = (s: string) => /^#[0-9a-f]{6}$/i.test(s);

/** 16-step Fluent brand ramp with the accent at 100. */
function ramp(accent: string): BrandVariants {
  const steps = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160] as const;
  const out = {} as Record<number, string>;
  for (const s of steps) out[s] = s <= 100 ? mix('#000000', accent, 0.08 + (s / 100) * 0.92) : mix(accent, '#ffffff', ((s - 100) / 60) * 0.88);
  return out as unknown as BrandVariants;
}

export function resolveTheme(t: ThemeId, ov?: ThemeOverlay): Resolved {
  const r: Resolved = t !== 'system' ? t : matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  // a dark-only (or light-only) theme add-on wins over the user's mode
  const modes = ov?.modes?.filter((m) => m === 'dark' || m === 'light');
  if (modes?.length && !modes.includes(r === 'light' ? 'light' : 'dark')) return modes[0];
  return r;
}

const base = (t: Resolved) => (t === 'light' ? 'light' : 'dark');
export const accentOf = (p: Pick<Prefs, 'accent' | 'themeAccent'>, ov?: ThemeOverlay) =>
  ov?.accent && isHex(ov.accent) && p.themeAccent !== false ? ov.accent : isHex(p.accent) ? p.accent : DEFAULT_PREFS.accent;
const palette = (t: Resolved, ov?: ThemeOverlay): Pal => ({ ...PALETTES[t], ...(ov?.palette?.[base(t)] ?? {}) });

export function fluentTheme(t: Resolved, accent: string, ov?: ThemeOverlay): Theme {
  const out = builtinFluent(t, accent, ov);
  const tokens = ov?.tokens?.[base(t)];
  return tokens ? { ...out, ...tokens } as Theme : out;
}

function builtinFluent(t: Resolved, accent: string, ov?: ThemeOverlay): Theme {
  const a = isHex(accent) ? accent : DEFAULT_PREFS.accent;
  const b = ramp(a);
  const p = palette(t, ov);
  if (t === 'light') {
    return {
      ...createLightTheme(b),
      colorNeutralBackground2: p.side, colorNeutralBackground3: p.bg,
      colorBrandBackground: b[80], colorBrandBackgroundHover: b[70], colorBrandBackgroundPressed: b[60],
      colorBrandForeground1: b[70], colorBrandForegroundLink: b[70], colorCompoundBrandStroke: b[80],
    };
  }
  return {
    ...createDarkTheme(b),
    colorNeutralBackground1: p.panel, colorNeutralBackground1Hover: p.panel2, colorNeutralBackground1Pressed: p.hover,
    colorNeutralBackground2: p.side, colorNeutralBackground3: p.bg, colorNeutralBackground4: p.panel2,
    colorSubtleBackgroundHover: p.hover, colorSubtleBackgroundPressed: mix(p.hover, '#ffffff', 0.04),
    colorNeutralStroke1: p.line2, colorNeutralStroke2: p.line,
    colorNeutralForeground1: p.text, colorNeutralForeground2: p.dim, colorNeutralForeground3: p.mute,
    colorBrandBackground: b[90], colorBrandBackgroundHover: b[100], colorBrandBackgroundPressed: b[80],
    colorBrandForeground1: b[110], colorBrandForegroundLink: b[110], colorNeutralForeground2BrandHover: b[110],
    colorCompoundBrandStroke: b[100], colorCompoundBrandBackground: b[100],
  };
}

const PAL_VARS = ['bg', 'side', 'panel', 'text', 'dim', 'mute'] as const;
let addonVars: string[] = [];

/** Push prefs onto <html> so plain CSS can follow them. */
export function applyPrefs(p: Prefs, t: Resolved, ov?: ThemeOverlay) {
  const h = document.documentElement;
  h.dataset.theme = t;
  if (ov) h.dataset.addonTheme = ov.id; else delete h.dataset.addonTheme;
  // theme add-on: palette colours + free CSS variables, cleared again when the theme changes
  for (const k of addonVars) h.style.removeProperty(k);
  const vars: Record<string, string> = {};
  const pal = ov?.palette?.[base(t)];
  if (pal) for (const k of PAL_VARS) if (pal[k]) vars[`--${k}`] = pal[k];
  Object.assign(vars, ov?.vars?.all, ov?.vars?.[base(t)], ov?.settingVars);
  addonVars = Object.keys(vars).filter((k) => k.startsWith('--'));
  for (const k of addonVars) h.style.setProperty(k, vars[k]);
  h.dataset.scale = p.scale;
  h.dataset.density = p.density;
  h.dataset.font = p.font;
  h.classList.toggle('noglass', !p.glass);
  h.classList.toggle('nomotion', !p.motion);
  h.style.colorScheme = t === 'light' ? 'light' : 'dark';
  const a = accentOf(p, ov);
  h.style.setProperty('--accent', a);
  h.style.setProperty('--accent-soft', `${a}26`);
  h.style.setProperty('--accent-text', t === 'light' ? mix(a, '#000000', 0.25) : mix(a, '#ffffff', 0.18));
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="5.5" fill="${a}"/><path transform="translate(4.2 4.2) scale(.65)" d="M2 12.5h4.5L9 6l5.5 12L17 12.5h5" fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
  document.querySelectorAll<HTMLLinkElement>('link[rel="icon"]').forEach((l) => { l.type = 'image/svg+xml'; l.href = `data:image/svg+xml,${encodeURIComponent(svg)}`; });
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', palette(t, ov).bg);
}
