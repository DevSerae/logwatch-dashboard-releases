import { useState } from 'react';
import { Button, Dropdown, Input, Option, Switch, Tooltip } from '@fluentui/react-components';
import { ArrowUpRegular, ArrowDownRegular, EyeRegular, EyeOffRegular } from '@fluentui/react-icons';
import { store, useStore } from '../store';
import { ACCENTS, PALETTES, THEME_NAMES, isHex, type Prefs, type ThemeId } from '../theme';
import { ThemePicker } from '../addons/AddonsSettings';
import { TABS } from '../lib/tabs';
import { Group, Row } from './ui';

function Swatch({ t, on, onClick }: { t: ThemeId; on: boolean; onClick: () => void }) {
  const p = t === 'system' ? null : PALETTES[t];
  return (
    <button className={`swatch${on ? ' on' : ''}`} onClick={onClick}>
      <span className="prev" style={p ? { background: p.bg } : { background: `linear-gradient(135deg, ${PALETTES.light.bg} 50%, ${PALETTES.dark.bg} 50%)` }}>
        {p && <><span style={{ background: p.side }} /><span style={{ background: p.panel, borderColor: p.line }}><i style={{ background: 'var(--accent)' }} /></span></>}
      </span>
      <span className="n">{THEME_NAMES[t]}</span>
    </button>
  );
}

const REFRESH: [number, string][] = [[0, 'Only on changes'], [30, 'Every 30 seconds'], [60, 'Every minute'], [300, 'Every 5 minutes'], [900, 'Every 15 minutes']];

/** Tab order and which tabs show in the sidebar (Needs action and Features always show). */
function TabOrder() {
  const prefs = useStore((s) => s.prefs);
  const main = TABS.filter((t) => t.id !== 'features');
  const rank = (id: string) => { const i = (prefs.tabOrder ?? []).indexOf(id); return i < 0 ? 99 : i; };
  const order = prefs.tabOrder?.length ? [...main].sort((a, b) => rank(a.id) - rank(b.id)) : main;
  const hidden = prefs.hiddenTabs ?? [];
  const move = (i: number, d: number) => {
    const ids = order.map((t) => t.id); const j = i + d;
    if (j < 0 || j >= ids.length) return;
    [ids[i], ids[j]] = [ids[j], ids[i]];
    store.setPrefs({ tabOrder: ids });
  };
  return (
    <div className="tab-order">
      {order.map((t, i) => {
        const off = t.id !== 'action' && hidden.includes(t.id);
        return (
          <div key={t.id} className={`tab-order-row${off ? ' off' : ''}`}>
            {t.icon}<span className="l">{t.label}</span>
            {t.id !== 'action' && (
              <Tooltip content={off ? 'Show in the sidebar' : 'Hide from the sidebar'} relationship="label">
                <Button size="small" appearance="subtle" icon={off ? <EyeOffRegular /> : <EyeRegular />}
                  onClick={() => store.setPrefs({ hiddenTabs: off ? hidden.filter((x) => x !== t.id) : [...hidden, t.id] })} />
              </Tooltip>
            )}
            <Button size="small" appearance="subtle" icon={<ArrowUpRegular />} disabled={i === 0} aria-label="Move up" onClick={() => move(i, -1)} />
            <Button size="small" appearance="subtle" icon={<ArrowDownRegular />} disabled={i === order.length - 1} aria-label="Move down" onClick={() => move(i, 1)} />
          </div>
        );
      })}
      {(prefs.tabOrder?.length || hidden.length) ? <Button size="small" appearance="subtle" onClick={() => store.setPrefs({ tabOrder: [], hiddenTabs: [] })}>Reset</Button> : null}
    </div>
  );
}

export function Appearance() {
  const prefs = useStore((s) => s.prefs);
  const set = (p: Partial<Prefs>) => store.setPrefs(p);
  const [custom, setCustom] = useState(ACCENTS.some(([, c]) => c === prefs.accent) ? '' : prefs.accent);
  const notifyOk = 'Notification' in window;
  return (
    <>
      <Group title="Theme">
        <div className="swatches">{(Object.keys(THEME_NAMES) as ThemeId[]).map((t) => <Swatch key={t} t={t} on={prefs.theme === t} onClick={() => set({ theme: t })} />)}</div>
      </Group>
      <ThemePicker />
      <Group title="Accent colour">
        <div className="accents">
          {ACCENTS.map(([n, c]) => (
            <Tooltip key={c} content={n} relationship="label">
              <button className={`accent${prefs.accent === c ? ' on' : ''}`} style={{ background: c }} onClick={() => { set({ accent: c }); setCustom(''); }} />
            </Tooltip>
          ))}
          <label className={`accent custom${custom ? ' on' : ''}`} style={{ background: custom || 'conic-gradient(#ff6b6b, #fcc419, #69db7c, #4dabf7, #9085e9, #f783ac, #ff6b6b)' }}>
            <input type="color" value={isHex(prefs.accent) ? prefs.accent : '#9085e9'} onChange={(e) => { setCustom(e.target.value); set({ accent: e.target.value }); }} />
          </label>
          <Input size="small" className="mono" style={{ width: 110 }} value={prefs.accent} onChange={(_, d) => { if (isHex(d.value)) { setCustom(d.value); set({ accent: d.value }); } }} />
        </div>
      </Group>
      <Group title="Display">
        <Row label="Mica and acrylic" hint="Tinted, translucent surfaces like Windows 11. Turn off on slow machines.">
          <Switch checked={prefs.glass} onChange={(_, d) => set({ glass: d.checked })} />
        </Row>
        <Row label="Animations" hint="Page transitions, the logo pulse and other motion. Your system's reduced-motion setting is always respected.">
          <Switch checked={prefs.motion} onChange={(_, d) => set({ motion: d.checked })} />
        </Row>
        <Row label="Text size">
          <Dropdown value={{ small: 'Small', normal: 'Normal', large: 'Large' }[prefs.scale]} selectedOptions={[prefs.scale]} onOptionSelect={(_, d) => set({ scale: d.optionValue as Prefs['scale'] })}>
            <Option value="small">Small</Option><Option value="normal">Normal</Option><Option value="large">Large</Option>
          </Dropdown>
        </Row>
        <Row label="Density">
          <Dropdown value={{ compact: 'Compact', normal: 'Normal', comfy: 'Comfortable' }[prefs.density]} selectedOptions={[prefs.density]} onOptionSelect={(_, d) => set({ density: d.optionValue as Prefs['density'] })}>
            <Option value="compact">Compact</Option><Option value="normal">Normal</Option><Option value="comfy">Comfortable</Option>
          </Dropdown>
        </Row>
        <Row label="Font" hint="Inter is tuned for screens; logs and code always use JetBrains Mono.">
          <Dropdown value={{ inter: 'Inter', segoe: 'Segoe UI', system: 'System' }[prefs.font]} selectedOptions={[prefs.font]} onOptionSelect={(_, d) => set({ font: d.optionValue as Prefs['font'] })}>
            <Option value="inter">Inter</Option><Option value="segoe">Segoe UI</Option><Option value="system">System</Option>
          </Dropdown>
        </Row>
      </Group>
      <Group title="Board">
        <Row label="Refresh" hint="How often the board reloads on its own. It also updates the moment a check finishes.">
          <Dropdown value={REFRESH.find(([v]) => v === prefs.refresh)?.[1] ?? `Every ${prefs.refresh}s`} selectedOptions={[String(prefs.refresh)]} onOptionSelect={(_, d) => set({ refresh: Number(d.optionValue) })}>
            {REFRESH.map(([v, l]) => <Option key={v} value={String(v)}>{l}</Option>)}
          </Dropdown>
        </Row>
        <Row label="Start on" hint="The tab that opens when you go to the board's address.">
          <Dropdown value={prefs.start === 'last' ? 'The last tab I used' : TABS.find((t) => t.id === prefs.start)?.label ?? 'Needs action'} selectedOptions={[prefs.start]} onOptionSelect={(_, d) => set({ start: d.optionValue ?? 'last' })}>
            <Option value="last">The last tab I used</Option>
            {TABS.map((t) => <Option key={t.id} value={t.id}>{t.label}</Option>)}
          </Dropdown>
        </Row>
        <Row label="Browser notifications" hint={notifyOk ? 'New critical and error problems pop up while the board is open in a background tab.' : "This browser can't show notifications."}>
          <Switch disabled={!notifyOk} checked={prefs.browserNotify} onChange={(_, d) => {
            set({ browserNotify: d.checked });
            if (d.checked && Notification.permission === 'default') void Notification.requestPermission();
          }} />
        </Row>
        <Row label="Tabs" hint="Order the sidebar and hide tabs you don't use. Hidden tabs still open from search (Ctrl K).">
          <TabOrder />
        </Row>
      </Group>
    </>
  );
}
