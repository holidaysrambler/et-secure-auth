import React, { useState, useEffect } from 'react';
import { getTheme, setTheme, type Theme } from '../lib/theme.js';
import { IconSun, IconMoon, IconMonitor } from '../lib/icons.js';

export function ThemeToggle({ style }: { style?: React.CSSProperties }) {
  const [theme, setThemeState] = useState<Theme>(getTheme());

  function cycle() {
    const next: Theme = theme === 'light' ? 'dark' : theme === 'dark' ? 'system' : 'light';
    setTheme(next);
    setThemeState(next);
  }

  const Icon = theme === 'light' ? IconSun : theme === 'dark' ? IconMoon : IconMonitor;
  const label = theme === 'light' ? 'Light' : theme === 'dark' ? 'Dark' : 'System';

  return (
    <button
      onClick={cycle}
      title={`Theme: ${label} — click to change`}
      style={{
        display: 'flex', alignItems: 'center', gap: 6,
        padding: '6px 10px', borderRadius: 8,
        border: '1px solid var(--border)',
        background: 'transparent', cursor: 'pointer',
        color: 'var(--muted)', fontSize: 12, fontWeight: 500,
        transition: 'all 150ms',
        ...style,
      }}
    >
      <Icon size={15} />
      {label}
    </button>
  );
}
