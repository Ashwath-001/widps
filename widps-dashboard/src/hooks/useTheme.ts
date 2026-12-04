import { useState, useEffect, useCallback } from 'react';

type Theme = 'dark' | 'light';
const THEME_EVENT = 'widps:themechange';

function getStoredTheme(): Theme {
  const stored = localStorage.getItem('widps_theme');
  if (stored === 'light' || stored === 'dark') return stored;
  return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
}

export function useTheme(): [Theme, () => void] {
  const [theme, setTheme] = useState<Theme>(getStoredTheme);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'light') {
      root.classList.add('light');
    } else {
      root.classList.remove('light');
    }
    localStorage.setItem('widps_theme', theme);
  }, [theme]);

  useEffect(() => {
    const sync = () => setTheme(getStoredTheme());
    window.addEventListener(THEME_EVENT, sync);
    return () => window.removeEventListener(THEME_EVENT, sync);
  }, []);

  const toggle = useCallback(() => {
    const next: Theme = getStoredTheme() === 'dark' ? 'light' : 'dark';
    localStorage.setItem('widps_theme', next);
    setTheme(next);
    window.dispatchEvent(new Event(THEME_EVENT));
  }, []);

  return [theme, toggle];
}
