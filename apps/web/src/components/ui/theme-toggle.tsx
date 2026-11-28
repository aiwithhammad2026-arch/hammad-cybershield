import { useEffect, useState } from 'react';
import { applyTheme, getStoredTheme, type ThemePreference } from '../../lib/theme';
import { Button } from './button';

const options: ThemePreference[] = ['dark', 'light', 'system'];

export function ThemeToggle({ className }: { className?: string }) {
  const [pref, setPref] = useState<ThemePreference>('dark');

  useEffect(() => {
    const stored = getStoredTheme();
    setPref(stored);
    applyTheme(stored);
  }, []);

  function cycle() {
    const idx = options.indexOf(pref);
    const next = options[(idx + 1) % options.length];
    setPref(next);
    applyTheme(next);
  }

  return (
    <Button variant="ghost" className={className} onClick={cycle} aria-label={`Theme: ${pref}. Click to change.`}>
      Theme: {pref}
    </Button>
  );
}
