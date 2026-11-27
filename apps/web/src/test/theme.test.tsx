import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it } from 'vitest';
import { ThemeToggle } from '../components/ui/theme-toggle';

beforeEach(() => {
  window.localStorage.clear();
  document.documentElement.dataset.theme = 'dark';
});

describe('theme toggle', () => {
  it('cycles theme and persists preference', async () => {
    const user = userEvent.setup();
    render(<ThemeToggle />);
    const btn = screen.getByRole('button', { name: /Theme: dark/i });
    await user.click(btn);
    expect(screen.getByRole('button', { name: /Theme: light/i })).toBeInTheDocument();
    expect(window.localStorage.getItem('cs-theme')).toBe('light');
    expect(document.documentElement.dataset.theme).toBe('light');
  });
});
