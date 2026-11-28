import type { RefObject } from 'react';
import { NavLink } from 'react-router';
import { LogOut, Menu } from 'lucide-react';
import { Button } from '../ui/button';
import { ThemeToggle } from '../ui/theme-toggle';

export function AppHeader({
  menuButtonRef,
  onOpenMenu,
  userName,
  onSignOut,
}: {
  menuButtonRef: RefObject<HTMLButtonElement | null>;
  onOpenMenu: () => void;
  userName?: string | null;
  onSignOut: () => void;
}) {
  return (
    <header className="flex min-h-14 items-center justify-between gap-2 border-b border-[var(--border)] px-3 sm:px-4">
      <div className="flex min-w-0 items-center gap-2">
        <Button
          ref={menuButtonRef}
          variant="ghost"
          className="shrink-0 px-2 lg:hidden"
          onClick={onOpenMenu}
          aria-label="Open menu"
        >
          <Menu size={18} />
        </Button>
        <span className="hidden truncate text-sm text-[var(--text-muted)] sm:block">
          {userName ? `Signed in as ${userName}` : 'Demo mode'}
        </span>
      </div>
      <div className="flex shrink-0 items-center gap-1 sm:gap-2">
        <NavLink
          to="/notifications"
          className="hidden text-sm text-[var(--text-muted)] hover:text-[var(--text)] sm:inline"
        >
          Notifications
        </NavLink>
        <ThemeToggle className="px-2 sm:px-4" />
        <Button variant="ghost" className="px-2 sm:px-4" onClick={onSignOut} aria-label="Sign out">
          <LogOut size={16} />
          <span className="hidden sm:inline">Sign out</span>
        </Button>
      </div>
    </header>
  );
}
