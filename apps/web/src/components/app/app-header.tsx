import type { RefObject } from 'react';
import { NavLink } from 'react-router';
import { Bell, LogOut, Menu } from 'lucide-react';
import { useQuery } from '@tanstack/react-query';
import { getUnreadCount } from '../../api/notifications';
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
  const unreadQuery = useQuery({
    queryKey: ['notifications', 'unread-count'],
    queryFn: getUnreadCount,
    refetchInterval: 60_000,
    refetchOnWindowFocus: true,
    staleTime: 30_000,
  });
  const unreadCount = unreadQuery.data?.unread_count ?? 0;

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
          className="relative inline-flex min-h-10 min-w-10 items-center justify-center rounded-[6px] px-2 text-[var(--text-muted)] hover:bg-[var(--surface-raised)] hover:text-[var(--text)]"
          aria-label={unreadCount > 0 ? `Notifications, ${unreadCount} unread` : 'Notifications'}
        >
          <Bell size={18} aria-hidden="true" />
          {unreadCount > 0 && (
            <span
              className="absolute right-1 top-1 inline-flex min-w-[1.1rem] items-center justify-center rounded-full bg-[var(--critical)] px-1 text-[10px] font-semibold leading-4 text-white"
              aria-hidden="true"
            >
              {unreadCount > 99 ? '99+' : unreadCount}
            </span>
          )}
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
