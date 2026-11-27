import { useEffect, useRef, useState } from 'react';
import { Outlet, useLocation } from 'react-router';
import { X } from 'lucide-react';
import { AppHeader } from '../components/app/app-header';
import { AppSidebar } from '../components/app/app-sidebar';
import { DemoBanner } from '../components/ui/demo-banner';
import { Button } from '../components/ui/button';
import { useSession } from '../lib/session';

const SIDEBAR_KEY = 'cs-sidebar-collapsed';

function getCollapsed(): boolean {
  try {
    return window.localStorage.getItem(SIDEBAR_KEY) === '1';
  } catch {
    return false;
  }
}

export function AppLayout() {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const { session, signOut } = useSession();
  const location = useLocation();
  const menuButtonRef = useRef<HTMLButtonElement>(null);
  const drawerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setCollapsed(getCollapsed());
  }, []);

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    if (!mobileOpen) return;
    const drawer = drawerRef.current;
    const focusable = drawer?.querySelectorAll<HTMLElement>(
      'a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])',
    );
    focusable?.[0]?.focus();

    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        e.preventDefault();
        setMobileOpen(false);
        menuButtonRef.current?.focus();
        return;
      }
      if (e.key === 'Tab' && drawer) {
        const nodes = Array.from(
          drawer.querySelectorAll<HTMLElement>(
            'a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])',
          ),
        );
        if (nodes.length === 0) return;
        const first = nodes[0];
        const last = nodes[nodes.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    }

    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [mobileOpen]);

  function toggleCollapsed() {
    const next = !collapsed;
    setCollapsed(next);
    try {
      window.localStorage.setItem(SIDEBAR_KEY, next ? '1' : '0');
    } catch {
      // ignore
    }
  }

  const sidebar = <AppSidebar collapsed={collapsed} onToggleCollapsed={toggleCollapsed} />;

  return (
    <div className="min-h-screen bg-[var(--bg)] text-[var(--text)]">
      <DemoBanner />
      <div className="flex min-h-[calc(100vh-41px)]">
        <div className="hidden lg:block">{sidebar}</div>
        {mobileOpen && (
          <div className="fixed inset-0 z-40 lg:hidden" role="dialog" aria-modal="true" aria-label="Navigation menu">
            <div
              className="absolute inset-0 bg-black/50"
              onClick={() => {
                setMobileOpen(false);
                menuButtonRef.current?.focus();
              }}
            />
            <div ref={drawerRef} className="absolute inset-y-0 left-0 w-[248px]">
              {sidebar}
              <Button
                variant="ghost"
                className="absolute right-2 top-2 z-50"
                onClick={() => {
                  setMobileOpen(false);
                  menuButtonRef.current?.focus();
                }}
                aria-label="Close menu"
              >
                <X size={18} />
              </Button>
            </div>
          </div>
        )}
        <div className="flex min-w-0 flex-1 flex-col">
          <AppHeader
            menuButtonRef={menuButtonRef}
            onOpenMenu={() => setMobileOpen(true)}
            userName={session?.user?.name}
            onSignOut={() => void signOut()}
          />
          <main className="flex-1 p-4 sm:p-6">
            <Outlet />
          </main>
        </div>
      </div>
    </div>
  );
}
