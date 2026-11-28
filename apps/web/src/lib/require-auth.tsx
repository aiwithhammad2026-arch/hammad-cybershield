import { Navigate, Outlet, useLocation } from 'react-router';
import { LoadingSkeleton } from '../components/ui/loading-skeleton';
import { sanitizeReturnTo } from './return-to';
import { useSession } from './session';

export function RequireAuth() {
  const { session, isLoading } = useSession();
  const location = useLocation();

  if (isLoading) {
    return (
      <div className="p-6">
        <LoadingSkeleton lines={4} />
      </div>
    );
  }

  if (!session?.user) {
    const from = sanitizeReturnTo(`${location.pathname}${location.search}${location.hash}`);
    return <Navigate to="/login" replace state={from ? { from } : undefined} />;
  }

  return <Outlet />;
}

export function RedirectIfAuthed() {
  const { session, isLoading } = useSession();
  const location = useLocation();
  if (isLoading) return <div className="p-6"><LoadingSkeleton lines={3} /></div>;
  if (session?.user) {
    const from = sanitizeReturnTo((location.state as { from?: unknown } | null)?.from);
    return <Navigate to={from ?? '/dashboard'} replace />;
  }
  return <Outlet />;
}
