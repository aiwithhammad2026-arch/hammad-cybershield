import { Navigate, Outlet, useLocation } from 'react-router';
import { LoadingSkeleton } from '../components/ui/loading-skeleton';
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
    return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  }

  return <Outlet />;
}

export function RedirectIfAuthed() {
  const { session, isLoading } = useSession();
  if (isLoading) return <div className="p-6"><LoadingSkeleton lines={3} /></div>;
  if (session?.user) return <Navigate to="/dashboard" replace />;
  return <Outlet />;
}
