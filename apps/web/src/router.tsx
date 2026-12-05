import { createBrowserRouter, Navigate, RouterProvider, type RouteObject } from 'react-router';
import { AppLayout } from './layouts/app-layout';
import { AuthLayout } from './layouts/auth-layout';
import { PlainLayout } from './layouts/plain-layout';
import { RequireAuth, RedirectIfAuthed } from './lib/require-auth';
import { useSession } from './lib/session';
import { LoginPage } from './pages/login';
import { RegisterPage } from './pages/register';
import { ForgotPasswordPage } from './pages/forgot-password';
import { ResetPasswordPage } from './pages/reset-password';
import { TermsPage } from './pages/terms';
import { DashboardPage } from './pages/dashboard';
import { ScannerPage } from './pages/scanner';
import { ScansPage } from './pages/scans';
import { ScanDetailPage } from './pages/scan-detail';
import { VulnerabilitiesPage } from './pages/vulnerabilities';
import { VulnerabilityDetailPage } from './pages/vulnerability-detail';
import { ProjectsPage } from './pages/projects';
import { ProjectDetailPage } from './pages/project-detail';
import { ReportsPage } from './pages/reports';
import { AiAssistantPage } from './pages/ai-assistant';
import { NotificationsPage } from './pages/notifications';
import { SettingsPage } from './pages/settings';
import { NotFoundPage } from './pages/not-found';

function HomeRedirect() {
  const { session, isLoading } = useSession();
  if (isLoading) return null;
  return <Navigate to={session?.user ? '/dashboard' : '/login'} replace />;
}

export const routes: RouteObject[] = [
  { path: '/', element: <HomeRedirect /> },
  {
    element: <AuthLayout />,
    children: [
      {
        element: <RedirectIfAuthed />,
        children: [
          { path: '/login', element: <LoginPage /> },
          { path: '/register', element: <RegisterPage /> },
          { path: '/forgot-password', element: <ForgotPasswordPage /> },
        ],
      },
      { path: '/reset-password', element: <ResetPasswordPage /> },
    ],
  },
  {
    element: <PlainLayout />,
    children: [
      { path: '/terms', element: <TermsPage /> },
      { path: '*', element: <NotFoundPage /> },
    ],
  },
  {
    element: <RequireAuth />,
    children: [
      {
        element: <AppLayout />,
        children: [
          { path: '/dashboard', element: <DashboardPage /> },
          { path: '/scanner', element: <ScannerPage /> },
          { path: '/scans', element: <ScansPage /> },
          { path: '/scans/:id', element: <ScanDetailPage /> },
          { path: '/vulnerabilities', element: <VulnerabilitiesPage /> },
          { path: '/vulnerabilities/:id', element: <VulnerabilityDetailPage /> },
          { path: '/projects', element: <ProjectsPage /> },
          { path: '/projects/:id', element: <ProjectDetailPage /> },
          { path: '/reports', element: <ReportsPage /> },
          { path: '/ai-assistant', element: <AiAssistantPage /> },
          { path: '/notifications', element: <NotificationsPage /> },
          { path: '/settings', element: <SettingsPage /> },
        ],
      },
    ],
  },
];

const router = createBrowserRouter(routes);

export function AppRouter() {
  return <RouterProvider router={router} />;
}
