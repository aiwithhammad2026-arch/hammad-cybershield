import { createContext, useContext } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { demoEnter, getSession, logout, type SessionResponse } from '../api/auth';
import { setCsrfToken } from '../api/client';
import { IS_MOCK } from '../api/env';

type SessionContextValue = {
  session: SessionResponse | undefined;
  isLoading: boolean;
  isError: boolean;
  isMock: boolean;
  enterDemo: () => Promise<void>;
  signOut: () => Promise<void>;
  refreshSession: () => Promise<SessionResponse | undefined>;
};

const SessionContext = createContext<SessionContextValue | null>(null);

async function fetchSession(): Promise<SessionResponse> {
  const session = await getSession();
  setCsrfToken(session.csrf_token ?? '');
  return session;
}

export function SessionProvider({ children }: { children: React.ReactNode }) {
  const query = useQuery({
    queryKey: ['session'],
    queryFn: fetchSession,
    staleTime: 30_000,
  });

  const refreshSession = async () => {
    const result = await query.refetch();
    return result.data;
  };

  const demoMutation = useMutation({
    mutationFn: demoEnter,
    onSuccess: async () => {
      await refreshSession();
    },
  });

  const logoutMutation = useMutation({
    mutationFn: logout,
    onSettled: async () => {
      setCsrfToken('');
      await refreshSession();
    },
  });

  const value: SessionContextValue = {
    session: query.data,
    isLoading: query.isLoading,
    isError: query.isError,
    isMock: IS_MOCK,
    enterDemo: async () => {
      if (!IS_MOCK) return;
      await demoMutation.mutateAsync();
    },
    signOut: async () => {
      try {
        await logoutMutation.mutateAsync();
      } catch {
        setCsrfToken('');
        await refreshSession();
      }
    },
    refreshSession,
  };

  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession() {
  const ctx = useContext(SessionContext);
  if (!ctx) throw new Error('useSession must be used within SessionProvider');
  return ctx;
}
