import { createContext, useContext } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { demoEnter, getSession, logout, type SessionResponse } from '../api/auth';
import { IS_MOCK } from '../api/env';

type SessionContextValue = {
  session: SessionResponse | undefined;
  isLoading: boolean;
  isError: boolean;
  isMock: boolean;
  enterDemo: () => Promise<void>;
  signOut: () => Promise<void>;
  refetch: () => Promise<void>;
};

const SessionContext = createContext<SessionContextValue | null>(null);

export function SessionProvider({ children }: { children: React.ReactNode }) {
  const qc = useQueryClient();
  const query = useQuery({ queryKey: ['session'], queryFn: getSession });
  const demoMutation = useMutation({
    mutationFn: demoEnter,
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['session'] });
    },
  });
  const logoutMutation = useMutation({
    mutationFn: logout,
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['session'] });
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
      await logoutMutation.mutateAsync();
    },
    refetch: async () => {
      await query.refetch();
    },
  };

  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession() {
  const ctx = useContext(SessionContext);
  if (!ctx) throw new Error('useSession must be used within SessionProvider');
  return ctx;
}
