import { useEffect, useState } from 'react';
import { getHealth } from '../../api/health';

type LoadState = 'loading' | 'ready' | 'error';

export function HomePage() {
  const [status, setStatus] = useState<string>('');
  const [state, setState] = useState<LoadState>('loading');
  const [error, setError] = useState<string>('');

  useEffect(() => {
    let active = true;
    getHealth()
      .then((data) => {
        if (!active) return;
        setStatus(data.status);
        setState('ready');
      })
      .catch((err: unknown) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : 'Unknown error');
        setState('error');
      });
    return () => {
      active = false;
    };
  }, []);

  return (
    <main className="min-h-screen px-6 py-16" style={{ background: 'var(--bg)', color: 'var(--text)' }}>
      <div
        className="mx-auto max-w-2xl rounded-[10px] border p-8"
        style={{ background: 'var(--surface)', borderColor: 'var(--border)' }}
      >
        <p className="text-sm uppercase tracking-[0.2em]" style={{ color: 'var(--accent)' }}>
          Hammad CyberShield
        </p>
        <h1 className="mt-3 text-3xl font-semibold">Phase 1 skeleton</h1>
        <p className="mt-3 text-base" style={{ color: 'var(--text-muted)' }}>
          This page confirms the web app can reach the API health endpoint.
        </p>

        <div
          className="mt-8 rounded-[6px] border p-4"
          style={{ borderColor: 'var(--border-control)', background: 'var(--surface-raised)' }}
          aria-live="polite"
        >
          {state === 'loading' && <p>Checking API health...</p>}
          {state === 'ready' && (
            <p>
              API health: <span style={{ color: 'var(--accent)' }}>{status}</span>
            </p>
          )}
          {state === 'error' && (
            <p style={{ color: 'var(--critical)' }}>
              Could not reach API. {error}. Make sure the API is running on 127.0.0.1:8000.
            </p>
          )}
        </div>
      </div>
    </main>
  );
}
