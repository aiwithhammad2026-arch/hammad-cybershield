import { render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { HomePage } from './home-page';

afterEach(() => {
  vi.restoreAllMocks();
});

describe('HomePage', () => {
  it('shows loading then health status', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({ status: 'ok' }),
      }),
    );

    render(<HomePage />);
    expect(screen.getByText('Checking API health...')).toBeInTheDocument();
    expect(await screen.findByText('ok')).toBeInTheDocument();
  });

  it('shows an error when the API is unreachable', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('Network down')));

    render(<HomePage />);
    expect(await screen.findByText(/Could not reach API/i)).toBeInTheDocument();
  });
});
