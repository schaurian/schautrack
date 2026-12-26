import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import ApiTokenSettings from './ApiTokenSettings';
import { listApiTokens } from '@/api/apiTokens';

vi.mock('@/api/apiTokens', () => ({
  listApiTokens: vi.fn(),
  createApiToken: vi.fn(),
  revokeApiToken: vi.fn(),
}));

// A token list that failed to load used to render as "No API tokens", telling
// the user they had none when the request had simply failed.
describe('ApiTokenSettings load failure', () => {
  beforeEach(() => {
    vi.mocked(listApiTokens).mockReset();
  });

  it('shows an error with Try again instead of the empty list, and recovers', async () => {
    vi.mocked(listApiTokens)
      .mockRejectedValueOnce(new Error('Request failed'))
      .mockResolvedValueOnce({ tokens: [], scopes: [], max: 20 } as unknown as Awaited<ReturnType<typeof listApiTokens>>);
    render(<ApiTokenSettings />);

    expect(await screen.findByRole('alert')).toHaveTextContent('Something went wrong');
    expect(screen.queryByText(/No API tokens/)).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(screen.getByText(/No API tokens/)).toBeInTheDocument());
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});
