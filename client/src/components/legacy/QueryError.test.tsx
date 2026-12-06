import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { QueryError } from './QueryError';

// The pages not yet migrated (Dashboard, Settings, Account) still render the
// legacy QueryError on a failed initial load. It must show the redesign's
// error state, not the raw server message in a red box.
describe('legacy QueryError', () => {
  it('renders the ErrorState: plain-language title, Try again, raw message only under Details', () => {
    const onRetry = vi.fn();
    render(<QueryError error={new Error('boom')} onRetry={onRetry} />);

    expect(screen.getByRole('heading', { name: 'Something went wrong' })).toBeInTheDocument();
    expect(screen.queryByText('boom')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Details' }));
    expect(screen.getByText('boom')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });
});
