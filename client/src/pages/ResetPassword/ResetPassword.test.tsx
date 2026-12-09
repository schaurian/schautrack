import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { describe, expect, it, vi } from 'vitest';
import ResetPassword from './ResetPassword';

vi.mock('@/api/auth', () => ({ resetPassword: vi.fn() }));

function renderReset(state?: unknown) {
  return render(
    <MemoryRouter initialEntries={[{ pathname: '/reset-password', state }]}>
      <ResetPassword />
    </MemoryRouter>,
  );
}

describe('ResetPassword', () => {
  it('says where the code went', () => {
    renderReset({ email: 'someone@example.com' });
    expect(screen.getByText('We sent a code to someone@example.com. It can take a minute to arrive.')).toBeInTheDocument();
  });

  it('still explains the code without a known address', () => {
    renderReset();
    expect(screen.getByText('Enter the code from the email we sent you.')).toBeInTheDocument();
  });

  it('offers a new code via Forgot Password', () => {
    renderReset({ email: 'someone@example.com' });
    expect(screen.getByRole('link', { name: 'Send a new code' })).toHaveAttribute('href', '/forgot-password');
  });
});
