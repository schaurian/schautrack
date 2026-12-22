import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import PasswordSettings, { canSubmitPassword } from './PasswordSettings';
import { savePassword } from '@/api/settings';

vi.mock('@/api/settings', () => ({ savePassword: vi.fn() }));

// The Radix checkbox measures itself with ResizeObserver, which jsdom lacks.
vi.stubGlobal(
  'ResizeObserver',
  class {
    observe() {}
    unobserve() {}
    disconnect() {}
  },
);

describe('PasswordSettings', () => {
  it('states the password rule under the new password', () => {
    render(<PasswordSettings />);
    expect(screen.getByText('At least 10 characters.')).toBeInTheDocument();
    expect(screen.getByLabelText('New password')).toHaveAccessibleDescription('At least 10 characters.');
  });

  it('keeps Update Password disabled until both fields are filled in', () => {
    render(<PasswordSettings />);
    const submit = screen.getByRole('button', { name: 'Update password' });
    expect(submit).toBeDisabled();
    fireEvent.change(screen.getByLabelText('New password'), { target: { value: 'long-enough-pw' } });
    expect(submit).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Confirm password'), { target: { value: 'long-enough-pw' } });
    expect(submit).toBeEnabled();
  });

  it('needs the minimum length before it enables', () => {
    expect(canSubmitPassword('', '')).toBe(false);
    expect(canSubmitPassword('short', 'short')).toBe(false);
    expect(canSubmitPassword('0123456789', '')).toBe(false);
    expect(canSubmitPassword('0123456789', '0123456789')).toBe(true);
  });

  it('asks to revoke API tokens by default, and not once unticked', async () => {
    vi.mocked(savePassword).mockResolvedValue({ ok: true });
    render(<PasswordSettings />);
    const box = screen.getByRole('checkbox', { name: /revoke all API tokens/ });
    expect(box).toBeChecked();
    const fill = () => {
      fireEvent.change(screen.getByLabelText('New password'), { target: { value: 'long-enough-pw' } });
      fireEvent.change(screen.getByLabelText('Confirm password'), { target: { value: 'long-enough-pw' } });
      fireEvent.click(screen.getByRole('button', { name: 'Update password' }));
    };
    fill();
    await waitFor(() => expect(savePassword).toHaveBeenLastCalledWith(expect.objectContaining({ revoke_api_tokens: true })));
    fireEvent.click(box);
    fill();
    await waitFor(() => expect(savePassword).toHaveBeenLastCalledWith(expect.objectContaining({ revoke_api_tokens: false })));
  });
});
