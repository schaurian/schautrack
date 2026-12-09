import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import PasswordSettings, { canSubmitPassword } from './PasswordSettings';

vi.mock('@/api/settings', () => ({ savePassword: vi.fn() }));

describe('PasswordSettings', () => {
  it('states the password rule under the new password', () => {
    render(<PasswordSettings />);
    expect(screen.getByText('At least 10 characters.')).toBeInTheDocument();
    expect(screen.getByLabelText('New Password')).toHaveAccessibleDescription('At least 10 characters.');
  });

  it('keeps Update Password disabled until both fields are filled in', () => {
    render(<PasswordSettings />);
    const submit = screen.getByRole('button', { name: 'Update Password' });
    expect(submit).toBeDisabled();
    fireEvent.change(screen.getByLabelText('New Password'), { target: { value: 'long-enough-pw' } });
    expect(submit).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Confirm Password'), { target: { value: 'long-enough-pw' } });
    expect(submit).toBeEnabled();
  });

  it('needs the minimum length before it enables', () => {
    expect(canSubmitPassword('', '')).toBe(false);
    expect(canSubmitPassword('short', 'short')).toBe(false);
    expect(canSubmitPassword('0123456789', '')).toBe(false);
    expect(canSubmitPassword('0123456789', '0123456789')).toBe(true);
  });
});
