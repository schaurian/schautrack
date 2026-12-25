import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router';
import { describe, expect, it, vi } from 'vitest';
import VerifyEmail from './VerifyEmail';
import Register from '@/pages/Register/Register';
import Login from '@/pages/Login/Login';

vi.mock('@/api/auth', () => ({
  verifyEmail: vi.fn(),
  resendVerification: vi.fn(),
  register: vi.fn(),
  login: vi.fn(),
  reset2fa: vi.fn(),
  getRegistrationInfo: vi.fn(() => Promise.resolve({ registrationEnabled: true, inviteRequired: false })),
}));
vi.mock('@/api/passkeys', () => ({ getAuthInfo: vi.fn(() => Promise.resolve({})), passkeyLoginBegin: vi.fn(), passkeyLoginFinish: vi.fn() }));

import { login, register } from '@/api/auth';

// "Enter the verification code sent to your email" gave someone who mistyped
// the address no way to notice. The page names it when it knows it.
describe('VerifyEmail names the address the code went to', () => {
  it('shows the address handed over in navigation state', () => {
    render(
      <MemoryRouter initialEntries={[{ pathname: '/verify-email', state: { email: 'new@example.org' } }]}>
        <VerifyEmail />
      </MemoryRouter>,
    );
    expect(screen.getByText('Enter the code we sent to new@example.org.')).toBeInTheDocument();
  });

  it('falls back to the generic line on a direct visit', () => {
    render(
      <MemoryRouter initialEntries={['/verify-email']}>
        <VerifyEmail />
      </MemoryRouter>,
    );
    expect(screen.getByText('Enter the verification code sent to your email.')).toBeInTheDocument();
  });

  it('gets the address from the registration form', async () => {
    vi.mocked(register).mockResolvedValue({ ok: true, requireVerification: true } as Awaited<ReturnType<typeof register>>);
    const user = userEvent.setup();
    render(
      <MemoryRouter initialEntries={['/register']}>
        <Routes>
          <Route path="/register" element={<Register />} />
          <Route path="/verify-email" element={<VerifyEmail />} />
        </Routes>
      </MemoryRouter>,
    );
    await user.type(await screen.findByLabelText('Email'), 'typed@example.org');
    await user.type(screen.getByLabelText('Password', { exact: true }), 'test1234test');
    await user.type(screen.getByLabelText('Confirm password'), 'test1234test');
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    expect(await screen.findByText('Enter the code we sent to typed@example.org.')).toBeInTheDocument();
  });

  it('gets the address from the sign-in form of an unverified account', async () => {
    vi.mocked(login).mockResolvedValue({ ok: false, requireVerification: true } as Awaited<ReturnType<typeof login>>);
    const user = userEvent.setup();
    render(
      <MemoryRouter initialEntries={['/login']}>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/verify-email" element={<VerifyEmail />} />
        </Routes>
      </MemoryRouter>,
    );
    await user.type(await screen.findByLabelText('Email'), 'unverified@example.org');
    await user.type(screen.getByLabelText('Password'), 'test1234test');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByText('Enter the code we sent to unverified@example.org.')).toBeInTheDocument();
  });
});
