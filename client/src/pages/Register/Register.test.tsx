import { act, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import Register from './Register';

vi.mock('@/api/auth', () => ({
  register: vi.fn(),
  getRegistrationInfo: vi.fn(),
}));
vi.mock('@/api/passkeys', () => ({
  getAuthInfo: vi.fn(),
}));

import { getRegistrationInfo } from '@/api/auth';
import { getAuthInfo, type AuthInfo } from '@/api/passkeys';

const WITH_OIDC = { oidc: { label: 'Google', logo: '' } } as unknown as AuthInfo;

function renderRegister() {
  return render(
    <MemoryRouter initialEntries={['/register']}>
      <Register />
    </MemoryRouter>,
  );
}

describe('Register: single sign-on button', () => {
  beforeEach(() => {
    vi.mocked(getAuthInfo).mockResolvedValue(WITH_OIDC);
  });

  it('offers "Sign up with Google" on an open instance', async () => {
    vi.mocked(getRegistrationInfo).mockResolvedValue({ registrationEnabled: true, inviteRequired: false });
    renderRegister();
    expect(await screen.findByRole('button', { name: 'Sign up with Google' })).toBeInTheDocument();
  });

  it('hides "Sign up with Google" when an invite is required', async () => {
    vi.mocked(getRegistrationInfo).mockResolvedValue({ registrationEnabled: true, inviteRequired: true });
    renderRegister();
    // The invite field proves the registration info has landed.
    expect(await screen.findByLabelText(/invite code/i)).toBeInTheDocument();
    await waitFor(() => expect(getAuthInfo).toHaveBeenCalled());
    await Promise.resolve();
    expect(screen.queryByRole('button', { name: /Sign up with/ })).not.toBeInTheDocument();
  });

  it('does not flash the button before the registration info arrives', async () => {
    vi.mocked(getRegistrationInfo).mockReturnValue(new Promise(() => {}));
    renderRegister();
    await waitFor(() => expect(getAuthInfo).toHaveBeenCalled());
    // Let the auth info (with its OIDC provider) land and render.
    await act(() => new Promise((r) => setTimeout(r, 50)));
    expect(screen.queryByRole('button', { name: /Sign up with/ })).not.toBeInTheDocument();
  });
});

describe('Register: no consent step', () => {
  // The terms, privacy and health-data consent were removed with the legal
  // pages (#730): the server no longer asks for them, so the form has none.
  it('shows no consent checkboxes and no link to /terms or /privacy', async () => {
    vi.mocked(getAuthInfo).mockResolvedValue({} as AuthInfo);
    vi.mocked(getRegistrationInfo).mockResolvedValue({ registrationEnabled: true, inviteRequired: false });
    const { container } = renderRegister();
    expect(await screen.findByLabelText(/^email/i)).toBeInTheDocument();
    expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
    expect(container.querySelector('a[href="/terms"], a[href="/privacy"], a[href="/imprint"]')).toBeNull();
  });
});

describe('Register: sign-in link', () => {
  it('asks "Already have an account?" and offers "Sign in" as the link', async () => {
    vi.mocked(getAuthInfo).mockResolvedValue({} as AuthInfo);
    vi.mocked(getRegistrationInfo).mockResolvedValue({ registrationEnabled: true, inviteRequired: false });
    renderRegister();
    const link = await screen.findByRole('link', { name: 'Sign in' });
    expect(link).toHaveAttribute('href', '/login');
    expect(screen.getByText(/Already have an account\?/)).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /Already have an account/ })).toBeNull();
  });
});
