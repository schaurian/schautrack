import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import OIDCSettings from './OIDCSettings';

const apiMock = vi.fn();
vi.mock('@/api/client', () => ({ api: (...args: unknown[]) => apiMock(...args) }));
// Real by default; one test holds it open to prove the redirect waits for it.
const settled = vi.hoisted(() => ({ hold: null as Promise<void> | null }));
vi.mock('@/hooks/useOverlayHistory', async (orig) => {
  const real = await orig<typeof import('@/hooks/useOverlayHistory')>();
  return { ...real, whenHistorySettled: () => settled.hold ?? real.whenHistorySettled() };
});
vi.mock('@/stores/authStore', () => ({
  useAuthStore: (sel: (s: { fetchUser: () => void }) => unknown) => sel({ fetchUser: () => {} }),
}));

const provider = { label: 'Pocket ID', slug: 'pocket-id', logo: '' };

/** Calls that actually unlink (as opposed to the account lookup). */
const unlinkCalls = () => apiMock.mock.calls.filter(([path]) => path === '/settings/oidc/unlink');

describe('OIDCSettings unlink', () => {
  beforeEach(() => {
    apiMock.mockReset();
    apiMock.mockImplementation(async (path: string) =>
      path === '/api/settings' ? { oidcAccounts: [{ id: 7, provider: 'pocket-id' }] } : { ok: true },
    );
  });

  it('asks in an AlertDialog instead of confirm()', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm');
    render(<OIDCSettings provider={provider} linked onUpdate={() => {}} />);
    await userEvent.click(screen.getByRole('button', { name: 'Unlink' }));
    expect(await screen.findByRole('alertdialog', { name: 'Unlink Pocket ID?' })).toBeInTheDocument();
    expect(confirmSpy).not.toHaveBeenCalled();
  });

  it('Cancel calls nothing', async () => {
    const onUpdate = vi.fn();
    render(<OIDCSettings provider={provider} linked onUpdate={onUpdate} />);
    await userEvent.click(screen.getByRole('button', { name: 'Unlink' }));
    const dialog = await screen.findByRole('alertdialog');
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    // Give any stray async handler a chance to run before asserting silence.
    await new Promise((r) => setTimeout(r, 0));
    expect(apiMock).not.toHaveBeenCalled();
    expect(onUpdate).not.toHaveBeenCalled();
  });

  it('Confirm calls the unlink API once with the linked account', async () => {
    const onUpdate = vi.fn();
    render(<OIDCSettings provider={provider} linked onUpdate={onUpdate} />);
    await userEvent.click(screen.getByRole('button', { name: 'Unlink' }));
    await screen.findByRole('alertdialog');
    // The dialog's confirm button is the only "Unlink" button inside it.
    const confirm = screen.getAllByRole('button', { name: 'Unlink' }).find((b) => b.closest('[role="alertdialog"]'));
    await userEvent.click(confirm!);
    await waitFor(() => expect(onUpdate).toHaveBeenCalledTimes(1));
    expect(unlinkCalls()).toHaveLength(1);
    expect(unlinkCalls()[0][1]).toMatchObject({ method: 'POST', body: JSON.stringify({ id: 7 }) });
  });

  it('an unlinked provider offers Link and no Unlink', () => {
    render(<OIDCSettings provider={provider} linked={false} onUpdate={() => {}} />);
    expect(screen.getByRole('button', { name: 'Link' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Unlink' })).toBeNull();
  });
});

describe('OIDCSettings link', () => {
  const realLocation = window.location;

  beforeEach(() => {
    apiMock.mockReset();
    // jsdom cannot navigate; capture the assignment instead.
    Object.defineProperty(window, 'location', { configurable: true, value: { href: '/account' } });
  });

  afterEach(() => {
    Object.defineProperty(window, 'location', { configurable: true, value: realLocation });
  });

  it('starts the link with a POST (step-up and CSRF gated) and follows the returned URL', async () => {
    apiMock.mockResolvedValue({ ok: true, url: 'https://idp.example/authorize?state=x' });
    render(<OIDCSettings provider={provider} linked={false} onUpdate={() => {}} />);
    await userEvent.click(screen.getByRole('button', { name: 'Link' }));
    await waitFor(() => expect(window.location.href).toBe('https://idp.example/authorize?state=x'));
    expect(apiMock).toHaveBeenCalledTimes(1);
    expect(apiMock.mock.calls[0][0]).toBe('/auth/oidc/link');
    expect(apiMock.mock.calls[0][1]).toMatchObject({ method: 'POST', body: JSON.stringify({ next: '/account' }) });
  });

  it('redirects only after the step-up modal has popped its history entry', async () => {
    // The step-up modal closes as the link request resolves; its close is a
    // history.back(), which cancels a redirect that is still loading.
    let release!: () => void;
    settled.hold = new Promise<void>((r) => { release = r; });
    try {
      apiMock.mockResolvedValue({ ok: true, url: 'https://idp.example/authorize?state=y' });
      render(<OIDCSettings provider={provider} linked={false} onUpdate={() => {}} />);
      await userEvent.click(screen.getByRole('button', { name: 'Link' }));
      await waitFor(() => expect(apiMock).toHaveBeenCalledTimes(1));
      await new Promise((r) => setTimeout(r, 20));
      expect(window.location.href).toBe('/account');
      release();
      await waitFor(() => expect(window.location.href).toBe('https://idp.example/authorize?state=y'));
    } finally {
      settled.hold = null;
    }
  });

  it('stays put when the link request fails (for example, step-up cancelled)', async () => {
    apiMock.mockRejectedValue(new Error('Step-up cancelled'));
    render(<OIDCSettings provider={provider} linked={false} onUpdate={() => {}} />);
    await userEvent.click(screen.getByRole('button', { name: 'Link' }));
    await waitFor(() => expect(apiMock).toHaveBeenCalledTimes(1));
    expect(window.location.href).toBe('/account');
  });
});
