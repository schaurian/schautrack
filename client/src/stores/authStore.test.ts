import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, setSessionGuard } from '@/api/client';
import type { User } from '@/types';

const getMe = vi.fn();
vi.mock('@/api/auth', () => ({ getMe: () => getMe() }));

const { useAuthStore } = await import('./authStore');
const { useToastStore } = await import('./toastStore');
const { toast } = await import('sonner');

const alice = { id: 1, email: 'alice@example.org' } as User;

describe('authStore.fetchUser (WEB-14)', () => {
  beforeEach(() => {
    useAuthStore.setState({ user: alice, isAdmin: false, pendingLinkRequests: 0, isLoading: false, isInitialized: true });
  });
  afterEach(() => getMe.mockReset());

  it('keeps the signed-in user when a background refresh hits a 502', async () => {
    getMe.mockRejectedValueOnce(new ApiError(502, 'Bad Gateway'));
    await useAuthStore.getState().fetchUser();
    expect(useAuthStore.getState().user).toBe(alice);
  });

  it('keeps the signed-in user on a network error', async () => {
    getMe.mockRejectedValueOnce(new TypeError('Failed to fetch'));
    await useAuthStore.getState().fetchUser();
    expect(useAuthStore.getState().user).toBe(alice);
  });

  it('clears the user on a 401', async () => {
    getMe.mockRejectedValueOnce(new ApiError(401, 'Not authenticated'));
    await useAuthStore.getState().fetchUser();
    expect(useAuthStore.getState().user).toBeNull();
  });

  it('falls back to signed out when the very first fetch fails', async () => {
    useAuthStore.setState({ user: null, isInitialized: false });
    getMe.mockRejectedValueOnce(new ApiError(502, 'Bad Gateway'));
    await useAuthStore.getState().fetchUser();
    expect(useAuthStore.getState()).toMatchObject({ user: null, isInitialized: true, isLoading: false });
  });

  it('does not swap in another account behind mounted forms; it signals a session change instead', async () => {
    const onSessionChanged = vi.fn();
    setSessionGuard({ currentUserId: () => null, onSessionChanged });
    getMe.mockResolvedValueOnce({ user: { id: 2, email: 'bob@example.org' }, isAdmin: false, pendingLinkRequests: 0 });
    await useAuthStore.getState().fetchUser();
    expect(onSessionChanged).toHaveBeenCalledTimes(1);
    expect(useAuthStore.getState().user).toBe(alice);
  });
});

describe('authStore clears toasts when the account changes', () => {
  const bob = { id: 2, email: 'bob@example.org' } as User;
  const undo = () => useToastStore.getState().addToast('success', 'Entry deleted', { label: 'Undo', onClick: () => {} });

  beforeEach(() => {
    useAuthStore.setState({ user: alice, isAdmin: false, pendingLinkRequests: 0, isLoading: false, isInitialized: true });
    useToastStore.setState({ toasts: [] });
  });
  afterEach(() => vi.restoreAllMocks());

  it('drops an Undo toast on sign-out, so it cannot run in the next account', () => {
    const dismiss = vi.spyOn(toast, 'dismiss');
    undo();
    expect(useToastStore.getState().toasts).toHaveLength(1);
    useAuthStore.getState().clearUser();
    expect(useToastStore.getState().toasts).toHaveLength(0);
    expect(dismiss).toHaveBeenCalledWith();
  });

  it('drops one raised after sign-out when the next account signs in', () => {
    useAuthStore.getState().clearUser();
    undo(); // a delete that answered after the sign-out
    useAuthStore.getState().setUser(bob);
    expect(useToastStore.getState().toasts).toHaveLength(0);
  });

  it('keeps toasts on a refresh of the same account and on the first load', () => {
    undo();
    useAuthStore.getState().setUser({ ...alice });
    expect(useToastStore.getState().toasts).toHaveLength(1);
    useAuthStore.setState({ user: null, isInitialized: false });
    useToastStore.setState({ toasts: [] });
    undo();
    useAuthStore.getState().setUser(alice);
    expect(useToastStore.getState().toasts).toHaveLength(1);
  });
});
