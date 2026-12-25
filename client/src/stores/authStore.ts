import { create } from 'zustand';
import type { User } from '@/types';
import { getMe } from '@/api/auth';
import { ApiError, notifySessionChanged } from '@/api/client';
import { setToastAccount, useToastStore } from '@/stores/toastStore';

interface AuthState {
  user: User | null;
  isAdmin: boolean;
  pendingLinkRequests: number;
  isLoading: boolean;
  isInitialized: boolean;
  fetchUser: () => Promise<void>;
  setUser: (user: User | null, isAdmin?: boolean) => void;
  clearUser: () => void;
}

export const useAuthStore = create<AuthState>((set, get) => ({
  user: null,
  isAdmin: false,
  pendingLinkRequests: 0,
  isLoading: true,
  isInitialized: false,

  fetchUser: async () => {
    // Only surface the loading state on the initial fetch. Background
    // refreshes (e.g. Settings' onSave → refresh) must not flip pages into
    // their loading gate — that unmounts the whole tree and wipes local UI
    // state (2FA backup codes reveal, in-flight form values).
    if (!get().user) set({ isLoading: true });
    try {
      const data = await getMe();
      // Signed in as someone else in another tab. Do not swap the user under
      // this tab's mounted forms (they hold the old account's values and would
      // autosave them into the new one); reload onto the new account instead.
      const prev = get().user;
      if (prev && data.user && data.user.id !== prev.id) {
        notifySessionChanged();
        return;
      }
      set({ user: data.user, isAdmin: data.isAdmin, pendingLinkRequests: data.pendingLinkRequests || 0, isLoading: false, isInitialized: true });
    } catch (err) {
      // Only a 401 means "not signed in". A 502 during a rolling deploy or a
      // network blip on a background refresh must not log the user out of the
      // UI: keep who we know and let the next refresh try again. On the first
      // fetch there is nobody to keep, so the app still falls back to logged out.
      const signedOut = err instanceof ApiError && err.status === 401;
      if (!signedOut && get().user) {
        set({ isLoading: false, isInitialized: true });
        return;
      }
      set({ user: null, isAdmin: false, pendingLinkRequests: 0, isLoading: false, isInitialized: true });
    }
  },

  setUser: (user, isAdmin = false) => set({ user, isAdmin, isLoading: false, isInitialized: true }),
  clearUser: () => set({ user: null, isAdmin: false, pendingLinkRequests: 0, isLoading: false }),
}));

// A toast belongs to the account that raised it. An Undo still on screen after
// logout (or a 401, or account deletion) would run under whichever account
// signs in next in this tab: its request carries the new account's
// X-Session-User, so the server's session-switch guard cannot tell. Drop them
// all whenever the account changes: sign-out, and sign-in too, since a delete
// that answered after the sign-out can still have raised its Undo. The first
// fetch of the page load is not a change of account.
setToastAccount(useAuthStore.getState().user?.id ?? null);
useAuthStore.subscribe((state, prev) => {
  setToastAccount(state.user?.id ?? null);
  if ((state.user?.id ?? null) !== (prev.user?.id ?? null) && prev.isInitialized) {
    useToastStore.getState().clearToasts();
  }
});
