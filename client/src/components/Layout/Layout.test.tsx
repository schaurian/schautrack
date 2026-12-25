import { act, render, screen } from '@testing-library/react';
import { useEffect } from 'react';
import { MemoryRouter, Route, Routes } from 'react-router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { User } from '@/types';
import { useAuthStore } from '@/stores/authStore';
import { useOnboardingStore } from '@/stores/onboardingStore';
import Layout from './Layout';

// The tour is loaded on demand: an account that finished it never downloads
// it, a new account and a replay from Settings still get it.
const tour = vi.hoisted(() => ({ imported: false, mounts: 0 }));
vi.mock('@/components/Onboarding/WelcomeTour', () => {
  tour.imported = true;
  return {
    default: function WelcomeTourStub() {
      useEffect(() => {
        tour.mounts++;
      }, []);
      return <p>welcome tour</p>;
    },
  };
});
vi.mock('./Header', () => ({ default: () => null }));
vi.mock('./Footer', () => ({ default: () => null }));
vi.mock('./Sidebar', () => ({ default: () => null }));
vi.mock('./BottomNav', () => ({ default: () => null }));

function setUser(onboardingCompleted: boolean) {
  useAuthStore.setState({ user: { id: 1, email: 'a@example.test', onboardingCompleted } as User, isLoading: false });
}

function renderLayout() {
  return render(
    <MemoryRouter initialEntries={['/dashboard']}>
      <Routes>
        <Route element={<Layout />}>
          <Route path="/dashboard" element={<p>dashboard page</p>} />
        </Route>
      </Routes>
    </MemoryRouter>,
  );
}

afterEach(() => {
  useOnboardingStore.setState({ open: false });
  useAuthStore.setState({ user: null, isLoading: true });
});

// Order matters: the first test runs before anything has imported the module.
describe('Layout welcome tour', () => {
  it('does not load the tour for an account that finished it', async () => {
    setUser(true);
    renderLayout();
    expect(await screen.findByText('dashboard page')).toBeInTheDocument();
    await act(async () => {
      await new Promise((r) => setTimeout(r, 20));
    });
    expect(screen.queryByText('welcome tour')).toBeNull();
    expect(tour.imported).toBe(false);
  });

  it('loads it when Settings replays it', async () => {
    setUser(true);
    renderLayout();
    expect(screen.queryByText('welcome tour')).toBeNull();
    act(() => useOnboardingStore.getState().start());
    expect(await screen.findByText('welcome tour')).toBeInTheDocument();
  });

  it('loads it for a new account and keeps it mounted once /api/me says it is done', async () => {
    tour.mounts = 0;
    setUser(false);
    renderLayout();
    expect(await screen.findByText('welcome tour')).toBeInTheDocument();
    // A remount would reset WelcomeTour's auto-open guard (a ref).
    act(() => setUser(true));
    expect(screen.getByText('welcome tour')).toBeInTheDocument();
    expect(tour.mounts).toBe(1);
  });
});
