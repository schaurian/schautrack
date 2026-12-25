import { Suspense } from 'react';
import { render, screen } from '@testing-library/react';
import { MemoryRouter, Outlet } from 'react-router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { User } from '@/types';
import { useAuthStore } from '@/stores/authStore';
import AppRouter, { preloadRoute } from './router';

// The app has no landing page: `/` is only a doorway into the app. Stub the
// page components so the test observes routing, not the pages themselves.
vi.mock('@/components/Layout/Layout', () => ({ default: () => <Outlet /> }));
vi.mock('@/pages/Login/Login', () => ({ default: () => <p>login page</p> }));
vi.mock('@/pages/Dashboard/Dashboard', () => ({ default: () => <p>dashboard page</p> }));
const loaded = vi.hoisted(() => ({ plan: false, settings: false }));
vi.mock('@/pages/Plan/Plan', () => {
  loaded.plan = true;
  return { default: () => <p>plan page</p> };
});
vi.mock('@/pages/Settings/Settings', () => {
  loaded.settings = true;
  return { default: () => <p>settings page</p> };
});

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Suspense fallback={null}>
        <AppRouter />
      </Suspense>
    </MemoryRouter>,
  );
}

afterEach(() => {
  useAuthStore.setState({ user: null, isLoading: true });
});

describe('/ route', () => {
  it('sends a logged-out visitor to the login page', async () => {
    useAuthStore.setState({ user: null, isLoading: false });
    renderAt('/');
    expect(await screen.findByText('login page')).toBeInTheDocument();
    expect(screen.queryByText('dashboard page')).not.toBeInTheDocument();
  });

  it('sends a logged-in user to the dashboard', async () => {
    useAuthStore.setState({ user: { id: 1, email: 'a@example.test' } as User, isLoading: false });
    renderAt('/');
    expect(await screen.findByText('dashboard page')).toBeInTheDocument();
    expect(screen.queryByText('login page')).not.toBeInTheDocument();
  });

  it('renders nothing while the session is still loading', () => {
    useAuthStore.setState({ user: null, isLoading: true });
    const { container } = renderAt('/');
    expect(container).toBeEmptyDOMElement();
  });
});

describe('preloadRoute', () => {
  // main.tsx calls it at boot so the page's chunk downloads alongside the
  // language bundle and /api/me instead of after them.
  it('starts loading the chunk of the page being opened, and only that one', async () => {
    preloadRoute('/plan/');
    await vi.waitFor(() => expect(loaded.plan).toBe(true));
    expect(loaded.settings).toBe(false);
  });

  it('ignores a path without a page chunk', () => {
    expect(() => preloadRoute('/no-such-page')).not.toThrow();
  });
});
