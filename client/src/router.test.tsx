import { Suspense } from 'react';
import { render, screen } from '@testing-library/react';
import { MemoryRouter, Outlet } from 'react-router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { User } from '@/types';
import { useAuthStore } from '@/stores/authStore';
import AppRouter from './router';

// The app has no landing page: `/` is only a doorway into the app. Stub the
// page components so the test observes routing, not the pages themselves.
vi.mock('@/components/Layout/Layout', () => ({ default: () => <Outlet /> }));
vi.mock('@/pages/Login/Login', () => ({ default: () => <p>login page</p> }));
vi.mock('@/pages/Dashboard/Dashboard', () => ({ default: () => <p>dashboard page</p> }));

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
