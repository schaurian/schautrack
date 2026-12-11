import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { useAuthStore } from '@/stores/authStore';
import type { SettingsData, User } from '@/types';
import Settings from './Settings';

// Design review r1 #13 and #23: saved foods have one name and one place
// (Goals & tracking, not AI); the toggle rows sit in a titled card; and on a
// phone every section chip is on screen (the strip wraps instead of hiding
// "Help & about" past the edge of a horizontal scroller).

vi.mock('@/api/settings', () => ({ getSettings: vi.fn() }));
vi.mock('./MacroSettings', () => ({ default: () => <div /> }));
vi.mock('./PreferencesSettings', () => ({ default: () => <div /> }));
vi.mock('./AISettings', () => ({ default: () => <div data-testid="ai-settings-card" /> }));
vi.mock('./LinkSettings', () => ({ default: () => <div /> }));
vi.mock('./TodoSettings', () => ({ default: () => <div>Todos row</div> }));
vi.mock('./NoteSettings', () => ({ default: () => <div>Notes row</div> }));
vi.mock('./BodyFatSettings', () => ({ default: () => <div>Body fat row</div> }));
vi.mock('./SavedFoodsSettings', () => ({ default: () => <div data-testid="saved-foods-settings" /> }));
vi.mock('./OnboardingSettings', () => ({ default: () => <div /> }));

import { getSettings } from '@/api/settings';

const DATA = {
  user: {} as User, hasTempSecret: false, incomingRequests: [], outgoingRequests: [], acceptedLinks: [],
  maxLinks: 3, availableSlots: 3, timezones: [], linkFeedback: null, passwordFeedback: null, aiFeedback: null, emailFeedback: null,
} as unknown as SettingsData;

beforeEach(() => {
  vi.mocked(getSettings).mockResolvedValue(DATA);
  useAuthStore.setState({ user: { id: 1 } as unknown as User, isLoading: false, isInitialized: true });
});

function renderSettings() {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <MemoryRouter initialEntries={['/settings']}><Settings /></MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('Settings layout', () => {
  it('shows saved foods under Goals & tracking, not under AI', async () => {
    renderSettings();
    const saved = await screen.findByTestId('saved-foods-settings');
    expect(saved.closest('section')?.id).toBe('goals');
    expect(within(document.getElementById('ai') as HTMLElement).queryByTestId('saved-foods-settings')).toBeNull();
  });

  it('titles the card holding the todo, notes and body-fat switches', async () => {
    renderSettings();
    const card = await screen.findByTestId('tracking-features-card');
    expect(within(card).getByRole('heading', { name: 'Tracking features' })).toBeInTheDocument();
    expect(within(card).getByText('Todos row')).toBeInTheDocument();
    expect(within(card).getByText('Body fat row')).toBeInTheDocument();
  });

  it('wraps the phone section chips so every section is reachable', async () => {
    renderSettings();
    const nav = await screen.findByTestId('settings-nav-chips');
    expect(nav.className).not.toMatch(/overflow-x-auto/);
    expect(nav.querySelector('ul')?.className).toMatch(/\bflex-wrap\b/);
    expect(within(nav).getByRole('link', { name: 'Help & about' })).toBeInTheDocument();
  });
});
