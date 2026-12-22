import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useSSE } from './useSSE';

vi.mock('@/stores/toastStore', () => ({
  useToastStore: (sel: (s: { addToast: () => void }) => unknown) => sel({ addToast: () => {} }),
}));
vi.mock('@/stores/authStore', () => ({
  useAuthStore: (sel: (s: { fetchUser: () => void }) => unknown) => sel({ fetchUser: () => {} }),
}));
vi.mock('@/i18n', () => ({ default: { t: (k: string) => k } }));

class FakeEventSource {
  static last: FakeEventSource | null = null;
  listeners = new Map<string, ((e: MessageEvent) => void)[]>();
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(public url: string) {
    FakeEventSource.last = this;
  }
  addEventListener(type: string, fn: (e: MessageEvent) => void) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), fn]);
  }
  close() {}
  emit(type: string, data: unknown = {}) {
    for (const fn of this.listeners.get(type) ?? []) fn(new MessageEvent(type, { data: JSON.stringify(data) }));
  }
}

function Probe() {
  useSSE();
  return null;
}

// WEB-20: events sent while the stream was down are never heard, and link
// changes left a friend's shared saved foods (and a renamed label) stale.
describe('useSSE gaps (WEB-20)', () => {
  let client: QueryClient;
  let invalidated: string[];

  beforeEach(() => {
    vi.stubGlobal('EventSource', FakeEventSource);
    client = new QueryClient();
    invalidated = [];
    vi.spyOn(client, 'invalidateQueries').mockImplementation((filters) => {
      invalidated.push(String((filters as { queryKey: unknown[] }).queryKey[0]));
      return Promise.resolve();
    });
    render(<QueryClientProvider client={client}><Probe /></QueryClientProvider>);
  });
  afterEach(() => vi.unstubAllGlobals());

  const flush = () => new Promise((r) => setTimeout(r, 0));

  it('refetches the day after a reconnect, not on the first open', async () => {
    FakeEventSource.last!.onopen?.();
    await flush();
    expect(invalidated).toEqual([]);
    FakeEventSource.last!.onopen?.();
    await flush();
    expect(invalidated).toEqual(expect.arrayContaining(['dashboard', 'day-entries', 'weight', 'todos-day', 'note', 'savedFoods', 'plan']));
  });

  it('refreshes saved foods when a link or its shares change', async () => {
    FakeEventSource.last!.emit('link-change', {});
    FakeEventSource.last!.emit('link-shares-change', {});
    await flush();
    expect(invalidated.filter((k) => k === 'savedFoods')).toHaveLength(2);
  });

  it('refreshes settings when a link is renamed', async () => {
    FakeEventSource.last!.emit('link-label-change', {});
    await flush();
    expect(invalidated).toContain('settings');
  });
});
