import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from './client';
import { useStepUpStore } from '@/stores/stepUpStore';

function json(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

describe('two step-up-gated requests at once', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    useStepUpStore.getState().clear();
  });

  it('cancelling the modal settles BOTH suspended requests', async () => {
    const fetchMock = vi.fn((url: string) => {
      if (url === '/api/csrf') return Promise.resolve(json(200, { token: 't' }));
      return Promise.resolve(json(403, { requireStepUp: true, methods: ['password'] }));
    });
    vi.stubGlobal('fetch', fetchMock);

    const settled: string[] = [];
    const a = api('/api/a', { method: 'POST', body: '{}' }).catch(() => { settled.push('a'); });
    const b = api('/api/b', { method: 'POST', body: '{}' }).catch(() => { settled.push('b'); });
    await vi.waitFor(() => expect(fetchMock.mock.calls.filter((c) => c[0] !== '/api/csrf')).toHaveLength(2));
    await vi.waitFor(() => expect(useStepUpStore.getState().pending).not.toBeNull());

    // What StepUpModal's Cancel does.
    useStepUpStore.getState().pending?.cancel();
    useStepUpStore.getState().clear();

    await Promise.race([Promise.all([a, b]), new Promise((r) => setTimeout(r, 200))]);
    expect(settled.sort()).toEqual(['a', 'b']);
  });

  it('a request that joins after Submit is retried by the prompt the modal holds', async () => {
    const order: string[] = [];
    const req = (name: string) => ({
      methods: ['password'],
      totpRequired: false,
      retry: async () => { order.push(`retry ${name}`); },
      cancel: () => { order.push(`cancel ${name}`); },
    });
    const store = useStepUpStore.getState();
    store.enqueue(req('a'));
    const held = useStepUpStore.getState().pending;
    store.enqueue(req('b'));
    // Same prompt: the modal's form is not reset and its captured object reaches b.
    expect(useStepUpStore.getState().pending).toBe(held);
    await held?.retry();
    useStepUpStore.getState().clear(held);
    expect(order).toEqual(['retry a', 'retry b']);
    expect(useStepUpStore.getState().pending).toBeNull();
  });

  it('closing the prompt without Submit or Cancel rejects what waits on it', () => {
    const cancelled: string[] = [];
    const req = (name: string) => ({
      methods: ['password'], totpRequired: false, retry: async () => {}, cancel: () => { cancelled.push(name); },
    });
    useStepUpStore.getState().enqueue(req('a'));
    useStepUpStore.getState().enqueue(req('b'));
    useStepUpStore.getState().clear();
    expect(cancelled).toEqual(['a', 'b']);
  });
});
