// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createElement } from 'react';
import { act, cleanup, render } from '@testing-library/react';
import { toast } from 'sonner';
import { Toaster } from '@/components/ui/sonner';
import { nextToastSeq, useToastStore } from './toastStore';

// The store's contract on top of sonner: keyed toasts hold one slot (newest
// click wins), identical plain notices collapse, action toasts stack, errors
// linger, and a replacement restarts the timer. Asserted on what sonner renders.
//
// Runs in the logic project (a .ts file) with a per-file jsdom environment, so
// it sets up the DOM bits the components project's setup file would.

const store = () => useToastStore.getState();
const shown = () =>
  Array.from(document.querySelectorAll<HTMLElement>('[data-sonner-toast]:not([data-removed="true"])'));
const texts = () => shown().map((el) => el.querySelector('[data-title]')?.textContent ?? '');

async function tick(ms = 0) {
  await act(async () => {
    vi.advanceTimersByTime(ms);
  });
}

beforeEach(async () => {
  vi.useFakeTimers();
  // jsdom lacks matchMedia, which sonner and lib/theme read.
  vi.stubGlobal('matchMedia', (q: string) => ({
    matches: false, media: q, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {},
  }));
  render(createElement(Toaster));
  await tick();
});

afterEach(async () => {
  for (const t of store().toasts) store().removeToast(t.id);
  toast.dismiss();
  await tick(1000);
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe('toastStore on sonner', () => {
  it('shows one toast per replace key, with the newer message', async () => {
    store().addToast('success', 'Deleted Apple', { label: 'Undo', onClick: () => {} }, { replaceKey: 'entry-delete' });
    await tick();
    store().addToast('success', 'Deleted Bread', { label: 'Undo', onClick: () => {} }, { replaceKey: 'entry-delete' });
    await tick();
    expect(texts()).toEqual(['Deleted Bread']);
    expect(store().toasts).toHaveLength(1);
  });

  it('drops a keyed toast from an earlier click arriving after a newer one', async () => {
    const early = vi.fn();
    const late = vi.fn();
    const first = nextToastSeq();
    const second = nextToastSeq();
    store().addToast('success', 'Deleted Bread', { label: 'Undo', onClick: late }, { replaceKey: 'entry-delete', seq: second });
    await tick();
    store().addToast('success', 'Deleted Apple', { label: 'Undo', onClick: early }, { replaceKey: 'entry-delete', seq: first });
    await tick();
    expect(texts()).toEqual(['Deleted Bread']);
    expect(store().toasts.map((t) => t.message)).toEqual(['Deleted Bread']);
    store().toasts[0].action?.onClick();
    expect(late).toHaveBeenCalledTimes(1);
    expect(early).not.toHaveBeenCalled();
  });

  it('collapses two identical plain notices into one', async () => {
    store().addToast('success', 'Saved');
    await tick();
    store().addToast('success', 'Saved');
    await tick();
    expect(texts()).toEqual(['Saved']);
  });

  it('stacks two toasts that carry actions', async () => {
    store().addToast('success', 'Deleted A', { label: 'Undo', onClick: () => {} });
    store().addToast('success', 'Deleted B', { label: 'Undo', onClick: () => {} });
    await tick();
    expect(texts().sort()).toEqual(['Deleted A', 'Deleted B']);
  });

  it('keeps an error on screen for at least 9.9s', async () => {
    store().addToast('error', 'Server error');
    await tick(9900);
    expect(texts()).toEqual(['Server error']);
  });

  it('restarts the timer when a keyed toast is replaced', async () => {
    store().addToast('info', 'Syncing 1', undefined, { replaceKey: 'sync' });
    await tick(4000);
    store().addToast('info', 'Syncing 2', undefined, { replaceKey: 'sync' });
    await tick(4900);
    // The first toast's 5s would have ended at 5s; the replacement runs on its own.
    expect(texts()).toEqual(['Syncing 2']);
  });
});
