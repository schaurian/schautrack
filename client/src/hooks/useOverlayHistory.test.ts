// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, renderHook } from '@testing-library/react';
import { useOverlayHistory, whenHistorySettled } from './useOverlayHistory';

// jsdom delivers popstate for history.back() a few queued tasks later.
async function settle() {
  for (let i = 0; i < 5; i++) await new Promise((r) => setTimeout(r, 0));
}
const overlayState = () => (window.history.state as Record<string, unknown> | null)?.__overlay;

function overlay(initial = true) {
  const onClose = vi.fn();
  const hook = renderHook(({ open }) => useOverlayHistory(open, onClose), { initialProps: { open: initial } });
  return { onClose, setOpen: (open: boolean) => hook.rerender({ open }), unmount: hook.unmount };
}

afterEach(async () => {
  cleanup();
  await settle();
  await whenHistorySettled();
});

describe('useOverlayHistory', () => {
  it('(a) pushes exactly one entry on open', () => {
    const before = window.history.length;
    const a = overlay();
    expect(window.history.length).toBe(before + 1);
    expect(overlayState()).toBeDefined();
    a.setOpen(false);
  });

  it('(b) Back closes the overlay', async () => {
    const a = overlay();
    window.history.back();
    await settle();
    expect(a.onClose).toHaveBeenCalledTimes(1);
    expect(overlayState()).toBeUndefined();
    a.setOpen(false); // the parent reacts to onClose
  });

  it('(c) a UI close pops its own entry without calling onClose, and settles after the pop', async () => {
    const a = overlay();
    a.setOpen(false);
    let settled = false;
    let poppedWhenSettled: boolean | null = null;
    void whenHistorySettled().then(() => { settled = true; poppedWhenSettled = overlayState() === undefined; });
    await Promise.resolve();
    expect(settled).toBe(false); // the navigate-after-close race window
    await settle();
    await Promise.resolve();
    expect(settled).toBe(true);
    // Not merely "later": only once our own back() has actually landed.
    expect(poppedWhenSettled).toBe(true);
    expect(a.onClose).not.toHaveBeenCalled();
    expect(overlayState()).toBeUndefined();
  });

  it('(g) awaiting right after a close React has not committed yet still waits for the pop', async () => {
    // The real call site: close(); await whenHistorySettled(); navigate(…) in
    // one handler, where the back() is only issued once React commits the close.
    const a = overlay();
    let poppedWhenSettled: boolean | null = null;
    const done = whenHistorySettled().then(() => { poppedWhenSettled = overlayState() === undefined; });
    a.setOpen(false);
    await settle();
    await done;
    expect(poppedWhenSettled).toBe(true);
  });

  it('(d) nested: one Back closes only the top overlay, a second closes the one below', async () => {
    const a = overlay();
    const b = overlay();
    window.history.back();
    await settle();
    expect(b.onClose).toHaveBeenCalledTimes(1);
    expect(a.onClose).not.toHaveBeenCalled();
    b.setOpen(false);
    window.history.back();
    await settle();
    expect(a.onClose).toHaveBeenCalledTimes(1);
    a.setOpen(false);
  });

  it('(e) a real Back after a UI close is not swallowed', async () => {
    const a = overlay();
    a.setOpen(false);
    await settle();
    await whenHistorySettled();
    const router = vi.fn();
    window.addEventListener('popstate', router);
    window.history.pushState({ page: 'next' }, '');
    window.history.back();
    await settle();
    window.removeEventListener('popstate', router);
    expect(router).toHaveBeenCalledTimes(1);
  });

  it('(f) closing B and opening C in the same tick keeps C open', async () => {
    const a = overlay();
    const b = overlay();
    b.setOpen(false);
    const c = overlay();
    await settle();
    await whenHistorySettled();
    expect(c.onClose).not.toHaveBeenCalled();
    window.history.back();
    await settle();
    expect(c.onClose).toHaveBeenCalledTimes(1);
    expect(a.onClose).not.toHaveBeenCalled();
    c.setOpen(false);
    await settle();
    a.setOpen(false);
  });
});
