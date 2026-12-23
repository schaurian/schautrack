// Phone Back closes the topmost overlay. Each open ResponsiveDialog pushes one
// history entry; Back pops it and closes the dialog, and closing from the UI
// pops it with history.back(). The router's idx survives because the pushed
// state spreads history.state, so React Router sees a same-location POP.
// The popstate listener is never removed, so a pending selfPops cannot leak
// onto a later real Back.
import { useEffect, useLayoutEffect, useRef } from 'react';

const KEY = '__overlay';
// close() returns false to refuse (a dialog still showing a one-time secret):
// Back has already consumed its history entry, so the entry is pushed again and
// the next Back asks again instead of leaving the page.
type Entry = { id: string; close: () => boolean | void; pushed: boolean };
const stack: Entry[] = [];
let selfPops = 0;
let seq = 0;
let installed = false;
let settleWaiters: Array<() => void> = [];

function settle() {
  if (selfPops === 0) { const w = settleWaiters; settleWaiters = []; w.forEach((f) => f()); }
}

function onPop(e: PopStateEvent) {
  if (selfPops > 0) { selfPops--; settle(); return; }          // our own history.back() from a UI close
  const current = (e.state as Record<string, unknown> | null)?.[KEY];
  while (stack.length && stack[stack.length - 1].id !== current) {
    const top = stack[stack.length - 1];
    if (top.close() === false) {                                // refused: put its entry back and stop
      window.history.pushState({ ...(window.history.state ?? {}), [KEY]: top.id }, '');
      return;
    }
    stack.pop();                                                // Back closes the topmost overlay(s) above the entry we landed on
  }
}

/**
 * Resolves once every history.back() issued by a UI close has landed. Await it
 * before navigate().
 *
 * Callers close and then await in one handler (`close(); await
 * whenHistorySettled(); navigate(…)`), and the close only reaches this module
 * when React commits it and runs the effect cleanup that issues the back().
 * So with nothing pending yet, wait one task for that commit and look again;
 * resolving at once would let navigate() race the back() and be undone by it.
 */
export function whenHistorySettled(): Promise<void> {
  return new Promise((resolve) => {
    if (selfPops > 0) { settleWaiters.push(resolve); return; }
    setTimeout(() => (selfPops === 0 ? resolve() : settleWaiters.push(resolve)), 0);
  });
}

/**
 * onClose may return false to refuse a Back; the overlay then stays open and
 * keeps its history entry (re-pushed), so a second Back asks again.
 */
export function useOverlayHistory(open: boolean, onClose: () => boolean | void): void {
  const closeRef = useRef(onClose);
  useLayoutEffect(() => { closeRef.current = onClose; });
  useEffect(() => {
    if (!open) return;
    if (!installed) { window.addEventListener('popstate', onPop); installed = true; }
    const entry: Entry = { id: `o${++seq}`, close: () => closeRef.current(), pushed: false };
    stack.push(entry);
    const push = () => {
      if (!stack.includes(entry)) return;                       // closed before its turn came
      window.history.pushState({ ...(window.history.state ?? {}), [KEY]: entry.id }, '');
      entry.pushed = true;
    };
    // A pushState issued while our own history.back() is still in flight can
    // cancel that traversal (jsdom does), leaving selfPops stuck and the next
    // real Back swallowed. Close B and open C in one tick: C's entry is pushed
    // once B's pop has landed.
    if (selfPops > 0) settleWaiters.push(push);
    else push();
    return () => {
      const i = stack.indexOf(entry);
      if (i === -1) return;                                      // already closed by Back
      stack.splice(i, 1);
      if (!entry.pushed) return;                                 // its push is still deferred
      if ((window.history.state as Record<string, unknown> | null)?.[KEY] === entry.id) {
        selfPops++;
        window.history.back();
      }
    };
  }, [open]);
}
