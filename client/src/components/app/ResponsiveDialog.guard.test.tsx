import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { whenHistorySettled } from '@/hooks/useOverlayHistory';
import { useDialogCloseGuard } from './dialogCloseGuard';
import { ResponsiveDialog } from './ResponsiveDialog';

// A dialog showing a one-time secret (a new API token, fresh backup codes)
// must not lose it to a stray close: X, Escape, a press outside and phone Back
// all ask first, at both widths, until the secret is dismissed with "Done".

function stubMedia(desktop: boolean) {
  vi.stubGlobal('matchMedia', (query: string) => ({
    matches: query === '(min-width: 768px)' && desktop,
    media: query,
    onchange: null,
    addEventListener: () => {},
    removeEventListener: () => {},
    addListener: () => {},
    removeListener: () => {},
    dispatchEvent: () => false,
  }));
}

function Secret() {
  const [secret, setSecret] = useState<string | null>('stk_secret');
  useDialogCloseGuard(secret ? { title: 'Close without saving?', description: 'Shown only once.', confirm: 'Close anyway' } : null);
  return secret ? (
    <div>
      <code>{secret}</code>
      <button type="button" onClick={() => setSecret(null)}>Done</button>
    </div>
  ) : (
    <p>No secret</p>
  );
}

function Harness() {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}>Open</button>
      <ResponsiveDialog open={open} onOpenChange={setOpen} title="API tokens">
        <Secret />
      </ResponsiveDialog>
    </>
  );
}

async function open() {
  const user = userEvent.setup();
  render(<Harness />);
  await user.click(screen.getByRole('button', { name: 'Open' }));
  await screen.findByRole('dialog', { name: 'API tokens' });
  return user;
}

// By DOM, not by role: the confirm, while up, marks the page under it aria-hidden.
const dialogShown = () => document.querySelector('[role="dialog"][data-state="open"]');
const confirmShown = () => screen.queryByRole('alertdialog', { name: 'Close without saving?' });

// jsdom delivers popstate for history.back() a few queued tasks later.
async function back() {
  await act(async () => {
    window.history.back();
    for (let i = 0; i < 5; i++) await new Promise((r) => setTimeout(r, 0));
  });
}

afterEach(async () => {
  vi.unstubAllGlobals();
  await new Promise((r) => setTimeout(r, 0));
  await whenHistorySettled();
});

describe.each([
  ['mobile drawer', false],
  ['desktop dialog', true],
])('ResponsiveDialog close guard (%s)', (_name, desktop) => {
  it('the X asks first, and "Keep open" keeps the secret on screen', async () => {
    stubMedia(desktop);
    const user = await open();
    await user.click(screen.getByRole('button', { name: 'Close' }));
    expect(await screen.findByRole('alertdialog', { name: 'Close without saving?' })).toBeInTheDocument();
    expect(screen.getByRole('alertdialog')).toHaveAccessibleDescription('Shown only once.');
    // The safe choice takes focus, so Enter does not throw the secret away.
    await waitFor(() => expect(screen.getByRole('button', { name: 'Keep open' })).toHaveFocus());
    await user.click(screen.getByRole('button', { name: 'Keep open' }));
    await waitFor(() => expect(confirmShown()).not.toBeInTheDocument());
    expect(dialogShown()).toBeInTheDocument();
    expect(screen.getByText('stk_secret')).toBeInTheDocument();
  });

  it('Escape asks first', async () => {
    stubMedia(desktop);
    const user = await open();
    await user.keyboard('{Escape}');
    expect(await screen.findByRole('alertdialog', { name: 'Close without saving?' })).toBeInTheDocument();
    expect(dialogShown()).toBeInTheDocument();
  });

  it('a press outside asks first', async () => {
    stubMedia(desktop);
    await open();
    // A middle-button press: Radix acts on it at pointerdown (see ResponsiveDialog.test.tsx).
    const Pointer = window.PointerEvent ?? MouseEvent;
    act(() => {
      document.body.dispatchEvent(new Pointer('pointerdown', { bubbles: true, cancelable: true, button: 1 }));
    });
    expect(await screen.findByRole('alertdialog', { name: 'Close without saving?' })).toBeInTheDocument();
    expect(dialogShown()).toBeInTheDocument();
  });

  it('phone Back asks first and keeps its history entry, so a second Back asks again', async () => {
    stubMedia(desktop);
    await open();
    const overlay = () => (window.history.state as Record<string, unknown> | null)?.__overlay;
    expect(overlay()).toBeDefined();
    await back();
    expect(await screen.findByRole('alertdialog', { name: 'Close without saving?' })).toBeInTheDocument();
    expect(dialogShown()).toBeInTheDocument();
    expect(overlay()).toBeDefined(); // re-pushed: the next Back cannot leave the page
    await back();
    expect(dialogShown()).toBeInTheDocument();
    expect(overlay()).toBeDefined();
  });

  it('"Close anyway" closes the dialog and pops its history entry', async () => {
    stubMedia(desktop);
    const user = await open();
    await user.click(screen.getByRole('button', { name: 'Close' }));
    await user.click(await screen.findByRole('button', { name: 'Close anyway' }));
    await waitFor(() => expect(dialogShown()).not.toBeInTheDocument());
    expect(confirmShown()).not.toBeInTheDocument();
    await whenHistorySettled();
    expect((window.history.state as Record<string, unknown> | null)?.__overlay).toBeUndefined();
  });

  it('after "Done" the dialog closes without asking', async () => {
    stubMedia(desktop);
    const user = await open();
    await user.click(screen.getByRole('button', { name: 'Done' }));
    await user.click(screen.getByRole('button', { name: 'Close' }));
    await waitFor(() => expect(dialogShown()).not.toBeInTheDocument());
    expect(confirmShown()).not.toBeInTheDocument();
  });
});
