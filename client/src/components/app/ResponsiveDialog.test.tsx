import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { whenHistorySettled } from '@/hooks/useOverlayHistory';
import { ResponsiveDialog } from './ResponsiveDialog';

// The seven Sheet behaviours, ported, at both widths: drawer below 768px,
// dialog from 768px up.

function stubMedia({ desktop, coarse }: { desktop: boolean; coarse: boolean }) {
  vi.stubGlobal('matchMedia', (query: string) => ({
    matches: (query === '(min-width: 768px)' && desktop) || (query === '(pointer: coarse)' && coarse),
    media: query,
    onchange: null,
    addEventListener: () => {},
    removeEventListener: () => {},
    addListener: () => {},
    removeListener: () => {},
    dispatchEvent: () => false,
  }));
}

function Harness({ tick = 0, onEscapeKeyDown }: { tick?: number; onEscapeKeyDown?: (e: KeyboardEvent) => void }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}>Open</button>
      <button type="button">Outside</button>
      <ResponsiveDialog open={open} onOpenChange={setOpen} title="Add food" onEscapeKeyDown={onEscapeKeyDown}>
        <span data-tick={tick} />
        <button type="button">Quick add</button>
        <input aria-label="Food name" data-autofocus />
        <input aria-label="Calories" />
        <Popover>
          <PopoverTrigger asChild>
            <button type="button">Amount</button>
          </PopoverTrigger>
          <PopoverContent>
            <button type="button">Log 2</button>
          </PopoverContent>
        </Popover>
        <button type="button">Track</button>
      </ResponsiveDialog>
    </>
  );
}

async function open() {
  const user = userEvent.setup();
  const utils = render(<Harness />);
  await user.click(screen.getByRole('button', { name: 'Open' }));
  await screen.findByRole('dialog', { name: 'Add food' });
  return { user, ...utils };
}

afterEach(async () => {
  vi.unstubAllGlobals();
  await new Promise((r) => setTimeout(r, 0));
  await whenHistorySettled();
});

describe.each([
  ['mobile drawer', false],
  ['desktop dialog', true],
])('ResponsiveDialog (%s)', (_name, desktop) => {
  it('(1) focuses [data-autofocus] on a fine pointer', async () => {
    stubMedia({ desktop, coarse: false });
    await open();
    await waitFor(() => expect(screen.getByRole('textbox', { name: 'Food name' })).toHaveFocus());
  });

  it('(2) focuses the title on a coarse pointer', async () => {
    stubMedia({ desktop, coarse: true });
    await open();
    await waitFor(() => expect(screen.getByRole('heading', { name: 'Add food' })).toHaveFocus());
    expect(document.activeElement?.tagName).not.toBe('INPUT');
  });

  it('(3) Escape closes and returns focus to the trigger', async () => {
    stubMedia({ desktop, coarse: false });
    const { user } = await open();
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Add food' })).not.toBeInTheDocument());
    await waitFor(() => expect(screen.getByRole('button', { name: 'Open' })).toHaveFocus());
  });

  it('(4) keeps Tab inside the dialog', async () => {
    stubMedia({ desktop, coarse: false });
    const { user } = await open();
    const dialog = screen.getByRole('dialog', { name: 'Add food' });
    screen.getByRole('button', { name: 'Track' }).focus();
    await user.tab();
    expect(dialog).toContainElement(document.activeElement as HTMLElement);
    await user.tab({ shift: true });
    expect(screen.getByRole('button', { name: 'Track' })).toHaveFocus();
  });

  it('(5) a parent re-render does not move focus out of a typed field', async () => {
    stubMedia({ desktop, coarse: false });
    const user = userEvent.setup();
    const { rerender } = render(<Harness tick={0} />);
    await user.click(screen.getByRole('button', { name: 'Open' }));
    const calories = await screen.findByRole('textbox', { name: 'Calories' });
    await user.click(calories);
    await user.keyboard('42');
    rerender(<Harness tick={1} />);
    expect(calories).toHaveFocus();
    expect(calories).toHaveValue('42');
  });

  it('(6) Escape in a nested popover closes only the popover', async () => {
    stubMedia({ desktop, coarse: false });
    const { user } = await open();
    await user.click(screen.getByRole('button', { name: 'Amount' }));
    const log = await screen.findByRole('button', { name: 'Log 2' });
    log.focus();
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Log 2' })).not.toBeInTheDocument());
    expect(screen.getByRole('dialog', { name: 'Add food' })).toBeInTheDocument();
  });

  it('(7) onEscapeKeyDown with preventDefault keeps it open', async () => {
    stubMedia({ desktop, coarse: false });
    const user = userEvent.setup();
    render(<Harness onEscapeKeyDown={(e) => e.preventDefault()} />);
    await user.click(screen.getByRole('button', { name: 'Open' }));
    await screen.findByRole('dialog', { name: 'Add food' });
    await user.keyboard('{Escape}');
    expect(screen.getByRole('dialog', { name: 'Add food' })).toBeInTheDocument();
  });
});
