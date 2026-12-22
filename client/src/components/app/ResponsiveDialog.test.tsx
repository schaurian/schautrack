import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useEffect, useState } from 'react';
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

// Acts as soon as it mounts: before Radix has made the dialog this sits in the
// top layer, which takes another render. 'escape' presses Escape; 'click-outside'
// clicks the page behind both dialogs; 'click-inside' clicks the field next to it.
type MountAction = 'escape' | 'click-outside' | 'click-inside';

// A middle-button press: Radix acts on it at pointerdown. A synthetic left click
// is deferred to a microtask after the click, and act() has run Radix's next
// render (which moves the top layer) before that microtask, hiding the window.
// The e2e spec covers the left click in a real browser.
function press(target: EventTarget) {
  const Pointer = window.PointerEvent ?? MouseEvent;
  target.dispatchEvent(new Pointer('pointerdown', { bubbles: true, cancelable: true, button: 1 }));
}

function ActOnMount({ action }: { action: MountAction }) {
  useEffect(() => {
    if (action === 'escape') {
      (document.activeElement ?? document.body).dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }),
      );
    } else if (action === 'click-outside') {
      press(document.body);

    } else {
      press(screen.getByRole('textbox', { name: 'Password' }));
    }
  }, [action]);
  return null;
}

function Stacked({ onTopEscape, action = 'escape' }: { onTopEscape?: (e: KeyboardEvent) => void; action?: MountAction }) {
  const [lower, setLower] = useState(false);
  const [top, setTop] = useState(false);
  return (
    <>
      <button type="button" onClick={() => setLower(true)}>Open</button>
      <ResponsiveDialog open={lower} onOpenChange={setLower} title="Change password">
        <input aria-label="New password" data-autofocus />
        <button type="button" onClick={() => setTop(true)}>Save</button>
      </ResponsiveDialog>
      <ResponsiveDialog open={top} onOpenChange={setTop} title="Confirm it's you" onEscapeKeyDown={onTopEscape}>
        <input aria-label="Password" data-autofocus />
        <ActOnMount action={action} />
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

  it('(8) Escape the moment a dialog opens over another closes only the top one', async () => {
    stubMedia({ desktop, coarse: false });
    const user = userEvent.setup();
    render(<Stacked />);
    await user.click(screen.getByRole('button', { name: 'Open' }));
    await screen.findByRole('dialog', { name: 'Change password' });
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: "Confirm it's you" })).not.toBeInTheDocument());
    expect(screen.getByRole('dialog', { name: 'Change password' })).toBeInTheDocument();
  });

  it('(9) the top dialog\'s onEscapeKeyDown still decides when Escape is handed to it', async () => {
    stubMedia({ desktop, coarse: false });
    const user = userEvent.setup();
    const onTopEscape = vi.fn((e: KeyboardEvent) => e.preventDefault());
    render(<Stacked onTopEscape={onTopEscape} />);
    await user.click(screen.getByRole('button', { name: 'Open' }));
    await screen.findByRole('dialog', { name: 'Change password' });
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await screen.findByRole('dialog', { name: "Confirm it's you" });
    await waitFor(() => expect(onTopEscape).toHaveBeenCalledTimes(1));
    expect(screen.getByRole('dialog', { name: "Confirm it's you" })).toBeInTheDocument();
    // Neither closed: the lower one is aria-hidden behind the top one, so match by text.
    expect(screen.getAllByRole('dialog', { hidden: true }).map((d) => d.textContent)).toEqual([
      expect.stringContaining('Change password'),
      expect.stringContaining("Confirm it's you"),
    ]);
  });

  it('(10) a click outside the moment a dialog opens over another closes only the top one', async () => {
    stubMedia({ desktop, coarse: false });
    const user = userEvent.setup();
    render(<Stacked action="click-outside" />);
    await user.click(screen.getByRole('button', { name: 'Open' }));
    await screen.findByRole('dialog', { name: 'Change password' });
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: "Confirm it's you" })).not.toBeInTheDocument());
    expect(screen.getByRole('dialog', { name: 'Change password' })).toBeInTheDocument();
  });

  it('(11) a click inside the top dialog the moment it opens closes neither', async () => {
    stubMedia({ desktop, coarse: false });
    const user = userEvent.setup();
    render(<Stacked action="click-inside" />);
    await user.click(screen.getByRole('button', { name: 'Open' }));
    await screen.findByRole('dialog', { name: 'Change password' });
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await screen.findByRole('dialog', { name: "Confirm it's you" });
    expect(screen.getAllByRole('dialog', { hidden: true }).map((d) => d.textContent)).toEqual([
      expect.stringContaining('Change password'),
      expect.stringContaining("Confirm it's you"),
    ]);
  });
});

// WEB-11: the Import dialog opens with a display:none file input before its
// visible "Choose file" button. Focusing the hidden input does nothing, so
// focus stayed behind the modal on desktop.
describe('ResponsiveDialog initial focus skips what is not rendered', () => {
  function HiddenFirst() {
    return (
      <ResponsiveDialog open onOpenChange={() => {}} title="Import">
        <input type="file" aria-label="File" style={{ display: 'none' }} />
        <button type="button">Choose file</button>
      </ResponsiveDialog>
    );
  }

  it('focuses the first visible control on a fine pointer', async () => {
    stubMedia({ desktop: true, coarse: false });
    render(<HiddenFirst />);
    await waitFor(() => expect(screen.getByRole('button', { name: 'Choose file' })).toHaveFocus());
  });
});
