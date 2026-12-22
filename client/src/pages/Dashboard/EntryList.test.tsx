import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Entry } from '@/types';
import { Toaster } from '@/components/ui/sonner';
import { useToastStore } from '@/stores/toastStore';
import { ApiError } from '@/api/client';
import EntryList, { DELETE_REPEAT_GUARD_MS } from './EntryList';

// Deleting entries in a row must leave one "Entry deleted" toast on screen —
// the one for the latest delete — not a stack of them. The server deletes
// immediately (there is no soft delete; Undo re-creates from a snapshot), so
// the earlier deletes are already committed and only lose their Undo.

// Two deliberate deletes in a row: EntryList drops a delete that lands within
// DELETE_REPEAT_GUARD_MS of the previous one (double-tap protection, see the
// guard tests below), so these toast tests step a mocked clock past that
// window between clicks. Their subject is the toast, not the guard.
let now = 1_000_000;
const pastGuard = () => {
  now += DELETE_REPEAT_GUARD_MS + 600;
};

vi.mock('@/api/entries', () => ({
  deleteEntry: vi.fn(),
  createEntry: vi.fn(),
  updateEntry: vi.fn(),
}));

vi.mock('@/api/savedFoods', () => ({
  saveEntryAsFood: vi.fn(),
}));

import { createEntry, deleteEntry, updateEntry } from '@/api/entries';

const entry = (id: number, name: string, amount: number): Entry => ({
  id,
  date: '2026-11-03',
  time: '12:00',
  amount,
  name,
  macros: null,
});


// Delete lives in each row's actions menu. `userDelete` drives it like a
// pointer user; `fireDelete` opens the menu from the keyboard and selects the
// item in one synchronous step, for the double-tap timing tests.
const triggers = () => screen.getAllByRole('button', { name: 'Entry actions' });
async function userDelete(user: ReturnType<typeof userEvent.setup>, row: number) {
  await user.click(triggers()[row]);
  await user.click(await screen.findByRole('menuitem', { name: 'Delete entry' }));
}
function openMenu(row: number) {
  // Enter toggles the menu, so only press it while the menu is closed.
  const open = screen.queryByRole('menuitem', { name: 'Delete entry' });
  if (open) return open;
  fireEvent.keyDown(triggers()[row], { key: 'Enter' });
  return screen.getByRole('menuitem', { name: 'Delete entry' });
}
function fireDelete(row: number) {
  fireEvent.click(openMenu(row));
}

const ENTRIES = [entry(1, 'Apple', 95), entry(2, 'Bread', 250), entry(3, 'Cheese', 400)];

function renderList() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <EntryList entries={ENTRIES} canEdit enabledMacros={[]} caloriesEnabled autoCalcCalories={false} />
      <Toaster />
    </QueryClientProvider>,
  );
}

describe('EntryList delete toast', () => {
  afterEach(async () => {
    // Let a toast that is mid-exit finish on the fake clock before going back
    // to real timers: a timer scheduled on the fake clock never fires afterwards.
    if (vi.isFakeTimers()) await act(() => vi.runOnlyPendingTimersAsync());
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  beforeEach(() => {
    vi.spyOn(Date, 'now').mockImplementation(() => now);
    for (const t of useToastStore.getState().toasts) useToastStore.getState().removeToast(t.id);
    vi.mocked(deleteEntry).mockReset().mockResolvedValue({ ok: true } as never);
    vi.mocked(createEntry).mockReset().mockResolvedValue({ ok: true } as never);
  });

  it('shows a single toast for rapid deletes and undoes only the latest', async () => {
    // Timers are fake (Date.now stays the mocked clock above) so sonner's exit
    // animation is skipped rather than waited out: in real time this test sat
    // near the 5 s limit under full-suite load (sweep WEB-26).
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'], shouldAdvanceTime: true });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderList();
    await userDelete(user, 0);
    pastGuard();
    await userDelete(user, 1);

    await waitFor(() => expect(deleteEntry).toHaveBeenCalledTimes(2));
    // Both deletes reached the server: the first is committed, not left pending.
    expect(deleteEntry).toHaveBeenNthCalledWith(1, 1);
    expect(deleteEntry).toHaveBeenNthCalledWith(2, 2);

    expect(screen.getAllByText('Entry deleted')).toHaveLength(1);
    const undo = screen.getAllByRole('button', { name: 'Undo' });
    expect(undo).toHaveLength(1);

    await user.click(undo[0]);

    await waitFor(() => expect(createEntry).toHaveBeenCalledTimes(1));
    // Undo restores the second entry (Bread), never the first.
    expect(createEntry).toHaveBeenCalledWith({ entry_date: '2026-11-03', entry_name: 'Bread', amount: 250 });
    // sonner plays a short exit animation before it unmounts the toast.
    await act(() => vi.advanceTimersByTimeAsync(1000));
    expect(screen.queryByText('Entry deleted')).toBeNull();
  });

  // Staging bug: logged 20:50, deleted 20:51, Undo brought it back at 20:51.
  // Undo must re-post the row the server says it deleted — its created_at and
  // every macro column — not the time-less snapshot taken from the list.
  it('restores with the original logged time from the delete response', async () => {
    const restore = {
      entry_date: '2026-11-03', entry_name: 'Bread', amount: 250,
      created_at: '2026-11-03T19:50:12.345678Z', protein_g: 9, fiber_g: 3,
    };
    vi.mocked(deleteEntry).mockResolvedValue({ ok: true, restore } as never);
    const user = userEvent.setup();
    renderList();

    await userDelete(user, 1);
    await user.click(await screen.findByRole('button', { name: 'Undo' }));

    await waitFor(() => expect(createEntry).toHaveBeenCalledTimes(1));
    expect(createEntry).toHaveBeenCalledWith(restore);
  });

  it('follows the delete clicked last, not the response that arrived last', async () => {
    const user = userEvent.setup();
    let finishFirst: (v: unknown) => void = () => {};
    vi.mocked(deleteEntry)
      .mockImplementationOnce(() => new Promise((resolve) => { finishFirst = resolve; }) as never)
      .mockResolvedValueOnce({ ok: true } as never);
    renderList();
    await userDelete(user, 0); // Apple: response held back
    pastGuard();
    await userDelete(user, 1); // Bread: answers at once
    await screen.findByText('Entry deleted');

    finishFirst({ ok: true });
    await waitFor(() => expect(deleteEntry).toHaveBeenCalledTimes(2));
    // Let Apple's late continuation run.
    await new Promise((r) => setTimeout(r, 0));

    expect(screen.getAllByText('Entry deleted')).toHaveLength(1);
    await user.click(screen.getByRole('button', { name: 'Undo' }));
    await waitFor(() => expect(createEntry).toHaveBeenCalledTimes(1));
    expect(createEntry).toHaveBeenCalledWith({ entry_date: '2026-11-03', entry_name: 'Bread', amount: 250 });
  });
});

const plainEntry = (id: number): Entry => ({
  id,
  date: '2026-11-03',
  time: '12:00',
  amount: 100 * id,
  name: `Entry ${id}`,
  macros: null,
});

function renderGuardList(entries: Entry[] = [plainEntry(1), plainEntry(2)], date = '2026-11-03') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const ui = (list: Entry[], day: string) => (
    <QueryClientProvider client={client}>
      <EntryList entries={list} date={day} canEdit enabledMacros={[]} caloriesEnabled autoCalcCalories={false} />
    </QueryClientProvider>
  );
  const view = render(ui(entries, date));
  return { ...view, setEntries: (list: Entry[], day = date) => view.rerender(ui(list, day)) };
}

const toastTexts = () => useToastStore.getState().toasts.map((t) => t.message);
const flush = () => new Promise((r) => setTimeout(r, 0));

// Deleting an entry reflows the list and the next row's delete button slides
// up under the pointer, so the second tap of a double-tap used to delete a
// second entry. EntryList drops a delete that arrives within the guard window
// of the previous one, or of the row it deleted leaving the list.
describe('EntryList delete repeat guard', () => {
  beforeEach(() => {
    vi.mocked(deleteEntry).mockReset().mockResolvedValue({ ok: true } as never);
    vi.spyOn(Date, 'now').mockImplementation(() => now);
    for (const t of useToastStore.getState().toasts) useToastStore.getState().removeToast(t.id);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('ignores a delete on another row that follows the previous one within the window', async () => {
    renderGuardList();
    fireDelete(0);
    now += 300; // a typical double-tap interval
    fireDelete(1);

    await waitFor(() => expect(deleteEntry).toHaveBeenCalledTimes(1));
    expect(deleteEntry).toHaveBeenCalledWith(1);
    // Give a wrongly-accepted second delete the chance to land before asserting.
    await new Promise((r) => setTimeout(r, 0));
    expect(deleteEntry).toHaveBeenCalledTimes(1);
  });

  // The row only moves once the delete and the refetch have round-tripped, so
  // the window has to be counted from the reflow too, not only from the tap.
  it('ignores a delete that lands just after the list lost a row, even when the first tap was long ago', async () => {
    const { setEntries } = renderGuardList([plainEntry(1), plainEntry(2), plainEntry(3)]);
    fireDelete(0);
    await waitFor(() => expect(deleteEntry).toHaveBeenCalledTimes(1));

    now += 1000; // slow round trip: the list reflows well after the first tap
    setEntries([plainEntry(2), plainEntry(3)]);
    now += 300;
    fireDelete(0);
    await new Promise((r) => setTimeout(r, 0));
    expect(deleteEntry).toHaveBeenCalledTimes(1);

    now += 200; // 500ms after the reflow: a deliberate tap
    fireDelete(0);
    await waitFor(() => expect(deleteEntry).toHaveBeenCalledTimes(2));
    expect(deleteEntry).toHaveBeenNthCalledWith(2, 2);
  });

  it('accepts the next delete once the window has passed', async () => {
    renderGuardList();
    fireDelete(0);
    now += 500; // absolute, not DELETE_REPEAT_GUARD_MS-relative: pins the window
    fireDelete(1);

    await waitFor(() => expect(deleteEntry).toHaveBeenCalledTimes(2));
    expect(deleteEntry).toHaveBeenNthCalledWith(2, 2);
  });

  // Only the user's own delete arms the reflow window. A row vanishing because
  // another device deleted it (SSE refetch) or the day changed must not
  // swallow the next real tap.
  it('does not block a tap right after the list shrank for a reason other than this delete', async () => {
    const { setEntries } = renderGuardList([plainEntry(1), plainEntry(2), plainEntry(3)]);
    setEntries([plainEntry(2), plainEntry(3)]); // entry 1 removed elsewhere, refetched
    now += 10;
    fireDelete(0);
    await waitFor(() => expect(deleteEntry).toHaveBeenCalledTimes(1));
    expect(deleteEntry).toHaveBeenCalledWith(2);
  });

  it('does not block a tap after another row vanished while an own delete is still pending', async () => {
    const { setEntries } = renderGuardList([plainEntry(1), plainEntry(2), plainEntry(3)]);
    fireDelete(0);
    await waitFor(() => expect(deleteEntry).toHaveBeenCalledTimes(1));
    now += 1000;
    setEntries([plainEntry(1), plainEntry(2)]); // entry 3 removed elsewhere; entry 1 still shown
    now += 10;
    fireDelete(1);
    await waitFor(() => expect(deleteEntry).toHaveBeenCalledTimes(2));
    expect(deleteEntry).toHaveBeenNthCalledWith(2, 2);
  });

  // Slow network: the first DELETE is still in flight when the window has
  // passed. A second tap on the same row must not send a second DELETE (which
  // could only 404 and show a false error), and the menu item says it is busy.
  it('sends one DELETE for repeated taps on a row whose delete is still in flight', async () => {
    let finish: (v: unknown) => void = () => {};
    vi.mocked(deleteEntry).mockImplementationOnce(() => new Promise((resolve) => { finish = resolve; }) as never);
    renderGuardList();
    fireDelete(0);
    // Reopened, the row's Delete says it is busy.
    await waitFor(() => expect(openMenu(0)).toHaveAttribute('aria-disabled', 'true'));
    now += 1000;
    fireEvent.click(openMenu(0));
    now += 1000;
    fireEvent.click(openMenu(0));
    await flush();
    expect(deleteEntry).toHaveBeenCalledTimes(1);

    finish({ ok: true });
    await waitFor(() => expect(toastTexts()).toEqual(['Entry deleted']));
    // Deleted, but the refetch that removes the row has not landed yet.
    now += 1000;
    fireEvent.click(openMenu(0));
    await flush();
    expect(deleteEntry).toHaveBeenCalledTimes(1);
  });

  it('treats a 404 from the delete as already deleted, not as an error', async () => {
    vi.mocked(deleteEntry).mockRejectedValueOnce(new ApiError(404, 'Entry not found'));
    renderGuardList();
    fireDelete(0);
    await waitFor(() => expect(deleteEntry).toHaveBeenCalledTimes(1));
    await flush();
    expect(toastTexts()).toEqual([]);
  });

  // A real failure leaves the row in place: it must not stay "pending", or the
  // row vanishing later for another reason (an SSE refetch) would arm the
  // guard and swallow the next real tap — and the row could not be retried.
  it('does not arm the guard for a delete that failed', async () => {
    vi.mocked(deleteEntry).mockRejectedValueOnce(new ApiError(500, 'Server error'));
    const { setEntries } = renderGuardList([plainEntry(1), plainEntry(2), plainEntry(3)]);
    fireDelete(0);
    await waitFor(() => expect(toastTexts()).toEqual(['Server error']));

    now += 1000;
    setEntries([plainEntry(2), plainEntry(3)]); // entry 1 removed elsewhere after all
    now += 10;
    fireDelete(0);
    await waitFor(() => expect(deleteEntry).toHaveBeenCalledTimes(2));
    expect(deleteEntry).toHaveBeenNthCalledWith(2, 2);
  });

  // EntryList is not remounted per day, so the list becoming another day's
  // entries must not read as the pending row leaving.
  it('does not arm the guard when the day changes while a delete is in flight', async () => {
    let finish: (v: unknown) => void = () => {};
    vi.mocked(deleteEntry).mockImplementationOnce(() => new Promise((resolve) => { finish = resolve; }) as never);
    const { setEntries } = renderGuardList([plainEntry(1), plainEntry(2)], '2026-11-03');
    fireDelete(0);
    await waitFor(() => expect(deleteEntry).toHaveBeenCalledTimes(1));

    now += 1000;
    setEntries([], '2026-11-04'); // day switch: loading state
    setEntries([plainEntry(5), plainEntry(6)], '2026-11-04');
    now += 10;
    fireDelete(0);
    await waitFor(() => expect(deleteEntry).toHaveBeenCalledTimes(2));
    expect(deleteEntry).toHaveBeenNthCalledWith(2, 5);
    finish({ ok: true });
  });
});

describe('EntryList rows', () => {
  beforeEach(() => {
    vi.mocked(deleteEntry).mockReset().mockResolvedValue({ ok: true } as never);
  });

  function renderRows(entries: Entry[], enabledMacros: string[] = ['protein', 'carbs', 'fat']) {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    return render(
      <QueryClientProvider client={client}>
        <EntryList entries={entries} canEdit enabledMacros={enabledMacros} caloriesEnabled autoCalcCalories={false} />
        <Toaster />
      </QueryClientProvider>,
    );
  }

  it('names a nameless entry "Untitled"', () => {
    renderRows([{ ...entry(4, '', 120), name: null }]);
    expect(screen.getByRole('button', { name: 'Untitled' })).toBeInTheDocument();
  });

  it('shows every enabled macro on the row, an empty one as a faint "–"', () => {
    renderRows([{ ...entry(5, 'Shake', 200), macros: { protein: 30, carbs: null, fat: null } }]);
    const macros = Array.from(document.querySelectorAll('[data-testid^="entry-row-macro-"]'));
    expect(macros.map((m) => m.getAttribute('data-testid'))).toEqual([
      'entry-row-macro-protein', 'entry-row-macro-carbs', 'entry-row-macro-fat',
    ]);
    expect(macros[0]).toHaveAccessibleName(/^Protein\s+30$/);
    expect(screen.getByRole('button', { name: 'Add Carbs' })).toHaveTextContent('–');
    expect(screen.getByRole('button', { name: 'Add Fat' })).toHaveTextContent('–');
    expect(macros[1].querySelector('[data-empty]')).toHaveClass('text-muted-foreground');
  });

  it('shows all enabled macros as "–" on an entry without any', () => {
    renderRows([entry(5, 'Water', 0)], ['protein', 'carbs', 'fat', 'fiber', 'sugar']);
    for (const name of ['Protein', 'Carbs', 'Fat', 'Fiber', 'Sugar']) {
      expect(screen.getByRole('button', { name: `Add ${name}` })).toHaveTextContent('–');
    }
  });

  it('fills an empty macro by tapping its "–"', async () => {
    vi.mocked(updateEntry).mockReset().mockResolvedValue({ ok: true } as never);
    const user = userEvent.setup();
    renderRows([entry(5, 'Water', 0)]);
    await user.click(screen.getByRole('button', { name: 'Add Carbs' }));
    const input = screen.getByRole('textbox', { name: 'Carbs for Water' });
    await user.type(input, '12{Enter}');
    expect(updateEntry).toHaveBeenCalledWith(5, { carbs_g: 12 });
  });

  it('draws each macro as a body-size chip that is a 44px target below lg', () => {
    renderRows([entry(5, 'Water', 0)]);
    const line = document.querySelector('[data-entry-macros]');
    expect(line).toHaveClass('text-base', 'flex-wrap');
    const chip = screen.getByRole('button', { name: 'Add Carbs' });
    expect(chip).toHaveClass('min-h-11', 'min-w-11', 'rounded-full', 'bg-muted');
  });

  it('opens the inline input when the macro letter itself is tapped', async () => {
    const user = userEvent.setup();
    renderRows([{ ...entry(5, 'Shake', 200), macros: { protein: 30, carbs: null, fat: null } }]);
    await user.click(screen.getByTestId('entry-row-macro-protein').querySelector('[aria-hidden="true"]')!);
    expect(screen.getByRole('textbox', { name: 'Protein for Shake' })).toHaveValue('30');
  });

  it('has no Edit item in the row menu', async () => {
    const user = userEvent.setup();
    renderRows([entry(5, 'Shake', 200)]);
    await user.click(triggers()[0]);
    await screen.findByRole('menuitem', { name: 'Delete entry' });
    expect(screen.getAllByRole('menuitem').map((m) => m.textContent)).toEqual(['Add to saved foods', 'Delete entry']);
  });

  it('shows a read-only row\'s empty macros as a "–" that is not a control', () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <EntryList entries={[entry(8, 'Tea', 5)]} canEdit={false} enabledMacros={['protein']} caloriesEnabled autoCalcCalories={false} />
      </QueryClientProvider>,
    );
    const protein = screen.getByTestId('entry-row-macro-protein');
    expect(protein.tagName).toBe('SPAN');
    expect(protein).toHaveTextContent('Protein –');
    expect(screen.queryByRole('button', { name: /Protein/ })).toBeNull();
  });

  it('deletes from the row menu, with no confirm, and offers Undo', async () => {
    const user = userEvent.setup();
    renderRows([entry(6, 'Toast', 180)]);
    await userDelete(user, 0);
    await waitFor(() => expect(deleteEntry).toHaveBeenCalledWith(6));
    expect(await screen.findByRole('button', { name: 'Undo' })).toBeInTheDocument();
  });

  it('has no row menu on a read-only list', () => {
    const client = new QueryClient();
    render(
      <QueryClientProvider client={client}>
        <EntryList entries={[entry(7, 'Soup', 300)]} canEdit={false} enabledMacros={[]} caloriesEnabled autoCalcCalories={false} />
      </QueryClientProvider>,
    );
    expect(screen.queryByRole('button', { name: 'Entry actions' })).toBeNull();
  });
});
