import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Entry } from '@/types';
import { Toaster } from '@/components/ui/sonner';
import { useToastStore } from '@/stores/toastStore';
import EntryList from './EntryList';

// Copying entries from the day view: a Select mode with a checkbox per row and
// a toolbar, Copy to today in each row's menu, and Copy day on a past day. One
// server call per copy (copyEntries), whose ids Undo deletes.

vi.mock('@/api/entries', () => ({
  deleteEntry: vi.fn(),
  createEntry: vi.fn(),
  updateEntry: vi.fn(),
  copyEntries: vi.fn(),
}));
vi.mock('@/api/savedFoods', () => ({ saveEntryAsFood: vi.fn() }));

import { copyEntries, deleteEntry } from '@/api/entries';

const PAST = '2026-12-20';
const TODAY = '2026-12-25';
const entry = (id: number, name: string): Entry => ({ id, date: PAST, time: '12:00', amount: 100 * id, name, macros: null });
const ENTRIES = [entry(1, 'Apple'), entry(2, 'Bread'), entry(3, 'Cheese')];

function renderList(props: Partial<Parameters<typeof EntryList>[0]> = {}) {
  const onCopied = vi.fn();
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <EntryList
        entries={ENTRIES}
        date={PAST}
        canEdit
        enabledMacros={[]}
        caloriesEnabled
        autoCalcCalories={false}
        todayStr={TODAY}
        onCopied={onCopied}
        {...props}
      />
      <Toaster />
    </QueryClientProvider>,
  );
  return { onCopied };
}

beforeEach(() => {
  vi.mocked(copyEntries).mockReset();
  vi.mocked(deleteEntry).mockReset();
  useToastStore.setState({ toasts: [] });
});

describe('EntryList copy', () => {
  it('copies the selected entries to today and opens that day', async () => {
    const user = userEvent.setup();
    vi.mocked(copyEntries).mockResolvedValue({ ok: true, date: TODAY, ids: [11, 13] });
    const { onCopied } = renderList();

    await user.click(screen.getByRole('button', { name: 'Select' }));
    const boxes = screen.getAllByRole('checkbox');
    expect(boxes).toHaveLength(3);
    // Focus moves into the list instead of dropping to <body>.
    expect(boxes[0]).toHaveFocus();
    // Inline editing is off while selecting.
    expect(screen.queryAllByRole('button', { name: 'Entry actions' })).toHaveLength(0);

    await user.click(screen.getByRole('checkbox', { name: 'Select Apple' }));
    await user.click(screen.getByRole('checkbox', { name: 'Select Cheese' }));
    expect(screen.getByTestId('copy-selected-count')).toHaveTextContent('2 selected');
    await user.click(screen.getByRole('button', { name: 'Copy to today' }));

    expect(copyEntries).toHaveBeenCalledTimes(1);
    expect(copyEntries).toHaveBeenCalledWith({ entry_ids: [1, 3], target_date: TODAY });
    await waitFor(() => expect(onCopied).toHaveBeenCalledWith(TODAY));
    // Select mode ends after a copy.
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
  });

  it('a tap anywhere on a row toggles it, and Escape leaves select mode', async () => {
    const user = userEvent.setup();
    renderList();
    await user.click(screen.getByRole('button', { name: 'Select' }));
    // The row's own controls are click-through in select mode (pointer-events,
    // which jsdom does not apply), so the press lands on the row itself.
    await user.click(screen.getByText('Bread').closest('[data-entry-row]')!);
    expect(screen.getByRole('checkbox', { name: 'Select Bread' })).toBeChecked();
    await user.keyboard('{Escape}');
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
    await waitFor(() => expect(screen.getByRole('button', { name: 'Select' })).toHaveFocus());
  });

  it('copies a whole past day with one request', async () => {
    const user = userEvent.setup();
    vi.mocked(copyEntries).mockResolvedValue({ ok: true, date: TODAY, ids: [21, 22, 23] });
    renderList();
    await user.click(screen.getByRole('button', { name: 'Copy day to today' }));
    expect(copyEntries).toHaveBeenCalledWith({ source_date: PAST, target_date: TODAY });
  });

  it('offers no whole-day copy on today itself', () => {
    renderList({ date: TODAY });
    expect(screen.queryByRole('button', { name: 'Copy day to today' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Select' })).toBeInTheDocument();
  });

  it('offers no copying on a linked account\'s day', () => {
    renderList({ canEdit: false, todayStr: undefined });
    expect(screen.queryByRole('button', { name: 'Select' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Copy day to today' })).toBeNull();
  });

  it('Copy to… copies to a chosen past day and refuses a typed future one', async () => {
    const user = userEvent.setup();
    vi.mocked(copyEntries).mockResolvedValue({ ok: true, date: '2026-12-22', ids: [31] });
    const { onCopied } = renderList();
    await user.click(screen.getByRole('button', { name: 'Select' }));
    await user.click(screen.getByRole('checkbox', { name: 'Select Bread' }));
    await user.click(screen.getByRole('button', { name: 'Copy to…' }));
    const field = screen.getByLabelText('Copy to date');
    const confirm = screen.getByTestId('copy-to-date-confirm');

    fireEvent.change(field, { target: { value: '2026-12-26' } });
    expect(confirm).toBeDisabled();

    fireEvent.change(field, { target: { value: '2026-12-22' } });
    await user.click(confirm);
    expect(copyEntries).toHaveBeenCalledWith({ entry_ids: [2], target_date: '2026-12-22' });
    await waitFor(() => expect(onCopied).toHaveBeenCalledWith('2026-12-22'));
  });

  it('copies one entry from its menu, and Undo deletes exactly the copies', async () => {
    const user = userEvent.setup();
    vi.mocked(copyEntries).mockResolvedValue({ ok: true, date: TODAY, ids: [42] });
    vi.mocked(deleteEntry).mockResolvedValue({ ok: true });
    renderList();
    await user.click(screen.getAllByRole('button', { name: 'Entry actions' })[1]);
    await user.click(await screen.findByRole('menuitem', { name: 'Copy to today' }));
    expect(copyEntries).toHaveBeenCalledWith({ entry_ids: [2], target_date: TODAY });

    await user.click(await screen.findByRole('button', { name: 'Undo' }));
    await waitFor(() => expect(deleteEntry).toHaveBeenCalledTimes(1));
    expect(deleteEntry).toHaveBeenCalledWith(42);
  });
});
