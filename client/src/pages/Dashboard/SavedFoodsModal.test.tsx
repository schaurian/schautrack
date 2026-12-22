import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { SavedFood, User as AppUser } from '@/types';
import { Toaster } from '@/components/ui/sonner';
import { useToastStore } from '@/stores/toastStore';
import { useAuthStore } from '@/stores/authStore';
import SavedFoodsModal from './SavedFoodsModal';

// Deleting saved foods in a row must leave one delete toast — the latest —
// like entry deletes do. Deletes are immediate (from the row's actions menu);
// Undo re-creates the food.

type User = ReturnType<typeof userEvent.setup>;

/** Opens row `index`'s actions menu and picks Delete. */
async function deleteRow(user: User, index: number) {
  const menus = await screen.findAllByRole('button', { name: 'More actions' });
  await user.click(menus[index]);
  await user.click(await screen.findByRole('menuitem', { name: 'Delete saved food' }));
}

vi.mock('@/api/savedFoods', () => ({
  listSavedFoods: vi.fn(),
  deleteSavedFood: vi.fn(),
  createSavedFood: vi.fn(),
  updateSavedFood: vi.fn(),
}));

import { createSavedFood, deleteSavedFood, listSavedFoods } from '@/api/savedFoods';

const food = (id: number): SavedFood => ({
  id,
  name: `Food ${id}`,
  emoji: null,
  amount: 100 * id,
  macros: { protein: null, carbs: null, fat: null, fiber: null, sugar: null },
  use_count: 0,
  last_used_at: null,
  owner: null,
});

describe('SavedFoodsModal delete toast', () => {
  // Let a toast that is mid-exit finish on the fake clock before going back to
  // real timers: a timer scheduled on the fake clock never fires afterwards.
  afterEach(async () => {
    if (vi.isFakeTimers()) await act(() => vi.runOnlyPendingTimersAsync());
    vi.useRealTimers();
  });
  beforeEach(() => {
    for (const t of useToastStore.getState().toasts) useToastStore.getState().removeToast(t.id);
    vi.mocked(listSavedFoods).mockResolvedValue({ ok: true, savedFoods: [food(1), food(2), food(3)] } as never);
    vi.mocked(deleteSavedFood).mockReset().mockResolvedValue({ ok: true } as never);
    vi.mocked(createSavedFood).mockReset().mockResolvedValue({ ok: true } as never);
  });

  it('shows one toast for rapid deletes and undoes only the latest', async () => {
    // The open Radix dialog sets pointer-events: none on <body>. This test is
    // about which toast is shown and what its Undo restores, so skip that check.
    // Fake timers skip sonner's replace/exit animations instead of waiting them
    // out: in real time this test sat near the 5 s limit under load (WEB-26).
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'], shouldAdvanceTime: true });
    const user = userEvent.setup({ pointerEventsCheck: 0, advanceTimers: vi.advanceTimersByTime });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <SavedFoodsModal isOpen onClose={() => {}} />
        <Toaster />
      </QueryClientProvider>,
    );

    await deleteRow(user, 0);
    await waitFor(() => expect(screen.getByText('Deleted Food 1')).toBeInTheDocument());
    await deleteRow(user, 1);
    await waitFor(() => expect(deleteSavedFood).toHaveBeenCalledTimes(2));
    await act(() => vi.advanceTimersByTimeAsync(1000));

    await waitFor(() => expect(screen.getByText('Deleted Food 2')).toBeInTheDocument());
    expect(screen.queryByText('Deleted Food 1')).toBeNull();
    // The modal aria-hides everything outside it, so find the Undo by its hook.
    const undo = document.querySelectorAll<HTMLButtonElement>('[data-sonner-toast] [data-action]');
    expect(undo).toHaveLength(1);

    await user.click(undo[0]);
    await waitFor(() => expect(createSavedFood).toHaveBeenCalledTimes(1));
    expect(vi.mocked(createSavedFood).mock.calls[0][0]).toMatchObject({ name: 'Food 2', amount: 200 });
  });

  // use_count/last_used_at rank the chips; an Undo without them dropped the
  // restored food to the end of the row and lost its "N×" count.
  it('undo restores the food with its use count and last-used time', async () => {
    const used = { ...food(1), use_count: 7, last_used_at: '2026-10-30T08:15:00Z' };
    vi.mocked(listSavedFoods).mockResolvedValue({ ok: true, savedFoods: [used] } as never);
    // Fake timers skip sonner's replace/exit animations instead of waiting them
    // out: in real time this test sat near the 5 s limit under load (WEB-26).
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'], shouldAdvanceTime: true });
    const user = userEvent.setup({ pointerEventsCheck: 0, advanceTimers: vi.advanceTimersByTime });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <SavedFoodsModal isOpen onClose={() => {}} />
        <Toaster />
      </QueryClientProvider>,
    );

    await deleteRow(user, 0);
    await waitFor(() => expect(screen.getByText('Deleted Food 1')).toBeInTheDocument());
    await user.click(document.querySelector<HTMLButtonElement>('[data-sonner-toast] [data-action]')!);

    await waitFor(() => expect(createSavedFood).toHaveBeenCalledTimes(1));
    expect(vi.mocked(createSavedFood).mock.calls[0][0]).toMatchObject({
      name: 'Food 1', use_count: 7, last_used_at: '2026-10-30T08:15:00Z',
    });
  });
});

// The row menu's "Edit" only did what tapping the name already does (start
// the inline rename), so it is gone; the name stays the way to rename.
describe('SavedFoodsModal row actions', () => {
  beforeEach(() => {
    vi.mocked(listSavedFoods).mockResolvedValue({ ok: true, savedFoods: [food(1)] } as never);
    useAuthStore.setState({ user: null });
  });

  it('has no Edit menu item, and tapping the name renames', async () => {
    const user = userEvent.setup({ pointerEventsCheck: 0 });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <SavedFoodsModal isOpen onClose={() => {}} />
      </QueryClientProvider>,
    );

    await user.click(await screen.findByRole('button', { name: 'More actions' }));
    await screen.findByRole('menuitem', { name: 'Delete saved food' });
    expect(screen.queryByRole('menuitem', { name: 'Edit' })).toBeNull();
    await user.keyboard('{Escape}');

    await user.click(screen.getByRole('button', { name: 'Food 1' }));
    expect(await screen.findByRole('textbox', { name: 'Name' })).toHaveValue('Food 1');
  });

  // With calories and every macro off there is nothing to "Edit values", so
  // Delete is the only item and no separator may dangle above it.
  it('has no stray separator when there are no values to edit', async () => {
    useAuthStore.setState({ user: { macrosEnabled: { calories: false } } as unknown as AppUser });
    const user = userEvent.setup({ pointerEventsCheck: 0 });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <SavedFoodsModal isOpen onClose={() => {}} />
      </QueryClientProvider>,
    );

    await user.click(await screen.findByRole('button', { name: 'More actions' }));
    await screen.findByRole('menuitem', { name: 'Delete saved food' });
    expect(screen.getAllByRole('menuitem')).toHaveLength(1);
    expect(screen.queryByRole('separator')).toBeNull();
  });
});
