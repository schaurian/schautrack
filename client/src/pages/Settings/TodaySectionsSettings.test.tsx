import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import i18n from '@/i18n';
import type { User } from '@/types';
import TodaySectionsSettings from './TodaySectionsSettings';

vi.mock('@/api/settings', () => ({ saveTodaySections: vi.fn() }));
const toast = vi.hoisted(() => vi.fn());
vi.mock('@/stores/toastStore', () => ({
  useToastStore: (sel: (s: { addToast: typeof toast }) => unknown) => sel({ addToast: toast }),
}));

import { saveTodaySections } from '@/api/settings';

const DEFAULT = [
  { id: 'nutrition', visible: true }, { id: 'entries', visible: true }, { id: 'todos', visible: false },
  { id: 'weight', visible: true }, { id: 'notes', visible: true }, { id: 'timeline', visible: true },
];
const userWith = (todaySections = DEFAULT) => ({ id: 1, todaySections } as unknown as User);

const rows = () => screen.getAllByTestId('today-section-row').map((r) => r.getAttribute('data-section'));

beforeEach(async () => {
  await i18n.changeLanguage('en');
  toast.mockClear();
  vi.mocked(saveTodaySections).mockReset().mockImplementation(async (sections) => ({
    ok: true,
    todaySections: sections ?? DEFAULT.map((s) => ({ ...s, visible: s.id === 'todos' || s.id === 'notes' ? s.visible : true })),
  }));
});

describe('TodaySectionsSettings', () => {
  it('lists the sections in the saved order; entries has no switch and says why', () => {
    render(<TodaySectionsSettings user={userWith([...DEFAULT].reverse())} onSave={() => {}} />);
    expect(rows()).toEqual(['timeline', 'notes', 'weight', 'todos', 'entries', 'nutrition']);
    expect(screen.queryByTestId('today-section-switch-entries')).toBeNull();
    const entries = screen.getAllByTestId('today-section-row').find((r) => r.dataset.section === 'entries')!;
    expect(within(entries).getByText(/Always shown/)).toBeInTheDocument();
    expect(screen.getByRole('switch', { name: 'Show Todos' })).not.toBeChecked();
    expect(screen.getByRole('switch', { name: 'Show Timeline' })).toBeChecked();
  });

  it('Move down saves the new order, keeps focus on the moved row and announces it', async () => {
    const onSave = vi.fn();
    render(<TodaySectionsSettings user={userWith()} onSave={onSave} />);
    const down = screen.getByRole('button', { name: 'Move Nutrition summary down' });
    await userEvent.click(down);
    expect(rows()).toEqual(['entries', 'nutrition', 'todos', 'weight', 'notes', 'timeline']);
    await waitFor(() => expect(saveTodaySections).toHaveBeenCalledTimes(1));
    expect(vi.mocked(saveTodaySections).mock.calls[0][0]!.map((s) => s.id)).toEqual(['entries', 'nutrition', 'todos', 'weight', 'notes', 'timeline']);
    await waitFor(() => expect(onSave).toHaveBeenCalled());
    expect(screen.getByRole('button', { name: 'Move Nutrition summary down' })).toHaveFocus();
    expect(screen.getByTestId('today-sections-status')).toHaveTextContent('Nutrition summary moved to position 2 of 6.');
  });

  it('the first row cannot move up and the last cannot move down; at the top focus goes to Move down', async () => {
    render(<TodaySectionsSettings user={userWith()} onSave={() => {}} />);
    expect(screen.getByRole('button', { name: 'Move Nutrition summary up' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Move Timeline down' })).toBeDisabled();
    await userEvent.click(screen.getByRole('button', { name: 'Move Entries up' }));
    expect(rows()[0]).toBe('entries');
    expect(screen.getByRole('button', { name: 'Move Entries down' })).toHaveFocus();
  });

  it('a switch saves the visibility', async () => {
    render(<TodaySectionsSettings user={userWith()} onSave={() => {}} />);
    await userEvent.click(screen.getByRole('switch', { name: 'Show Timeline' }));
    await waitFor(() => expect(saveTodaySections).toHaveBeenCalledTimes(1));
    expect(vi.mocked(saveTodaySections).mock.calls[0][0]!.find((s) => s.id === 'timeline')).toEqual({ id: 'timeline', visible: false });
  });

  it('Reset to default sends null and shows the default order, leaving the todos switch as it was', async () => {
    render(<TodaySectionsSettings user={userWith([...DEFAULT].reverse())} onSave={() => {}} />);
    const reset = screen.getByRole('button', { name: 'Reset to default' });
    expect(reset).toBeEnabled();
    await userEvent.click(reset);
    await waitFor(() => expect(saveTodaySections).toHaveBeenCalledWith(null));
    expect(rows()).toEqual(['nutrition', 'entries', 'todos', 'weight', 'notes', 'timeline']);
    expect(screen.getByRole('switch', { name: 'Show Todos' })).not.toBeChecked();
    expect(screen.getByRole('button', { name: 'Reset to default' })).toBeDisabled();
  });

  it('a failed save puts the list back and says so', async () => {
    vi.mocked(saveTodaySections).mockRejectedValueOnce(new Error('offline'));
    render(<TodaySectionsSettings user={userWith()} onSave={() => {}} />);
    await userEvent.click(screen.getByRole('button', { name: 'Move Weight and goal up' }));
    await waitFor(() => expect(toast).toHaveBeenCalledWith('error', 'Could not save the Today page.'));
    expect(rows()).toEqual(['nutrition', 'entries', 'todos', 'weight', 'notes', 'timeline']);
  });

  it('follows a newer server value (the Todos switch above, another tab)', async () => {
    const { rerender } = render(<TodaySectionsSettings user={userWith()} onSave={() => {}} />);
    await act(async () => {
      rerender(<TodaySectionsSettings user={userWith(DEFAULT.map((s) => (s.id === 'todos' ? { ...s, visible: true } : s)))} onSave={() => {}} />);
    });
    expect(screen.getByRole('switch', { name: 'Show Todos' })).toBeChecked();
  });
});
