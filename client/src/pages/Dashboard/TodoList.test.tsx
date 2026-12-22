import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import TodoList from './TodoList';

vi.mock('@/api/todos', () => ({
  getTodos: vi.fn(), getTodosDay: vi.fn(), toggleTodo: vi.fn(), createTodo: vi.fn(), updateTodo: vi.fn(), deleteTodo: vi.fn(),
}));

const day = (id: number) => ({ ok: true, enabled: true, todos: [{ id, name: 'Vitamins', time_of_day: null, completed: false, streak: 0 }] });

describe('TodoList across midnight', () => {
  afterEach(() => vi.useRealTimers());

  it("an open untimed todo on the new today is 'overdue' (as on a fresh load), not stuck 'upcoming'", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-22T23:59:30Z'));
    const qc = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity, retry: false } } });
    qc.setQueryData(['todos-day', 1, '2026-12-22'], day(1));
    qc.setQueryData(['todos-day', 1, '2026-12-23'], day(1));
    const ui = (date: string) => (
      <QueryClientProvider client={qc}>
        <TodoList date={date} userId={1} canEdit timezone="UTC" />
      </QueryClientProvider>
    );
    const { rerender } = render(ui('2026-12-22'));
    expect(screen.getByText('Vitamins').closest('li')).toHaveAttribute('data-state', 'overdue');

    // 00:00:05 — useDayRollover fires and the dashboard moves to the new today.
    act(() => { vi.advanceTimersByTime(35_000); });
    rerender(ui('2026-12-23'));
    act(() => { vi.advanceTimersByTime(10 * 60_000); });

    // A fresh mount at this moment shows it overdue:
    const fresh = render(ui('2026-12-23'));
    expect(fresh.container.querySelector('li')).toHaveAttribute('data-state', 'overdue');
    fresh.unmount();
    // The tab that stayed open across midnight must agree.
    expect(screen.getByText('Vitamins').closest('li')).toHaveAttribute('data-state', 'overdue');
  });
});
