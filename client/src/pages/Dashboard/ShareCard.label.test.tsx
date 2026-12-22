import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { describe, expect, it, vi } from 'vitest';
import type { SharedView } from '@/types';
import { updateLinkLabel } from '@/api/links';
import ShareCard from './ShareCard';

vi.mock('@/api/links', () => ({ updateLinkLabel: vi.fn(() => Promise.resolve({ ok: true })) }));

const dates = ['2026-12-14', '2026-12-15', '2026-12-16', '2026-12-17', '2026-12-18', '2026-12-19', '2026-12-20'];

function view(label: string): SharedView {
  return {
    linkId: 3, userId: 9, email: 'friend@example.org', label, isSelf: false,
    dailyGoal: null, goalThreshold: null, dailyStats: [], todayStr: '2026-12-20',
    shares: { nutrition: true, weight: true, todos: true, notes: true, savedfoods: true },
  };
}

function card(v: SharedView) {
  return <ShareCard view={v} todayStr="2026-12-20" dates={dates} selectedDate="2026-12-20" isActive={false} onDotClick={() => {}} onSelect={() => {}} />;
}

describe('ShareCard label editor (WEB-16)', () => {
  it('opens with the current label after a rename arrived, and writes nothing back unchanged', async () => {
    const user = userEvent.setup();
    const qc = new QueryClient();
    const { rerender } = render(<QueryClientProvider client={qc}>{card(view('First'))}</QueryClientProvider>);
    rerender(<QueryClientProvider client={qc}>{card(view('Second'))}</QueryClientProvider>);
    await user.click(screen.getByRole('button', { name: 'Edit label for Second' }));
    expect(screen.getByRole('textbox')).toHaveValue('Second');
    await user.keyboard('{Enter}');
    expect(updateLinkLabel).not.toHaveBeenCalled();
  });
});
