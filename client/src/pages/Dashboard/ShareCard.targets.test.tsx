import { render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { describe, expect, it } from 'vitest';
import type { SharedView } from '@/types';
import ShareCard from './ShareCard';

// WEB-17/18: the Timeline card's "Edit label" was 39x26 at phone width, and a
// long label ran out of the card. The label truncates in an inner span (overflow
// on the button would clip the hit-area ::after), and the button is at least
// 44px wide with an ::after reaching 44px tall below lg.
const dates = ['2026-12-14', '2026-12-15', '2026-12-16', '2026-12-17', '2026-12-18', '2026-12-19', '2026-12-20'];
const view: SharedView = {
  linkId: 3, userId: 9, email: 'friend@example.org', label: 'Bo', isSelf: false,
  dailyGoal: null, goalThreshold: null, dailyStats: [], todayStr: '2026-12-20',
  shares: { nutrition: true, weight: true, todos: true, notes: true, savedfoods: true },
};

describe('ShareCard label button', () => {
  it('is a 44px target that truncates its text inside', () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <ShareCard view={view} todayStr="2026-12-20" dates={dates} selectedDate="2026-12-20" isActive={false} onDotClick={() => {}} onSelect={() => {}} />
      </QueryClientProvider>,
    );
    const button = screen.getByRole('button', { name: 'Edit label for Bo' });
    const classes = button.className.split(/\s+/);
    expect(classes).toEqual(expect.arrayContaining(['min-w-11', 'relative', 'after:absolute', 'after:-inset-y-2.5']));
    expect(classes).not.toContain('truncate');
    expect(button.querySelector('span.truncate')).toHaveTextContent('Bo');
  });
});
