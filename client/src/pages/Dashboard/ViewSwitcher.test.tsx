import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { SharedView } from '@/types';
import ViewSwitcher from './ViewSwitcher';

const view = (userId: number, isSelf: boolean, label: string): SharedView => ({
  userId, email: `${label}@example.com`, label, isSelf, dailyGoal: null, goalThreshold: null, dailyStats: [], todayStr: '2026-12-09',
  shares: { nutrition: true, weight: true, todos: false, notes: false, savedfoods: false },
});

describe('ViewSwitcher', () => {
  // Design review r1 P3: "Back to me" fell to a bare line of its own on a phone.
  // Picker, badge and button share one row that never wraps; the picker's name
  // is the part that gives way, with an ellipsis.
  it("keeps the picker, Read-only and Back to me on one non-wrapping row on a friend's day", () => {
    render(<ViewSwitcher sharedViews={[view(1, true, 'You'), view(2, false, 'a-rather-long-friend-name')]} selfId={1} userId={2} isSelf={false} setUser={() => {}} />);
    const row = screen.getByTestId('view-switcher-row');
    expect(row.className).toMatch(/(^| )flex( |$)/);
    expect(row.className).not.toMatch(/flex-wrap/);
    const back = screen.getByRole('button', { name: 'Back to me' });
    expect(row).toContainElement(back);
    expect(back).toHaveAttribute('data-variant', 'outline');
    expect(back.className).toMatch(/shrink-0/);
    const trigger = screen.getByTestId('view-switcher');
    expect(trigger.className).toMatch(/min-w-0/);
    expect(trigger.className).toMatch(/\*:data-\[slot=select-value\]:truncate/);
  });
});
