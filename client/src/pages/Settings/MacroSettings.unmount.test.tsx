import { act, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { User } from '@/types';
import MacroSettings from './MacroSettings';

vi.mock('@/api/settings', () => ({ saveMacros: vi.fn().mockResolvedValue({}) }));
import { saveMacros } from '@/api/settings';

const user = {
  macrosEnabled: { calories: true, protein: true, carbs: true, fat: true, auto_calc_calories: false },
  macroGoals: { calories: 2000 },
  goalThreshold: 10,
} as unknown as User;

describe('autosave on leave', () => {
  afterEach(() => vi.useRealTimers());

  it('a goal typed less than 1s before leaving Settings is still saved', async () => {
    vi.useFakeTimers();
    const { unmount } = render(<MacroSettings user={user} onSave={() => {}} />);
    fireEvent.change(screen.getByRole('spinbutton', { name: /Calories/ }), { target: { value: '1800' } });
    // User clicks "Dashboard" in the nav 300ms later.
    act(() => { vi.advanceTimersByTime(300); });
    unmount();
    await act(async () => { vi.advanceTimersByTime(5000); });
    expect(saveMacros).toHaveBeenCalledTimes(1);
  });
});
