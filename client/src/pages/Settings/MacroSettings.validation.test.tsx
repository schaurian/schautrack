import { act, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { User } from '@/types';
import { saveMacros } from '@/api/settings';
import MacroSettings from './MacroSettings';

// WEB-7: the server drops a goal it cannot read as a whole number >= 0 (and
// clamps the threshold to 0..99) but still answers 200, so "-500" or "1e5"
// used to delete the calorie goal under a "Saved" toast.

vi.mock('@/api/settings', () => ({ saveMacros: vi.fn(() => Promise.resolve({ ok: true })) }));

const user = {
  macrosEnabled: { calories: true, protein: true, carbs: true, fat: true, auto_calc_calories: false },
  macroGoals: { calories: 2000, protein: 120 },
  goalThreshold: 10,
} as unknown as User;

const caloriesGoal = () => screen.getByRole('spinbutton', { name: /^Calories/ });
const threshold = () => screen.getByRole('spinbutton', { name: 'Threshold' });

async function waitPastDebounce() {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(1500);
  });
}

describe('MacroSettings validation (WEB-7)', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.mocked(saveMacros).mockClear();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it.each(['-500', '1e5', '10000', '1800.5'])('does not save a calorie goal of %s and says why', async (typed) => {
    render(<MacroSettings user={user} onSave={() => {}} />);
    fireEvent.change(caloriesGoal(), { target: { value: typed } });
    await waitPastDebounce();
    expect(saveMacros).not.toHaveBeenCalled();
    expect(caloriesGoal()).toHaveAttribute('aria-invalid', 'true');
    expect(caloriesGoal()).toHaveAccessibleDescription('Enter a whole number from 0 to 9999, or leave it empty.');
  });

  it('does not save a threshold the server would clamp', async () => {
    render(<MacroSettings user={user} onSave={() => {}} />);
    fireEvent.change(threshold(), { target: { value: '500' } });
    await waitPastDebounce();
    expect(saveMacros).not.toHaveBeenCalled();
    expect(threshold()).toHaveAttribute('aria-invalid', 'true');
  });

  it('saves a valid goal', async () => {
    render(<MacroSettings user={user} onSave={() => {}} />);
    fireEvent.change(caloriesGoal(), { target: { value: '1800' } });
    await waitPastDebounce();
    expect(saveMacros).toHaveBeenCalledTimes(1);
    expect(vi.mocked(saveMacros).mock.calls[0][0]).toMatchObject({ calorie_goal: '1800', goal_threshold: '10' });
  });

  it('drops a save armed by a valid value once the field turns invalid', async () => {
    render(<MacroSettings user={user} onSave={() => {}} />);
    fireEvent.change(caloriesGoal(), { target: { value: '1800' } });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(400);
    });
    fireEvent.change(caloriesGoal(), { target: { value: '-1' } });
    await waitPastDebounce();
    expect(saveMacros).not.toHaveBeenCalled();
  });

  it('saves again once the value is fixed', async () => {
    render(<MacroSettings user={user} onSave={() => {}} />);
    fireEvent.change(caloriesGoal(), { target: { value: '-1' } });
    await waitPastDebounce();
    fireEvent.change(caloriesGoal(), { target: { value: '1900' } });
    await waitPastDebounce();
    expect(saveMacros).toHaveBeenCalledTimes(1);
    expect(vi.mocked(saveMacros).mock.calls[0][0]).toMatchObject({ calorie_goal: '1900' });
    expect(caloriesGoal()).not.toHaveAttribute('aria-invalid');
  });
});
