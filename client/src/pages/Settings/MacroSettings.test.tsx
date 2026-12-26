import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import i18n from '@/i18n';
import type { User } from '@/types';
import MacroSettings from './MacroSettings';
import { saveMacros } from '@/api/settings';

vi.mock('@/api/settings', () => ({ saveMacros: vi.fn() }));

const user = {
  macrosEnabled: { calories: true, protein: true, carbs: true, fat: true, auto_calc_calories: false },
  macroGoals: { calories: 2000, protein_mode: 'target' },
  goalThreshold: 10,
} as unknown as User;

describe('MacroSettings threshold', () => {
  afterEach(async () => {
    await i18n.changeLanguage('en');
  });

  it('explains what the threshold does and ties it to the input', () => {
    render(<MacroSettings user={user} onSave={() => {}} />);
    const input = screen.getByRole('spinbutton', { name: 'Threshold' });
    expect(input).toHaveValue(10);
    expect(input).toHaveAccessibleDescription(/before it shows red instead of yellow/);
  });

  describe('in German', () => {
    beforeEach(async () => {
      await i18n.changeLanguage('de');
    });

    it('translates the help text and the auto-calc formula', () => {
      render(<MacroSettings user={user} onSave={() => {}} />);
      expect(screen.getByDisplayValue('10')).toHaveAccessibleDescription(/rot statt gelb/);
      expect(screen.getByText('E×4 + K×4 + F×9')).toBeInTheDocument();
    });
  });
});

describe('MacroSettings grid', () => {
  it('renders one switch, goal input and Limit|Target group per macro', () => {
    render(<MacroSettings user={user} onSave={() => {}} />);
    for (const name of ['Calories', 'Protein', 'Carbs', 'Fat', 'Fiber', 'Sugar']) {
      expect(screen.getByRole('switch', { name })).toBeInTheDocument();
      expect(screen.getByRole('radiogroup', { name })).toBeInTheDocument();
    }
    expect(screen.getByRole('switch', { name: 'Protein' })).toBeChecked();
    expect(screen.getByRole('switch', { name: 'Fiber' })).not.toBeChecked();
    expect(screen.getByRole('spinbutton', { name: /Calories/ })).toHaveValue(2000);
  });

  it('shows the saved mode as the checked radio and disables a switched-off macro', () => {
    render(<MacroSettings user={user} onSave={() => {}} />);
    const protein = screen.getByRole('radiogroup', { name: 'Protein' });
    expect(within(protein).getByRole('radio', { name: 'Target' })).toHaveAttribute('aria-checked', 'true');
    expect(within(protein).getByRole('radio', { name: 'Limit' })).toHaveAttribute('aria-checked', 'false');
    expect(screen.getByRole('spinbutton', { name: /Fiber/ })).toBeDisabled();
  });

  it('switching a macro on enables its goal input', async () => {
    render(<MacroSettings user={user} onSave={() => {}} />);
    await userEvent.click(screen.getByRole('switch', { name: 'Fiber' }));
    expect(screen.getByRole('switch', { name: 'Fiber' })).toBeChecked();
    expect(screen.getByRole('spinbutton', { name: /Fiber/ })).toBeEnabled();
  });

  it('offers auto-calculate only while calories, protein, carbs and fat are on', async () => {
    render(<MacroSettings user={user} onSave={() => {}} />);
    expect(screen.getByRole('switch', { name: 'Auto-calculate calories' })).toBeInTheDocument();
    await userEvent.click(screen.getByRole('switch', { name: 'Fat' }));
    expect(screen.queryByRole('switch', { name: 'Auto-calculate calories' })).toBeNull();
  });
});

// WEB-5: the form was seeded once; when the server's goal changed under it
// (Plan "Apply as my calorie goal", or a stale cache refetched) the next
// autosave posted the old goal back. Untouched fields now follow the server,
// and an edit in progress is kept.
describe('MacroSettings follows server changes', () => {
  it('takes a new calorie goal for an untouched field and keeps an edited one', async () => {
    const { rerender } = render(<MacroSettings user={user} onSave={() => {}} />);
    const protein = screen.getByRole('spinbutton', { name: /Protein/ });
    await userEvent.setup().type(protein, '150');
    rerender(<MacroSettings user={{ ...user, macroGoals: { ...user.macroGoals, calories: 1907 } } as User} onSave={() => {}} />);
    expect(screen.getByRole('spinbutton', { name: /Calories/ })).toHaveValue(1907);
    expect(screen.getByRole('spinbutton', { name: /Protein/ })).toHaveValue(150);
  });

  it('autosaves the applied goal, not the stale one, and does not save again on its own refetch', async () => {
    vi.mocked(saveMacros).mockClear().mockResolvedValue(undefined as never);
    const stale = { ...user, macroGoals: { ...user.macroGoals, calories: 0 } } as User;
    const { rerender } = render(<MacroSettings user={stale} onSave={() => {}} />);
    // Plan applied 1907 meanwhile; the settings refetch delivers it.
    const applied = { ...stale, macroGoals: { ...stale.macroGoals, calories: 1907 } } as User;
    rerender(<MacroSettings user={applied} onSave={() => {}} />);
    await userEvent.setup().click(screen.getByRole('switch', { name: 'Fiber' }));
    await waitFor(() => expect(saveMacros).toHaveBeenCalled(), { timeout: 3000 });
    const calls = vi.mocked(saveMacros).mock.calls;
    expect(calls.every(([p]) => (p as Record<string, unknown>).calorie_goal === '1907')).toBe(true);

    // The form's own save comes back from the server unchanged: no new save.
    const n = calls.length;
    rerender(<MacroSettings user={{ ...applied, macrosEnabled: { ...applied.macrosEnabled, fiber: true } } as User} onSave={() => {}} />);
    await new Promise((r) => setTimeout(r, 1500));
    expect(vi.mocked(saveMacros).mock.calls.length).toBe(n);
  });
});

// Saving with an empty goal stores 0, and 0 means "no goal" everywhere else.
// The form used to read that back as a "0 kcal" limit the user never set.
describe('MacroSettings goals of 0', () => {
  it('shows a goal of 0 as an empty field, not as 0', () => {
    const zero = {
      macrosEnabled: { calories: true, protein: true },
      macroGoals: { calories: 0, protein: 0, carbs: 0 },
      goalThreshold: 10,
    } as unknown as User;
    render(<MacroSettings user={zero} onSave={() => {}} />);
    expect(screen.getByRole('spinbutton', { name: /Calories/ })).toHaveValue(null);
    expect(screen.getByRole('spinbutton', { name: /Protein/ })).toHaveValue(null);
    expect(screen.getByRole('spinbutton', { name: /Carbs/ })).toHaveValue(null);
  });
});
