import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AIDescribePanel, MAX_DESCRIPTION_CHARS } from './AIDescribePanel';

vi.mock('@/api/ai', () => ({ estimateCalories: vi.fn() }));
import { estimateCalories } from '@/api/ai';
const estimate = vi.mocked(estimateCalories);

const MEAL = 'two eggs, a slice of rye bread with butter, black coffee';
const ANSWER = {
  ok: true,
  calories: 330,
  food: 'Eggs, rye bread with butter, coffee',
  confidence: 'medium',
  macros: { protein: 17, fat: 21 },
  items: [
    { name: 'Two eggs', grams: 100, calories: 155, macros: { protein: 13, fat: 11 } },
    { name: 'Rye bread with butter', grams: 50, calories: 170, macros: { protein: 4, fat: 10 } },
    { name: 'Black coffee', grams: 250, calories: 5, macros: { protein: 0, fat: 0 } },
  ],
};

beforeEach(() => estimate.mockReset());
afterEach(cleanup);

const panel = (props: Partial<Parameters<typeof AIDescribePanel>[0]> = {}) => (
  <AIDescribePanel onResult={() => {}} onBack={() => {}} enabledMacros={['protein', 'fat']} providerName="Google Gemini" consented {...props} />
);

describe('AI describe: consent', () => {
  it('asks before the first estimate, with wording that covers photos and descriptions, and sends nothing', async () => {
    const onConsent = vi.fn().mockResolvedValue(undefined);
    const user = userEvent.setup();
    render(panel({ consented: false, onConsent }));
    expect(screen.getByTestId('ai-describe-consent')).toBeInTheDocument();
    expect(screen.getByText('Your food photos and descriptions will be sent to Google Gemini for analysis')).toBeInTheDocument();
    expect(screen.queryByRole('textbox')).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Agree and continue' }));
    expect(onConsent).toHaveBeenCalledTimes(1);
    expect(estimate).not.toHaveBeenCalled();
  });
});

describe('AI describe: the text field', () => {
  it('is a labelled textarea made for dictation: 16 px, UI language, autocorrect, no length cut', () => {
    render(panel());
    const field = screen.getByRole('textbox', { name: 'What did you eat?' });
    expect(field.tagName).toBe('TEXTAREA');
    expect(field).toHaveAttribute('lang', 'en');
    expect(field).toHaveAttribute('autocapitalize', 'sentences');
    expect(field).toHaveAttribute('spellcheck', 'true');
    // A maxLength would silently drop the end of a long dictation.
    expect(field).not.toHaveAttribute('maxlength');
    expect(field.className).toContain('text-base');
    expect(field.className).not.toMatch(/lg:text-sm/);
    expect(field).toHaveAccessibleDescription(/microphone on your keyboard/);
  });

  it('takes inserted text without key events, as dictation inserts it', async () => {
    render(panel());
    const field = screen.getByRole('textbox', { name: 'What did you eat?' });
    // Dictation fires input events only; no keydown ever reaches the field.
    fireEvent.change(field, { target: { value: MEAL } });
    expect(screen.getByRole('button', { name: 'Estimate' })).toBeEnabled();
  });

  it('cannot send an empty or whitespace-only description', () => {
    render(panel());
    expect(screen.getByRole('button', { name: 'Estimate' })).toBeDisabled();
    fireEvent.change(screen.getByRole('textbox'), { target: { value: '   \n ' } });
    expect(screen.getByRole('button', { name: 'Estimate' })).toBeDisabled();
  });

  it('over the limit, says so and keeps the text instead of cutting it', () => {
    render(panel());
    const long = 'a'.repeat(MAX_DESCRIPTION_CHARS + 1);
    fireEvent.change(screen.getByRole('textbox'), { target: { value: long } });
    expect(screen.getByRole('textbox')).toHaveValue(long);
    expect(screen.getByRole('alert')).toHaveTextContent(`Shorten the description to ${MAX_DESCRIPTION_CHARS} characters.`);
    expect(screen.getByRole('button', { name: 'Estimate' })).toBeDisabled();
  });
});

describe('AI describe: estimate and review', () => {
  async function describeMeal() {
    const user = userEvent.setup();
    const onResult = vi.fn();
    estimate.mockResolvedValue(ANSWER);
    render(panel({ onResult }));
    fireEvent.change(screen.getByRole('textbox'), { target: { value: `  ${MEAL}  ` } });
    await user.click(screen.getByRole('button', { name: 'Estimate' }));
    await screen.findByTestId('ai-describe-review');
    return { user, onResult };
  }

  it('sends the trimmed description alone, without an image', async () => {
    await describeMeal();
    expect(estimate).toHaveBeenCalledWith({ context: MEAL });
  });

  it('lists the items with their grams and the total', async () => {
    await describeMeal();
    expect(screen.getAllByTestId('ai-describe-item')).toHaveLength(3);
    expect(screen.getByRole('textbox', { name: 'Grams of Two eggs' })).toHaveValue('100');
    expect(screen.getByTestId('ai-describe-total')).toHaveTextContent('Total: 330 kcal');
    expect(screen.getByTestId('ai-describe-total')).toHaveTextContent('Protein 17 g · Fat 21 g');
  });

  it('editing grams rescales the item and the totals that fill the form', async () => {
    const { user, onResult } = await describeMeal();
    const eggs = screen.getByRole('textbox', { name: 'Grams of Two eggs' });
    await user.clear(eggs);
    await user.type(eggs, '150');
    // Eggs 155 → 232.5 kcal; 232.5 + 170 + 5 = 407.5 → 408.
    expect(screen.getByTestId('ai-describe-total')).toHaveTextContent('Total: 408 kcal');
    await user.click(screen.getByRole('button', { name: 'Use these values' }));
    expect(onResult).toHaveBeenCalledWith({
      calories: 408,
      name: 'Eggs, rye bread with butter, coffee',
      macros: { protein: 24, fat: 27 },
    });
  });

  it('a decimal comma counts as grams', async () => {
    const { user } = await describeMeal();
    const eggs = screen.getByRole('textbox', { name: 'Grams of Two eggs' });
    await user.clear(eggs);
    await user.type(eggs, '50,0');
    expect(screen.getByTestId('ai-describe-total')).toHaveTextContent('Total: 253 kcal');
  });

  it('a removed item leaves the totals, and the name lists what is left', async () => {
    const { user, onResult } = await describeMeal();
    await user.click(screen.getByRole('button', { name: 'Remove Black coffee' }));
    await user.click(screen.getByRole('button', { name: 'Use these values' }));
    expect(onResult).toHaveBeenCalledWith({ calories: 325, name: 'Two eggs, Rye bread with butter', macros: { protein: 17, fat: 21 } });
  });

  it('grams that are not a number block Use and say why', async () => {
    const { user } = await describeMeal();
    const eggs = screen.getByRole('textbox', { name: 'Grams of Two eggs' });
    await user.clear(eggs);
    expect(screen.getByRole('alert')).toHaveTextContent('Enter the grams as a number.');
    expect(screen.getByRole('button', { name: 'Use these values' })).toBeDisabled();
  });

  it('counts every billed answer, including one that is re-estimated or left unused', async () => {
    const user = userEvent.setup();
    const onEstimated = vi.fn();
    const onResult = vi.fn();
    estimate.mockResolvedValue(ANSWER);
    render(panel({ onEstimated, onResult }));
    fireEvent.change(screen.getByRole('textbox'), { target: { value: MEAL } });
    await user.click(screen.getByRole('button', { name: 'Estimate' }));
    await screen.findByTestId('ai-describe-review');
    await user.click(screen.getByRole('button', { name: 'Edit description' }));
    await user.click(screen.getByRole('button', { name: 'Estimate' }));
    await screen.findByTestId('ai-describe-review');
    expect(onEstimated).toHaveBeenCalledTimes(2);
    expect(onResult).not.toHaveBeenCalled();

    estimate.mockResolvedValue({ ok: false, error: 'Could not identify food in the description.' });
    await user.click(screen.getByRole('button', { name: 'Edit description' }));
    await user.click(screen.getByRole('button', { name: 'Estimate' }));
    await screen.findByText('Could not identify food in the description.');
    expect(onEstimated).toHaveBeenCalledTimes(2);
  });

  it('Edit description goes back with the text kept', async () => {
    const { user } = await describeMeal();
    await user.click(screen.getByRole('button', { name: 'Edit description' }));
    expect(screen.getByRole('textbox', { name: 'What did you eat?' })).toHaveValue(`  ${MEAL}  `);
    await waitFor(() => expect(screen.getByRole('textbox', { name: 'What did you eat?' })).toHaveFocus());
  });

  it('without a breakdown, the totals go straight to the form', async () => {
    const user = userEvent.setup();
    const onResult = vi.fn();
    estimate.mockResolvedValue({ ok: true, calories: 300, food: 'Soup', macros: { protein: 10 }, items: [] });
    render(panel({ onResult }));
    fireEvent.change(screen.getByRole('textbox'), { target: { value: 'a bowl of soup' } });
    await user.click(screen.getByRole('button', { name: 'Estimate' }));
    await waitFor(() => expect(onResult).toHaveBeenCalledWith({ calories: 300, name: 'Soup', macros: { protein: 10 } }));
  });

  it('an answer that arrives after the view was left is dropped', async () => {
    const user = userEvent.setup();
    const onResult = vi.fn();
    let resolve!: (v: typeof ANSWER) => void;
    estimate.mockReturnValue(new Promise((r) => { resolve = r; }));
    const { rerender } = render(panel({ onResult }));
    fireEvent.change(screen.getByRole('textbox'), { target: { value: MEAL } });
    await user.click(screen.getByRole('button', { name: 'Estimate' }));
    rerender(panel({ onResult, isOpen: false }));
    resolve({ ...ANSWER, items: [] });
    await new Promise((r) => setTimeout(r, 0));
    expect(onResult).not.toHaveBeenCalled();
    expect(screen.queryByTestId('ai-describe-review')).toBeNull();
  });

  it('a server error is shown with a way back to the text', async () => {
    const user = userEvent.setup();
    estimate.mockResolvedValue({ ok: false, error: 'Could not identify food in the description.' });
    render(panel());
    fireEvent.change(screen.getByRole('textbox'), { target: { value: 'asdf' } });
    await user.click(screen.getByRole('button', { name: 'Estimate' }));
    expect(await screen.findByText('Could not identify food in the description.')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Edit description' }));
    expect(screen.getByRole('textbox')).toHaveValue('asdf');
  });
});
