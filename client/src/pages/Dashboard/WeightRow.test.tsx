import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import i18n from '@/i18n';
import type { WeightEntry } from '@/types';
import WeightRow from './WeightRow';

vi.mock('@/api/weight', () => ({ upsertWeight: vi.fn(), deleteWeight: vi.fn() }));

import { deleteWeight, upsertWeight } from '@/api/weight';

// A linked user's read-only row, carried over from an earlier day: the weight
// and body fat print with the locale's decimal separator and the reading's day
// in the shared long style, not as "87.5" / "2026-10-22" in every language.

const last: WeightEntry = { id: 1, entry_date: '2026-10-22', weight: 87.46, body_fat: 21.04 };

// Carried over: no reading on the selected day, the last one shows with its date.
// Same day: the reading belongs to the selected day, so body fat shows too.
function renderRow(sameDay = false) {
  return render(
    <QueryClientProvider client={new QueryClient()}>
      <WeightRow
        weightEntry={sameDay ? last : null}
        lastWeightEntry={last}
        weightUnit="kg"
        canEdit={false}
        selectedDate={sameDay ? last.entry_date : '2026-10-24'}
      />
    </QueryClientProvider>,
  );
}

describe('WeightRow read-only formatting', () => {
  afterEach(async () => {
    await i18n.changeLanguage('en');
  });

  it('uses English separators and the long day style', () => {
    renderRow();
    expect(screen.getByTestId('weight-last')).toHaveTextContent('Last: 87.5 kg on Oct 22, 2026');
  });

  describe('in German', () => {
    beforeEach(async () => {
      await i18n.changeLanguage('de');
    });

    it('uses a decimal comma and the German day', () => {
      renderRow();
      const last = screen.getByTestId('weight-last');
      expect(last).toHaveTextContent('87,5 kg');
      expect(last).toHaveTextContent('22. Okt. 2026');
      expect(last).not.toHaveTextContent('2026-10-22');
    });

    it('prints body fat with a decimal comma', () => {
      renderRow(true);
      expect(screen.getByTestId('weight-value')).toHaveTextContent('87,5');
      expect(screen.getByTestId('body-fat-value')).toHaveTextContent('21,0');
    });
  });
});

describe('WeightRow dialog', () => {
  beforeEach(() => {
    vi.mocked(upsertWeight).mockReset().mockResolvedValue({ ok: true });
    vi.mocked(deleteWeight).mockReset().mockResolvedValue({ ok: true });
  });

  function renderOwn(entry: WeightEntry | null = null) {
    return render(
      <QueryClientProvider client={new QueryClient()}>
        <WeightRow weightEntry={entry} lastWeightEntry={last} weightUnit="kg" canEdit selectedDate="2026-10-24" />
      </QueryClientProvider>,
    );
  }

  it('saves the typed weight once, on Save', async () => {
    const user = userEvent.setup();
    renderOwn();
    await user.click(screen.getByRole('button', { name: 'Add weight' }));
    const input = screen.getByLabelText('Weight in kg');
    // The last weigh-in is a hint only; the field starts empty.
    expect(input).toHaveValue('');
    await user.type(input, '72.4');
    expect(upsertWeight).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(upsertWeight).toHaveBeenCalledTimes(1));
    expect(upsertWeight).toHaveBeenCalledWith({ date: '2026-10-24', weight: 72.4 });
  });

  // Design review r1 #17: one row of buttons like the apps, nothing to save
  // without a weight, and body fat unlocks as soon as a weight is typed.
  it('unlocks body fat and Save once a weight is typed, with the buttons in one row', async () => {
    const user = userEvent.setup();
    render(
      <QueryClientProvider client={new QueryClient()}>
        <WeightRow weightEntry={null} lastWeightEntry={last} weightUnit="kg" canEdit bodyFatEnabled selectedDate="2026-10-24" />
      </QueryClientProvider>,
    );
    await user.click(screen.getByRole('button', { name: 'Add weight' }));
    const fat = screen.getByLabelText('Body fat percentage');
    expect(fat).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
    expect(screen.getByText('Optional, if your scale measures it.')).toBeInTheDocument();
    expect(screen.getByTestId('dialog-footer')).toHaveClass('flex-row', 'justify-end');
    expect(screen.getByTestId('dialog-footer')).not.toHaveClass('flex-col');
    await user.type(screen.getByLabelText('Weight in kg'), '72.4');
    expect(fat).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled();
    expect(screen.getByText('Optional, if your scale measures it.')).toBeInTheDocument();
  });

  // Save went grey on "-5" with nothing saying why.
  it('explains an unsavable weight next to the field', async () => {
    const user = userEvent.setup();
    renderOwn();
    await user.click(screen.getByRole('button', { name: 'Add weight' }));
    const input = screen.getByLabelText('Weight in kg');
    expect(screen.queryByText('Enter a weight above 0.')).not.toBeInTheDocument();
    await user.type(input, '-5');
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
    expect(input).toHaveAttribute('aria-invalid', 'true');
    expect(input).toHaveAccessibleDescription('Enter a weight above 0.');
    await user.clear(input);
    await user.type(input, '72.4');
    expect(input).not.toHaveAttribute('aria-invalid');
    expect(screen.queryByText('Enter a weight above 0.')).not.toBeInTheDocument();
  });

  it('saves nothing on Cancel', async () => {
    const user = userEvent.setup();
    renderOwn();
    await user.click(screen.getByRole('button', { name: 'Add weight' }));
    await user.type(screen.getByLabelText('Weight in kg'), '72.4');
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(upsertWeight).not.toHaveBeenCalled();
    expect(deleteWeight).not.toHaveBeenCalled();
  });

  it('deletes only after the confirm', async () => {
    const user = userEvent.setup();
    renderOwn({ id: 9, entry_date: '2026-10-24', weight: 80, body_fat: null });
    await user.click(screen.getByRole('button', { name: 'Edit weight' }));
    await user.click(screen.getByRole('button', { name: 'Delete weight entry' }));
    expect(deleteWeight).not.toHaveBeenCalled();
    await user.click(await screen.findByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(deleteWeight).toHaveBeenCalledWith(9));
  });
});
