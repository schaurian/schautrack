import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import i18n from '@/i18n';
import WeightRow from './WeightRow';

vi.mock('@/api/weight', () => ({ upsertWeight: vi.fn(), deleteWeight: vi.fn() }));
import { deleteWeight, upsertWeight } from '@/api/weight';

describe('WeightRow', () => {
  beforeEach(() => {
    vi.mocked(upsertWeight).mockReset().mockResolvedValue({ ok: true });
    vi.mocked(deleteWeight).mockReset().mockResolvedValue({ ok: true } as never);
  });
  afterEach(async () => {
    await i18n.changeLanguage('en');
  });

  it('German "72,4" kg is saved as 72.4, not truncated to 72', async () => {
    await i18n.changeLanguage('de');
    const user = userEvent.setup();
    render(
      <QueryClientProvider client={new QueryClient()}>
        <WeightRow weightEntry={null} lastWeightEntry={null} weightUnit="kg" canEdit selectedDate="2026-10-24" />
      </QueryClientProvider>,
    );
    await user.click(screen.getByRole('button', { name: /Gewicht/ }));
    const input = screen.getByRole('textbox');
    await user.type(input, '72,4');
    await user.click(screen.getByRole('button', { name: 'Speichern' }));
    await waitFor(() => expect(upsertWeight).toHaveBeenCalledTimes(1));
    expect(upsertWeight).toHaveBeenCalledWith({ date: '2026-10-24', weight: 72.4 });
  });

  it('saving a weight refreshes the dashboard PlanCard query (["plan"], currentWeight)', async () => {
    const qc = new QueryClient();
    qc.setQueryData(['plan'], { currentWeight: 80 });
    qc.setQueryData(['weight', 1, '2026-10-24'], { entry: null });
    const user = userEvent.setup();
    render(
      <QueryClientProvider client={qc}>
        <WeightRow weightEntry={null} lastWeightEntry={null} weightUnit="kg" canEdit selectedDate="2026-10-24" />
      </QueryClientProvider>,
    );
    await user.click(screen.getByRole('button', { name: 'Add weight' }));
    await user.type(screen.getByLabelText('Weight in kg'), '72.4');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(upsertWeight).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(qc.getQueryState(['weight', 1, '2026-10-24'])?.isInvalidated).toBe(true));
    expect(qc.getQueryState(['plan'])?.isInvalidated).toBe(true);
  });

  it('deleting a weight refreshes the plan too', async () => {
    const qc = new QueryClient();
    qc.setQueryData(['plan'], { currentWeight: 72.4 });
    const user = userEvent.setup();
    render(
      <QueryClientProvider client={qc}>
        <WeightRow
          weightEntry={{ id: 5, entry_date: '2026-10-24', weight: 72.4, body_fat: null }}
          lastWeightEntry={null}
          weightUnit="kg"
          canEdit
          selectedDate="2026-10-24"
        />
      </QueryClientProvider>,
    );
    await user.click(screen.getByRole('button', { name: 'Edit weight' }));
    await user.click(screen.getByRole('button', { name: 'Delete weight entry' }));
    await user.click(screen.getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(deleteWeight).toHaveBeenCalledWith(5));
    await waitFor(() => expect(qc.getQueryState(['plan'])?.isInvalidated).toBe(true));
  });
});
