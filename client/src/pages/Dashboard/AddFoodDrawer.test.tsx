import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { whenHistorySettled } from '@/hooks/useOverlayHistory';
import { useAuthStore } from '@/stores/authStore';
import type { SavedFood, User } from '@/types';
import AddFoodDrawer, { type AddFoodDrawerProps } from './AddFoodDrawer';

// Add food is one dialog. Scan, Photo and Saved foods are views inside it that
// replace the form; leaving one (Back, Escape, phone Back) returns to the form
// with what was typed still there, and never closes Add food.

vi.mock('@/api/savedFoods', () => ({
  listSavedFoods: vi.fn(),
  listSavedFoodsWithShared: vi.fn(),
  trackSavedFood: vi.fn(),
  createSavedFood: vi.fn(),
  updateSavedFood: vi.fn(),
  deleteSavedFood: vi.fn(),
}));
vi.mock('@/api/entries', () => ({ createEntry: vi.fn(), deleteEntry: vi.fn(), getRecentFoods: vi.fn(() => Promise.resolve({ ok: true, recent: [] })), copyEntries: vi.fn() }));

// The real panels drive a camera (and quagga2); these stand in with the same
// contract: onResult fills the form, onBack leaves the view.
vi.mock('./BarcodeScanModal', () => ({
  BarcodePanel: ({ onResult, onBack }: { onResult: (r: unknown) => void; onBack: () => void }) => (
    <div>
      <button type="button" onClick={() => onResult({ calories: 250, name: 'Cereal bar', macros: { protein: 3 } })}>Fake scan</button>
      <button type="button" onClick={onBack}>Fake back</button>
    </div>
  ),
}));
vi.mock('./AIPhotoModal', () => ({
  AIPhotoPanel: ({ onResult }: { onResult: (r: unknown) => void }) => (
    <button type="button" onClick={() => onResult({ calories: 95, name: 'Apple' })}>Fake estimate</button>
  ),
}));

vi.mock('./AIDescribePanel', () => ({
  AIDescribePanel: ({ onResult, onEstimated }: { onResult: (r: unknown) => void; onEstimated: () => void }) => (
    <div>
      <button type="button" onClick={() => onEstimated()}>Fake answer</button>
      <button type="button" onClick={() => onResult({ calories: 330, name: 'Eggs on rye', macros: { protein: 19 } })}>Fake describe</button>
    </div>
  ),
}));

import { listSavedFoods, listSavedFoodsWithShared, trackSavedFood } from '@/api/savedFoods';

const oats: SavedFood = {
  id: 3, name: 'Oats', emoji: null, amount: 150,
  macros: { protein: 5, carbs: 27, fat: 3, fiber: null, sugar: null },
  use_count: 0, last_used_at: null, owner: null,
};

const CONFIG: AddFoodDrawerProps['config'] = {
  caloriesEnabled: true,
  autoCalcCalories: false,
  enabledMacros: ['protein'],
  hasAiEnabled: true,
  aiUsage: { used: 1, limit: 5, remaining: 4 } as AddFoodDrawerProps['config']['aiUsage'],
  aiProviderName: 'Test AI',
  aiPhotoConsent: true,
  barcodeEnabled: true,
};

function stubWidth(desktop: boolean) {
  vi.stubGlobal('matchMedia', (query: string) => ({
    matches: query === '(min-width: 768px)' && desktop,
    media: query,
    onchange: null,
    addEventListener: () => {},
    removeEventListener: () => {},
    addListener: () => {},
    removeListener: () => {},
    dispatchEvent: () => false,
  }));
}

// `open` lives in state, as on the Dashboard: a dialog that closes must
// actually go away, or an Escape that closes it would pass unnoticed.
function Harness({ config = CONFIG, maxDate }: { config?: AddFoodDrawerProps['config']; maxDate?: string }) {
  const [open, setOpen] = useState(true);
  return (
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <AddFoodDrawer open={open} onOpenChange={setOpen} selectedDate="2026-12-06" maxDate={maxDate} config={config} onTracked={() => setOpen(false)} />
    </QueryClientProvider>
  );
}

const dialog = () => screen.queryByRole('dialog', { name: 'Add food' });
const nameField = () => screen.getByRole('textbox', { name: 'Food name' }) as HTMLInputElement;
const settle = () => new Promise((r) => setTimeout(r, 30));

beforeEach(() => {
  vi.mocked(listSavedFoodsWithShared).mockResolvedValue({ ok: true, savedFoods: [] });
  vi.mocked(listSavedFoods).mockResolvedValue({ ok: true, savedFoods: [oats] });
  useAuthStore.setState({ user: { macrosEnabled: { calories: true, protein: true } } as unknown as User });
});

afterEach(async () => {
  // Unmount here, before waiting: an open dialog's unmount pops its history
  // entry, and that pop must land before the next test pushes its own.
  cleanup();
  vi.unstubAllGlobals();
  await settle();
  await whenHistorySettled();
});

describe.each([
  ['dialog', true],
  ['drawer', false],
])('Add food views (%s)', (_name, desktop) => {
  beforeEach(() => stubWidth(desktop));

  it('(a) Escape in the scan view returns to the form with the typed name kept', async () => {
    const user = userEvent.setup();
    render(<Harness />);
    await user.type(nameField(), 'Banana');

    await user.click(screen.getByRole('button', { name: 'Scan barcode' }));
    await screen.findByRole('button', { name: 'Fake scan' });
    expect(document.querySelector('[data-modal-layer="scanner"]')).not.toBeNull();
    expect(screen.queryByRole('textbox', { name: 'Food name' })).toBeNull();

    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Fake scan' })).toBeNull());
    // Give a close a chance to land before asserting it did not happen.
    await settle();
    await whenHistorySettled();
    expect(dialog()).toBeInTheDocument();
    expect(nameField().value).toBe('Banana');
    expect(document.querySelector('[data-modal-layer]')).toBeNull();

    // A second Escape, now in the form, closes Add food.
    await user.keyboard('{Escape}');
    await waitFor(() => expect(dialog()).toBeNull());
  });

  it('phone Back in a sub-view returns to the form and keeps the dialog', async () => {
    const user = userEvent.setup();
    render(<Harness />);
    await user.type(nameField(), 'Toast');
    await user.click(screen.getByRole('button', { name: 'Saved foods' }));
    await screen.findByRole('searchbox', { name: 'Search…' });
    expect(document.querySelector('[data-modal-layer="saved-foods"]')).not.toBeNull();
    // Titled as in the apps while the manager shows (review r1 #12).
    expect(screen.getByRole('dialog', { name: 'Saved foods' })).toBeInTheDocument();

    window.history.back();
    await waitFor(() => expect(screen.queryByRole('searchbox')).toBeNull());
    await settle();
    expect(dialog()).toBeInTheDocument();
    expect(nameField().value).toBe('Toast');

    // The next Back closes Add food itself.
    window.history.back();
    await waitFor(() => expect(dialog()).toBeNull());
  });

  it('closing from a sub-view leaves no overlay entry in history', async () => {
    const user = userEvent.setup();
    // jsdom's history is shared by the whole file; compare with where it stood.
    const before = (window.history.state as Record<string, unknown> | null)?.__overlay;
    render(<Harness />);
    await user.click(screen.getByRole('button', { name: 'Photo' }));
    await screen.findByRole('button', { name: 'Fake estimate' });
    await user.click(screen.getByRole('button', { name: 'Close' }));
    await waitFor(() => expect(dialog()).toBeNull());
    await settle();
    await whenHistorySettled();
    expect((window.history.state as Record<string, unknown> | null)?.__overlay).toBe(before);
  });

  it('(b) hides Scan barcode when barcode scanning is off, and Photo when AI is', () => {
    render(<Harness config={{ ...CONFIG, barcodeEnabled: false, hasAiEnabled: false }} />);
    const methods = screen.getByRole('group', { name: 'Ways to add' });
    expect(screen.queryByRole('button', { name: 'Scan barcode' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Photo' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Describe' })).toBeNull();
    expect(methods).toContainElement(screen.getByRole('button', { name: 'Saved foods' }));
  });

  it('(c) a scan result fills the form and returns to it', async () => {
    const user = userEvent.setup();
    render(<Harness />);
    await user.click(screen.getByRole('button', { name: 'Scan barcode' }));
    await user.click(await screen.findByRole('button', { name: 'Fake scan' }));

    await waitFor(() => expect(screen.getByTestId('entry-calories')).toHaveValue('250'));
    expect(nameField().value).toBe('Cereal bar');
    expect(screen.getByTestId('entry-macro-protein')).toHaveValue('3');
    expect(screen.queryByRole('button', { name: 'Fake scan' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Track' })).toBeEnabled();
    // Focus does not drop to <body> when the panel hides: it returns to Scan.
    await waitFor(() => expect(screen.getByRole('button', { name: 'Scan barcode' })).toHaveFocus());
  });

  it('(d) a disabled Track says what is missing', () => {
    render(<Harness />);
    expect(screen.getByRole('button', { name: 'Track' })).toBeDisabled();
    expect(screen.getByText('Enter calories or macros to track.')).toBeVisible();
  });

  it('counts an AI estimate against the daily limit on the Photo button', async () => {
    const user = userEvent.setup();
    render(<Harness />);
    expect(screen.getByTestId('ai-usage-remaining')).toHaveTextContent(/^4 AI estimates left today$/);
    await user.click(screen.getByRole('button', { name: 'Photo' }));
    await user.click(await screen.findByRole('button', { name: 'Fake estimate' }));
    await waitFor(() => expect(screen.getByTestId('ai-usage-remaining')).toHaveTextContent(/^3 AI estimates left today$/));
    expect(nameField().value).toBe('Apple');
  });

  it('a description estimate fills the form, returns to it, and counts against the same daily limit', async () => {
    const user = userEvent.setup();
    render(<Harness />);
    const describe = screen.getByRole('button', { name: 'Describe' });
    expect(screen.getByRole('group', { name: 'Ways to add' })).toContainElement(describe);
    await user.click(describe);
    // The server answered: one slot is spent, before anything fills the form.
    await user.click(await screen.findByRole('button', { name: 'Fake answer' }));
    expect(screen.getByTestId('ai-usage-remaining')).toHaveTextContent(/^3 AI estimates left today$/);
    await user.click(screen.getByRole('button', { name: 'Fake describe' }));
    await waitFor(() => expect(screen.getByTestId('entry-calories')).toHaveValue('330'));
    expect(nameField().value).toBe('Eggs on rye');
    expect(screen.getByTestId('entry-macro-protein')).toHaveValue('19');
    // Using the answer does not count it a second time.
    expect(screen.getByTestId('ai-usage-remaining')).toHaveTextContent(/^3 AI estimates left today$/);
    await waitFor(() => expect(screen.getByRole('button', { name: 'Describe' })).toHaveFocus());
  });

  it('Describe is disabled with Photo once the daily AI allowance is spent', () => {
    render(<Harness config={{ ...CONFIG, aiUsage: { used: 5, limit: 5, remaining: 0 } as AddFoodDrawerProps['config']['aiUsage'] }} />);
    expect(screen.getByRole('button', { name: 'Photo' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Describe' })).toBeDisabled();
  });

  it('Escape while editing a saved food in place cancels the edit, not the view', async () => {
    const user = userEvent.setup();
    render(<Harness />);
    await user.click(screen.getByRole('button', { name: 'Saved foods' }));
    await user.click(await screen.findByRole('button', { name: 'Oats' }));
    expect(screen.getByRole('textbox', { name: 'Name' })).toHaveFocus();

    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('textbox', { name: 'Name' })).toBeNull());
    await settle();
    expect(screen.getByRole('searchbox', { name: 'Search…' })).toBeInTheDocument();
    expect(screen.getByRole('dialog', { name: 'Saved foods' })).toBeInTheDocument();

    // Back to the form, so the unmount below pops a single entry.
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('searchbox')).toBeNull());
  });
});

describe('Add food date', () => {
  beforeEach(() => stubWidth(true));

  it("a saved-food chip logs to the form's Date, not the dashboard's day", async () => {
    vi.mocked(listSavedFoodsWithShared).mockResolvedValue({ ok: true, savedFoods: [oats] });
    vi.mocked(trackSavedFood).mockReset().mockResolvedValue({ ok: true, entry: { id: 9 } as never });
    const user = userEvent.setup();
    render(<Harness />);
    fireEvent.change(screen.getByLabelText('Entry date'), { target: { value: '2026-12-04' } });
    const [chip] = await screen.findAllByRole('button', { name: 'Oats' });
    await user.click(chip);
    await waitFor(() => expect(trackSavedFood).toHaveBeenCalledWith(3, '2026-12-04', 1));
  });

  it('offers no day after today, and pulls a typed one back on leaving the field', () => {
    render(<Harness maxDate="2026-12-06" />);
    const date = screen.getByLabelText('Entry date');
    expect(date).toHaveAttribute('max', '2026-12-06');
    fireEvent.change(date, { target: { value: '2026-12-09' } });
    // Not rewritten mid-typing (a native field passes through in-between days).
    expect(date).toHaveValue('2026-12-09');
    fireEvent.blur(date);
    expect(date).toHaveValue('2026-12-06');
  });

  it('logs nothing to a future day typed into the field', async () => {
    vi.mocked(listSavedFoodsWithShared).mockResolvedValue({ ok: true, savedFoods: [oats] });
    vi.mocked(trackSavedFood).mockReset().mockResolvedValue({ ok: true, entry: { id: 9 } as never });
    const user = userEvent.setup();
    render(<Harness maxDate="2026-12-06" />);
    fireEvent.change(screen.getByLabelText('Entry date'), { target: { value: '2026-12-09' } });
    const [chip] = await screen.findAllByRole('button', { name: 'Oats' });
    await user.click(chip);
    await waitFor(() => expect(trackSavedFood).toHaveBeenCalledWith(3, '2026-12-06', 1));
  });
});
