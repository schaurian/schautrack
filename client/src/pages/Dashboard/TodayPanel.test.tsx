import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { describe, expect, it } from 'vitest';
import i18n from '@/i18n';
import { computeMacroStatus } from '@/lib/macros';
import TodayPanel from './TodayPanel';

// The ring used to read "1720 / 2200" and stop there. The summary now says what
// is left or over, and every status is encoded without hue: data-status plus
// fill / hatch / dash, red only beyond the threshold.

function renderPanel(opts: {
  total: number;
  goal: number | null;
  protein: number;
  proteinMode?: string;
  showDeltas?: boolean;
  macros?: string[];
  sharedMacros?: string[] | null;
  dayOver?: boolean;
}) {
  const proteinMode = opts.proteinMode ?? 'limit';
  const macros = opts.macros ?? ['protein'];
  return render(
    <MemoryRouter>
      <TodayPanel
        dailyGoal={opts.goal}
        todayTotal={opts.total}
        caloriesEnabled
        calorieStatus={computeMacroStatus(opts.total, opts.goal, 'limit', 10)}
        enabledMacros={macros}
        macroGoals={{ protein: 110, carbs: 250 }}
        todayMacroTotals={{ protein: opts.protein }}
        macroStatuses={{
          protein: computeMacroStatus(opts.protein, 110, proteinMode, 10, opts.dayOver ?? true),
          carbs: computeMacroStatus(0, 250, 'limit', 10),
        }}
        macroModes={{ calories: 'limit', protein: proteinMode }}
        showDeltas={opts.showDeltas ?? true}
        sharedMacros={opts.sharedMacros}
      />
    </MemoryRouter>,
  );
}

describe('TodayPanel remaining/over feedback', () => {
  it('shows calories left under the ring', () => {
    renderPanel({ total: 1720, goal: 2200, protein: 50 });
    const delta = screen.getByTestId('calorie-delta');
    expect(delta).toHaveTextContent('480 left');
    expect(delta).toHaveAttribute('data-status', 'success');
  });

  it('groups the amount left in the UI language, as the ring groups the goal', async () => {
    await i18n.changeLanguage('de');
    try {
      renderPanel({ total: 0, goal: 2000, protein: 0 });
      expect(screen.getByTestId('calorie-delta')).toHaveTextContent('noch 2.000');
    } finally {
      await i18n.changeLanguage('en');
    }
  });

  it('marks calories beyond the threshold as danger, in the destructive colour', () => {
    renderPanel({ total: 2500, goal: 2200, protein: 50 });
    const delta = screen.getByTestId('calorie-delta');
    expect(delta).toHaveTextContent('+300 over');
    // 300 over 2200 is past the 10% threshold: destructive, like the ring.
    expect(delta).toHaveAttribute('data-status', 'danger');
    expect(delta).toHaveClass('text-destructive');
    expect(screen.getByRole('img', { name: /^Calories: 2500 \/ 2200/ })).toHaveAttribute('data-status', 'danger');
  });

  it('shows no delta without a calorie goal', () => {
    renderPanel({ total: 500, goal: null, protein: 50 });
    expect(screen.queryByTestId('calorie-delta')).toBeNull();
  });

  it('marks a macro past its limit with "+N over" and danger', () => {
    renderPanel({ total: 1720, goal: 2200, protein: 134 });
    expect(screen.getByTestId('macro-delta-protein')).toHaveTextContent('+24 over');
    const row = screen.getByRole('img', { name: /Protein: 134 \/ 110 g, \+24 over/ });
    expect(row).toHaveAttribute('data-status', 'danger');
    expect(screen.getByTestId('macro-bar-protein')).toHaveClass('bg-destructive');
  });

  it('fills a macro over its limit but within the threshold in amber (warning)', () => {
    renderPanel({ total: 1720, goal: 2200, protein: 115 });
    expect(screen.getByTestId('macro-row-protein')).toHaveAttribute('data-status', 'warning');
    expect(screen.getByTestId('macro-bar-protein')).toHaveClass('bg-warning');
    expect(screen.getByTestId('macro-delta-protein')).toHaveClass('text-warning');
  });

  it('shows grams left with a solid bar under the limit', () => {
    renderPanel({ total: 1720, goal: 2200, protein: 86 });
    expect(screen.getByTestId('macro-delta-protein')).toHaveTextContent('24 left');
    expect(screen.getByTestId('macro-row-protein')).toHaveAttribute('data-status', 'success');
    expect(screen.getByTestId('macro-bar-protein')).toHaveClass('bg-success');
    expect(screen.getByTestId('macro-swatch-protein')).toHaveClass('bg-macro-protein');
  });

  // Design review r1 #7: today's open target is not a verdict: no red, no
  // warning icon, the bar in the macro's own colour.
  it('draws a target not yet reached today neutral, in the macro colour', () => {
    renderPanel({ total: 870, goal: 3157, protein: 30, proteinMode: 'target', dayOver: false });
    expect(screen.getByTestId('macro-row-protein')).toHaveAttribute('data-status', 'none');
    expect(screen.getByTestId('macro-bar-protein')).toHaveClass('bg-macro-protein');
    const delta = screen.getByTestId('macro-delta-protein');
    expect(delta).toHaveTextContent('80 to go');
    expect(delta).toHaveClass('text-muted-foreground');
    expect(delta.querySelector('svg')).toBeNull();
  });

  it('says "to go" for a target not yet reached', () => {
    renderPanel({ total: 1720, goal: 2200, protein: 80, proteinMode: 'target' });
    expect(screen.getByTestId('macro-delta-protein')).toHaveTextContent('30 to go');
  });

  it("shows no deltas on a friend's view", () => {
    // A friend's totals against the viewer's goals: stating "+300 over" there
    // would present someone else's goal as theirs.
    renderPanel({ total: 2500, goal: 2200, protein: 134, showDeltas: false });
    expect(screen.queryByTestId('calorie-delta')).toBeNull();
    expect(screen.queryByTestId('macro-delta-protein')).toBeNull();
    expect(screen.getByRole('img', { name: /^Protein: 134 \/ 110 g$/ })).toBeInTheDocument();
  });
});

describe("TodayPanel on a friend's day", () => {
  it('names every macro the friend does not share in one line, never a 0 / goal bar or a row each', () => {
    renderPanel({ total: 900, goal: 2200, protein: 40, showDeltas: false, macros: ['protein', 'carbs', 'fat'], sharedMacros: ['protein'] });
    expect(screen.getByTestId('macros-not-shared')).toHaveTextContent(/^Not shared: Carbs, Fat$/);
    expect(screen.queryByTestId('macro-row-carbs')).toBeNull();
    expect(screen.queryByTestId('macro-row-fat')).toBeNull();
    expect(screen.queryByTestId('macro-bar-carbs')).toBeNull();
    expect(screen.queryByRole('img', { name: /^Carbs:/ })).toBeNull();
    // The shared macro still shows its value.
    expect(screen.getByRole('img', { name: /^Protein: 40 \/ 110 g$/ })).toBeInTheDocument();
  });

  it('prints no not-shared line when the friend shares every macro', () => {
    renderPanel({ total: 900, goal: 2200, protein: 40, showDeltas: false, macros: ['protein'], sharedMacros: ['protein'] });
    expect(screen.queryByTestId('macros-not-shared')).toBeNull();
  });

  it('shows neither a bar nor "Not shared" while the shared list is loading', () => {
    renderPanel({ total: 900, goal: 2200, protein: 40, showDeltas: false, macros: ['protein', 'carbs'], sharedMacros: null });
    expect(screen.queryByTestId('macros-not-shared')).toBeNull();
    expect(screen.queryByTestId('macro-bar-carbs')).toBeNull();
  });
});
