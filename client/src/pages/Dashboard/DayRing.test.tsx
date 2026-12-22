import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { DailyStat, DayGoal } from '@/types';
import type { GoalSpec } from '@/lib/weekStrip';
import DayRing from './DayRing';

const KCAL: GoalSpec[] = [{ metric: 'calories', goal: 2000, mode: 'limit' }];
const kcal = (total: number, status: DayGoal['status']): DayGoal[] => [{ metric: 'calories', total, goal: 2000, mode: 'limit', status }];

const stat = (status: DailyStat['status'], total: number, reason?: DailyStat['reason'], goals?: DayGoal[]): DailyStat => ({
  date: '2026-10-27', total, status, overThreshold: status === 'over_threshold', reason, goals,
});

function ring(props: Partial<React.ComponentProps<typeof DayRing>> = {}) {
  const onClick = vi.fn();
  render(
    <DayRing date="2026-10-27" specs={KCAL} isToday={false} isFuture={false} isSelected={false} onClick={onClick} {...props} />,
  );
  const button = screen.getByRole('button');
  return { button, onClick, arc: button.querySelector('[data-arc]'), inner: button.querySelector('[data-inner]') };
}

// The ring keeps what the day square said: which day, what verdict, and the
// metric that decided an amber or red one; now with every goal's numbers.
describe('DayRing', () => {
  it('names the date, the verdict, the deciding macro and the numbers', () => {
    const { button } = ring({ stat: stat('over_threshold', 2410, { metric: 'fat', mode: 'limit', pct: 31, direction: 'over' }, kcal(2410, 'over_threshold')) });
    expect(button).toHaveAttribute('title', 'Tue, Oct 27 — well over goal: Fat 31% over, 2,410 kcal of 2,000');
    expect(button).toHaveAttribute('aria-label', '2026-10-27: well over goal, Fat 31% over, 2,410 kcal of 2,000, Tue, Oct 27');
  });

  it('calls a missed target a missed target, not "over goal"', () => {
    const { button } = ring({ stat: stat('over', 1900, { metric: 'protein', mode: 'target', pct: 10, direction: 'under' }, kcal(1900, 'under')) });
    expect(button.getAttribute('title')).toMatch(/^Tue, Oct 27 — missed target: Protein 10% under target, 1,900 kcal of 2,000$/);
  });

  it('shows the day of the month inside the ring', () => {
    const { button } = ring({ stat: stat('under', 1500, undefined, kcal(1500, 'under')) });
    expect(button).toHaveTextContent(/^27$/);
  });

  it('fills the calorie ring by its share of the goal, in the kcal colour', () => {
    const { button, arc, inner } = ring({ stat: stat('under', 1500, undefined, kcal(1500, 'under')) });
    expect(button).toHaveAttribute('data-status', 'success');
    expect(arc).toHaveAttribute('data-fraction', '0.75');
    expect(arc).toHaveAttribute('stroke', 'var(--macro-kcal)');
    // 0.75 of 2πr (r = 16: one ring is as wide as the old single ring).
    expect(arc).toHaveAttribute('r', '16');
    expect(arc).toHaveAttribute('stroke-dasharray', `${(0.75 * 2 * Math.PI * 16).toFixed(2)} ${(2 * Math.PI * 16).toFixed(2)}`);
    expect(inner).toBeNull();
  });

  // Colour is never the only cue: amber is dashed, red (one ring) carries an inner ring.
  it('turns a passed limit the over colour, amber dashed and red with an inner ring', () => {
    const amber = ring({ stat: stat('over', 2150, undefined, kcal(2150, 'over')) });
    expect(amber.button).toHaveAttribute('data-status', 'warning');
    expect(amber.arc).toHaveAttribute('stroke', 'var(--warning)');
    expect(amber.arc).toHaveAttribute('stroke-dasharray', '6 4');
    expect(amber.inner).toBeNull();
    cleanup();

    const red = ring({ stat: stat('over_threshold', 2600, undefined, kcal(2600, 'over_threshold')) });
    expect(red.button).toHaveAttribute('data-status', 'danger');
    expect(red.arc).toHaveAttribute('stroke', 'var(--destructive)');
    expect(red.arc).not.toHaveAttribute('stroke-dasharray');
    expect(red.inner).not.toBeNull();
  });

  it('keeps a met target its own colour, full', () => {
    const specs: GoalSpec[] = [{ metric: 'protein', goal: 150, mode: 'target' }];
    const { arc } = ring({ specs, stat: stat('under', 1800, undefined, [{ metric: 'protein', total: 180, goal: 150, mode: 'target', status: 'under' }]) });
    expect(arc).toHaveAttribute('stroke', 'var(--macro-protein)');
    expect(arc).toHaveAttribute('data-fraction', '1.00');
    expect(arc).not.toHaveAttribute('stroke-dasharray');
  });

  it('outlines today and fills it in the goal colours', () => {
    const { button, arc } = ring({ isToday: true, stat: stat('pending', 500, undefined, kcal(500, 'pending')) });
    expect(button).toHaveAttribute('data-today', 'true');
    expect(button.getAttribute('aria-label')).toMatch(/, Today, Tue, Oct 27$/);
    expect(button.querySelector('[data-track]')).toHaveAttribute('stroke', 'var(--border)');
    expect(button).toHaveClass('border-muted-foreground');
    expect(arc).toHaveAttribute('stroke', 'var(--macro-kcal)');
    expect(arc).toHaveAttribute('data-fraction', '0.25');
  });

  it('marks the selected day with the accent background and a primary border', () => {
    const { button } = ring({ isSelected: true, isToday: true, stat: stat('pending', 300) });
    expect(button).toHaveAttribute('aria-pressed', 'true');
    expect(button).toHaveClass('bg-accent', 'border-primary');
    expect(button).not.toHaveClass('border-muted-foreground');
  });

  it('shows an empty day as the bare track with a muted number', () => {
    const { button, arc } = ring({ stat: stat('zero', 0, undefined, kcal(0, 'zero')) });
    expect(arc).toBeNull();
    // The track is all there is, so it takes the 3:1 outline colour.
    expect(button.querySelector('[data-track]')).toHaveAttribute('stroke', 'var(--control-border)');
    // Selected, it sits on the accent background, where --control-border is under 3:1 in dark.
    cleanup();
    const selected = ring({ isSelected: true, stat: stat('zero', 0, undefined, kcal(0, 'zero')) });
    expect(selected.button.querySelector('[data-track]')).toHaveAttribute('stroke', 'var(--muted-foreground)');
    expect(button.querySelector('span')).toHaveClass('text-muted-foreground');
    expect(button).toHaveAttribute('title', 'Tue, Oct 27 — no entries');
  });

  it('cannot pick a future day', async () => {
    const { button, onClick } = ring({ isFuture: true });
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute('data-future', 'true');
    // No ring at all: a dotted track was easy to read as the amber dashed "over" ring.
    expect(button.querySelectorAll('circle')).toHaveLength(0);
    expect(button).toHaveAttribute('title', 'Tue, Oct 27 — upcoming');
    await userEvent.click(button);
    expect(onClick).not.toHaveBeenCalled();
  });

  it('picks the day on a tap', async () => {
    const { button, onClick } = ring({ stat: stat('under', 1500) });
    await userEvent.click(button);
    expect(onClick).toHaveBeenCalledTimes(1);
  });
});

// WEB-12: with no calorie goal the server's verdict is 'none', which used to be
// read out as "no entries" on a day that has entries.
describe('DayRing without a goal', () => {
  it('says a day with entries was logged, not "no entries"', () => {
    const { button } = ring({ specs: [], stat: stat('none', 11817) });
    expect(button.getAttribute('aria-label')).toBe('2026-10-27: logged, 11,817 kcal, Tue, Oct 27');
  });

  it('still says "no entries" on an empty day', () => {
    const { button } = ring({ specs: [], stat: stat('none', 0) });
    expect(button.getAttribute('aria-label')).toMatch(/^2026-10-27: no entries, /);
  });
});
