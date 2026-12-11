import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { DailyStat } from '@/types';
import DayRing from './DayRing';

const stat = (status: DailyStat['status'], total: number, reason?: DailyStat['reason']): DailyStat => ({
  date: '2026-10-27', total, status, overThreshold: status === 'over_threshold', reason,
});

function ring(props: Partial<React.ComponentProps<typeof DayRing>> = {}) {
  const onClick = vi.fn();
  render(
    <DayRing date="2026-10-27" goal={2000} isToday={false} isFuture={false} isSelected={false} onClick={onClick} {...props} />,
  );
  const button = screen.getByRole('button');
  return { button, onClick, arc: button.querySelector('[data-arc]'), inner: button.querySelector('[data-inner]') };
}

// The ring replaces the day square but keeps what the square said: which
// day, what verdict, and the metric that decided an amber or red one.
describe('DayRing', () => {
  it('names the date, the verdict, the total and the deciding macro', () => {
    const { button } = ring({ stat: stat('over_threshold', 2410, { metric: 'fat', mode: 'limit', pct: 31, direction: 'over' }) });
    expect(button).toHaveAttribute('title', 'Tue, Oct 27 — well over goal: Fat 31% over, 2,410 kcal');
    expect(button).toHaveAttribute('aria-label', '2026-10-27: well over goal, Fat 31% over, 2,410 kcal, Tue, Oct 27');
  });

  it('calls a missed target a missed target, not "over goal"', () => {
    const { button } = ring({ stat: stat('over', 1900, { metric: 'protein', mode: 'target', pct: 10, direction: 'under' }) });
    expect(button.getAttribute('title')).toMatch(/^Tue, Oct 27 — missed target: Protein 10% under target, 1,900 kcal$/);
  });

  it('shows the day of the month inside the ring', () => {
    const { button } = ring({ stat: stat('under', 1500) });
    expect(button).toHaveTextContent(/^27$/);
  });

  it('draws an under-goal day as a green arc of its share of the goal', () => {
    const { button, arc, inner } = ring({ stat: stat('under', 1500) });
    expect(button).toHaveAttribute('data-status', 'success');
    expect(button).toHaveAttribute('data-fraction', '0.75');
    expect(arc).toHaveAttribute('stroke', 'var(--success)');
    // 0.75 of 2πr (r = 16).
    expect(arc).toHaveAttribute('stroke-dasharray', `${(0.75 * 2 * Math.PI * 16).toFixed(2)} ${(2 * Math.PI * 16).toFixed(2)}`);
    expect(inner).toBeNull();
  });

  // Colour is never the only cue: amber is dashed, red carries an inner ring.
  it('tells amber and red apart without their colour', () => {
    const amber = ring({ stat: stat('over', 2150) });
    expect(amber.button).toHaveAttribute('data-status', 'warning');
    expect(amber.arc).toHaveAttribute('stroke', 'var(--warning)');
    expect(amber.arc).toHaveAttribute('stroke-dasharray', '6 4');
    expect(amber.inner).toBeNull();
    cleanup();

    const red = ring({ stat: stat('over_threshold', 2600) });
    expect(red.button).toHaveAttribute('data-status', 'danger');
    expect(red.arc).toHaveAttribute('stroke', 'var(--destructive)');
    expect(red.arc).not.toHaveAttribute('stroke-dasharray');
    expect(red.inner).not.toBeNull();
  });

  it('outlines today and keeps its arc neutral, even when it is already over', () => {
    const { button, arc } = ring({ isToday: true, stat: stat('over', 2400) });
    expect(button).toHaveAttribute('data-today', 'true');
    // data-status keeps the server's verdict; only the drawing stays neutral.
    expect(button).toHaveAttribute('data-status', 'warning');
    expect(button).toHaveClass('border-muted-foreground');
    expect(arc).toHaveAttribute('stroke', 'var(--muted-foreground)');
    // The label still says what the server judged so far.
    expect(button.getAttribute('aria-label')).toMatch(/^2026-10-27: over goal/);
  });

  it('marks the selected day with the accent background and a primary border', () => {
    const { button } = ring({ isSelected: true, isToday: true, stat: stat('pending', 300) });
    expect(button).toHaveAttribute('aria-pressed', 'true');
    expect(button).toHaveClass('bg-accent', 'border-primary');
    expect(button).not.toHaveClass('border-muted-foreground');
  });

  it('shows an empty day as the bare track with a muted number', () => {
    const { button, arc } = ring({ stat: stat('zero', 0) });
    expect(arc).toBeNull();
    expect(button.querySelector('span')).toHaveClass('text-muted-foreground');
    expect(button).toHaveAttribute('title', 'Tue, Oct 27 — no entries');
  });

  it('cannot pick a future day', async () => {
    const { button, onClick } = ring({ isFuture: true });
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute('data-future', 'true');
    expect(button.querySelector('circle')).toHaveAttribute('stroke-dasharray', '2 4');
    await userEvent.click(button);
    expect(onClick).not.toHaveBeenCalled();
  });

  it('picks the day on a tap', async () => {
    const { button, onClick } = ring({ stat: stat('under', 1500) });
    await userEvent.click(button);
    expect(onClick).toHaveBeenCalledTimes(1);
  });
});
