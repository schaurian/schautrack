import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import DayDot from './DayDot';

// A dot takes the worst status across calories and macros, so it can be red
// under an amber ring. It has to say which metric decided that, and which day
// it is — the ISO date alone told nobody anything.

describe('DayDot', () => {
  it('explains a red dot with the date and the deciding macro', () => {
    render(
      <DayDot
        date="2026-10-27"
        status="over_threshold"
        reason={{ metric: 'fat', mode: 'limit', pct: 31, direction: 'over' }}
        isToday={false}
        isSelected={false}
        onClick={vi.fn()}
      />,
    );
    const dot = screen.getByRole('button');
    expect(dot).toHaveAttribute('title', 'Tue, Oct 27 — well over goal: Fat 31% over');
    expect(dot).toHaveAttribute('aria-label', '2026-10-27: well over goal, Fat 31% over, Tue, Oct 27');
  });

  it('calls a missed target a missed target, not "over goal"', () => {
    render(
      <DayDot
        date="2026-10-28"
        status="over"
        reason={{ metric: 'protein', mode: 'target', pct: 10, direction: 'under' }}
        isToday={false}
        isSelected={false}
        onClick={vi.fn()}
      />,
    );
    expect(screen.getByRole('button')).toHaveAttribute('title', 'Wed, Oct 28 — missed target: Protein 10% under target');
  });

  // The day-of-month number under each square was removed on request; the
  // date lives in the title and label only.
  it('renders only the coloured square, no day number', () => {
    render(<DayDot date="2026-10-05" status="none" isToday isSelected={false} onClick={vi.fn()} />);
    const dot = screen.getByRole('button');
    expect(dot).toHaveTextContent(/^$/);
    expect(dot.children).toHaveLength(1);
    expect(dot).toHaveAttribute('title', 'Mon, Oct 5 — no entries');
  });

  it('encodes well over goal as danger in the destructive fill', () => {
    render(<DayDot date="2026-10-27" status="over_threshold" isToday={false} isSelected={false} onClick={vi.fn()} />);
    const dot = screen.getByRole('button');
    expect(dot).toHaveAttribute('data-status', 'danger');
    expect(dot.firstElementChild).toHaveClass('bg-destructive');
  });

  it('fills an over-goal day amber and an on-goal day green', () => {
    const { rerender } = render(<DayDot date="2026-10-27" status="over" isToday={false} isSelected={false} onClick={vi.fn()} />);
    expect(screen.getByRole('button')).toHaveAttribute('data-status', 'warning');
    expect(screen.getByRole('button').firstElementChild).toHaveClass('bg-warning');
    rerender(<DayDot date="2026-10-27" status="under" isToday={false} isSelected onClick={vi.fn()} />);
    expect(screen.getByRole('button')).toHaveAttribute('data-status', 'success');
    expect(screen.getByRole('button').firstElementChild).toHaveClass('bg-success');
    expect(screen.getByRole('button')).toHaveAttribute('aria-pressed', 'true');
  });

  // Design review r1 #7: today, still open, is neither a verdict nor "no entries".
  it('draws a pending day neutral, labelled "in progress"', () => {
    render(<DayDot date="2026-12-09" status="pending" isToday isSelected={false} onClick={vi.fn()} />);
    const dot = screen.getByRole('button');
    expect(dot).toHaveAttribute('data-status', 'none');
    expect(dot).toHaveAttribute('title', 'Wed, Dec 9 — in progress');
    expect(dot.firstElementChild).toHaveClass('bg-muted');
    expect(dot.firstElementChild).not.toHaveClass('bg-success');
    expect(dot.firstElementChild).not.toHaveClass('bg-destructive');
  });
});
