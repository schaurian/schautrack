import { render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import i18n from '@/i18n';
import DayHeader from './DayHeader';

// The page title names the day being viewed (and added to): "Today" only for
// today. It used to read "Today" on every day, so adding to yesterday looked
// like adding to today.

const TODAY = '2026-12-20';

function title(date: string, todayStr = TODAY) {
  const { unmount } = render(<DayHeader date={date} todayStr={todayStr} setDate={() => {}} onAddFood={() => {}} />);
  const text = screen.getByRole('heading', { level: 1 }).textContent;
  unmount();
  return text;
}

afterEach(async () => {
  await i18n.changeLanguage('en');
});

describe('DayHeader title', () => {
  it('says "Today" on today', () => {
    expect(title(TODAY)).toBe('Today');
  });

  it('says "Yesterday" on the day before today', () => {
    expect(title('2026-12-19')).toBe('Yesterday');
  });

  it('counts yesterday across a month and a year boundary', () => {
    expect(title('2026-11-30', '2026-12-01')).toBe('Yesterday');
    expect(title('2025-12-31', '2026-01-01')).toBe('Yesterday');
  });

  it('names an earlier day by its date, never "Today"', () => {
    expect(title('2026-12-18')).toBe('Dec 18');
  });

  it('adds the year to a day in another year', () => {
    expect(title('2025-12-18')).toBe('12/18/25');
  });

  it('follows the active language', async () => {
    await i18n.changeLanguage('de');
    expect(title(TODAY)).toBe('Heute');
    expect(title('2026-12-19')).toBe('Gestern');
    expect(title('2026-12-18')).toBe('18. Dez.');
    expect(title('2025-12-18')).toBe('18.12.25');
  });
});
