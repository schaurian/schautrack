import { act, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import i18n from '@/i18n';
import type { User } from '@/types';
import { savePreferences } from '@/api/settings';
import PreferencesSettings from './PreferencesSettings';

vi.mock('@/api/settings', () => ({ savePreferences: vi.fn(async () => ({ ok: true })) }));

const user = (over: Partial<User> = {}) => ({
  timezone: 'Europe/Berlin', weightUnit: 'kg', language: null, weekStart: null, ...over,
}) as unknown as User;

const trigger = () => screen.getByTestId('pref-week-start');

describe('PreferencesSettings first day of the week', () => {
  beforeAll(() => {
    // Radix Select scrolls the chosen option into view; jsdom has no layout.
    Element.prototype.scrollIntoView ??= () => {};
  });
  afterEach(async () => {
    vi.mocked(savePreferences).mockClear();
    await i18n.changeLanguage('en');
  });

  it('is labelled, and Automatic names the day it resolves to', () => {
    // jsdom's navigator.language is en-US: Sunday.
    render(<PreferencesSettings user={user()} timezones={['Europe/Berlin']} onSave={() => {}} />);
    expect(screen.getByLabelText('First day of the week')).toBe(trigger());
    expect(trigger()).toHaveTextContent('Automatic (Sunday)');
  });

  it("names Automatic's day from a picked app language the browser does not speak", () => {
    render(<PreferencesSettings user={user({ language: 'de' })} timezones={['Europe/Berlin']} onSave={() => {}} />);
    expect(trigger()).toHaveTextContent('Automatic (Monday)');
  });

  it('shows a stored choice', () => {
    render(<PreferencesSettings user={user({ weekStart: 'saturday' })} timezones={['Europe/Berlin']} onSave={() => {}} />);
    expect(trigger()).toHaveTextContent('Saturday');
  });

  it('saves a picked day with the other preferences, and Automatic as ""', async () => {
    // The autosave debounce runs on fake timers: waiting it out for real (twice)
    // put this test near the 5 s limit under full-suite load (sweep WEB-26).
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'], shouldAdvanceTime: true });
    try {
      const u = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
      const onSave = vi.fn();
      render(<PreferencesSettings user={user()} timezones={['Europe/Berlin']} onSave={onSave} />);
      await u.click(trigger());
      await u.click(await screen.findByRole('option', { name: 'Monday' }));
      await act(() => vi.advanceTimersByTimeAsync(2000));
      expect(savePreferences).toHaveBeenCalledWith({ weight_unit: 'kg', timezone: 'Europe/Berlin', language: '', week_start: 'monday' });
      expect(onSave).toHaveBeenCalled();

      await u.click(trigger());
      await u.click(await screen.findByRole('option', { name: 'Automatic (Sunday)' }));
      await act(() => vi.advanceTimersByTimeAsync(2000));
      expect(savePreferences).toHaveBeenLastCalledWith(expect.objectContaining({ week_start: '' }));
    } finally {
      vi.useRealTimers();
    }
  });
});
